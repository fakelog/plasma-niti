use super::*;
use crate::{test_bus::PrivateBus, SystemAgentService};
use niti_core::ethernet::{register_builtin_providers, BuiltinProviders, EthernetOwnership};
use niti_core::{DaemonApi, StateManager, SystemAgentBusProxy, SystemAgentClient};
use niti_daemon::{authorization::Authorizer, network::register_ethernet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::oneshot;
use zbus::{connection::Builder, interface, Connection};

const DEVICE: &str = "/org/freedesktop/NetworkManager/Devices/1";
const LINK0: &str = "/org/freedesktop/network1/link/_11";
const LINK1: &str = "/org/freedesktop/network1/link/_22";

#[derive(Default)]
struct Calls {
    writes: Mutex<Vec<&'static str>>,
    unmanaged: AtomicBool,
    competing: AtomicBool,
    hold: Mutex<Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>>,
    rejection: Mutex<Option<fdo::Error>>,
}

struct Nm;

#[interface(name = "org.freedesktop.NetworkManager")]
impl Nm {
    fn get_devices(&self) -> Vec<OwnedObjectPath> {
        vec![DEVICE.try_into().unwrap()]
    }
}

struct Device(Arc<Calls>);

#[interface(name = "org.freedesktop.NetworkManager.Device")]
impl Device {
    #[zbus(property)]
    fn interface(&self) -> &str {
        "eth0"
    }

    #[zbus(property)]
    fn device_type(&self) -> u32 {
        1
    }

    #[zbus(property)]
    fn managed(&self) -> bool {
        !self.0.unmanaged.load(Ordering::SeqCst)
    }

    async fn reapply(
        &self,
        settings: HashMap<String, HashMap<String, OwnedVariant>>,
        version: u64,
        flags: u32,
    ) -> fdo::Result<()> {
        assert!(settings.is_empty());
        assert_eq!((version, flags), (0, 0));
        self.0.writes.lock().unwrap().push(DEVICE);
        let hold = self.0.hold.lock().unwrap().take();
        if let Some((entered, resume)) = hold {
            entered.send(()).unwrap();
            resume.await.unwrap();
        }
        match self.0.rejection.lock().unwrap().take() {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

struct Networkd;

#[interface(name = "org.freedesktop.network1.Manager")]
impl Networkd {
    fn list_links(&self) -> Vec<(i32, String, OwnedObjectPath)> {
        vec![
            (11, "eth0".into(), LINK0.try_into().unwrap()),
            (22, "eth1".into(), LINK1.try_into().unwrap()),
        ]
    }
}

struct Link(&'static str, Arc<Calls>);

#[interface(name = "org.freedesktop.network1.Link")]
impl Link {
    #[zbus(property)]
    fn administrative_state(&self) -> &str {
        if self.0 == LINK1 || self.1.competing.load(Ordering::SeqCst) {
            "configured"
        } else {
            "unmanaged"
        }
    }

    fn reconfigure(&self) {
        self.1.writes.lock().unwrap().push(self.0);
    }
}

async fn connect(bus: &PrivateBus) -> Connection {
    Builder::address(bus.address().as_str())
        .build()
        .await
        .unwrap()
}

fn uid() -> u32 {
    nix::unistd::Uid::effective().as_raw()
}

struct Harness {
    calls: Arc<Calls>,
    public: Proxy<'static>,
    agent: Arc<SystemAgentBusProxy<'static>>,
    nm: Connection,
    netd: Connection,
    _server: Connection,
    _providers: BuiltinProviders,
    _bus: PrivateBus,
}

impl Harness {
    async fn start(allowed: bool, daemon_uid: u32) -> Self {
        Self::start_with_transfers(allowed, daemon_uid, None).await
    }

    async fn start_with_transfers(
        allowed: bool,
        daemon_uid: u32,
        coordinator: Option<Arc<dyn TransferCoordinator>>,
    ) -> Self {
        let bus = PrivateBus::start();
        let root = bus.dir().path();
        let config = root.join("providers.d");
        fs::create_dir(&config).unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(
            config.join("network.json"),
            br#"[
                {"interface":"eth0","provider_id":"networkmanager","backend":"networkmanager"},
                {"interface":"eth1","provider_id":"networkd","backend":"networkd"}
            ]"#,
        )
        .unwrap();
        let policy = NetworkProviderConfig::fixture(config, uid());
        let net = root.join("net");
        for (name, index) in [("eth0", "11"), ("eth1", "22")] {
            let interface = net.join(name);
            fs::create_dir_all(interface.join("device")).unwrap();
            fs::write(interface.join("type"), "1").unwrap();
            fs::write(interface.join("ifindex"), index).unwrap();
        }
        let calls = Arc::new(Calls::default());
        let nm = connect(&bus).await;
        nm.object_server()
            .at("/org/freedesktop/NetworkManager", Nm)
            .await
            .unwrap();
        nm.object_server()
            .at(DEVICE, Device(calls.clone()))
            .await
            .unwrap();
        nm.request_name("org.freedesktop.NetworkManager")
            .await
            .unwrap();
        let netd = connect(&bus).await;
        netd.object_server()
            .at("/org/freedesktop/network1", Networkd)
            .await
            .unwrap();
        for path in [LINK0, LINK1] {
            netd.object_server()
                .at(path, Link(path, calls.clone()))
                .await
                .unwrap();
        }
        netd.request_name("org.freedesktop.network1").await.unwrap();
        let server = connect(&bus).await;
        let mut service = SystemAgentService::new(daemon_uid);
        service.ethernet = match coordinator {
            Some(coordinator) => {
                Ethernet::fixture_with_transfers(policy.clone(), net.clone(), coordinator)
            }
            None => Ethernet::fixture(policy.clone(), net.clone()),
        };
        server
            .object_server()
            .at(crate::OBJECT_PATH, service)
            .await
            .unwrap();
        server.request_name(crate::WELL_KNOWN_NAME).await.unwrap();
        let daemon = connect(&bus).await;
        let state = StateManager::new(Some(root.to_str().unwrap().to_owned()))
            .await
            .unwrap();
        let api = Arc::new(DaemonApi::new(Arc::new(state)));
        let providers = register_builtin_providers(&api).unwrap();
        let ownership = EthernetOwnership::fixture(api, daemon.clone(), policy, net);
        ownership.reload_config().await.unwrap();
        let agent = Arc::new(SystemAgentBusProxy::new(&daemon).await.unwrap());
        register_ethernet(
            &daemon,
            ownership,
            Arc::new(SystemAgentClient::new(Default::default(), agent.clone())),
            Authorizer::mock(allowed),
        )
        .await
        .unwrap();
        let public = Proxy::new_owned(
            connect(&bus).await,
            daemon.unique_name().unwrap().clone(),
            niti_daemon::OBJECT_PATH,
            "org.niti.v1.Ethernet",
        )
        .await
        .unwrap();
        Self {
            calls,
            public,
            agent,
            nm,
            netd,
            _server: server,
            _providers: providers,
            _bus: bus,
        }
    }

    async fn apply(&self, interface: &str, provider: &str) -> Result<(), String> {
        match self
            .public
            .call("Reconfigure", &(interface, provider))
            .await
        {
            Err(zbus::Error::MethodError(name, _, _)) => Err(name.to_string()),
            Err(error) => panic!("unexpected transport error: {error}"),
            Ok(()) => Ok(()),
        }
    }

    async fn direct(&self, owner: &Connection, identity: &str) -> String {
        self.agent
            .reconfigure_ethernet(
                "eth0",
                "networkmanager",
                owner.unique_name().unwrap().as_str(),
                identity,
            )
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn only_the_verified_owner_receives_each_public_reconfigure() {
    let f = Harness::start(true, uid()).await;
    assert_eq!(
        f.apply("eth0", "networkd").await,
        Err("org.niti.error.Conflict".into())
    );
    f.apply("eth0", "networkmanager").await.unwrap();
    f.apply("eth1", "networkd").await.unwrap();
    f.calls.competing.store(true, Ordering::SeqCst);
    for backend in ["networkmanager", "networkd"] {
        assert_eq!(
            f.apply("eth0", backend).await,
            Err("org.niti.error.Conflict".into())
        );
    }
    assert_eq!(*f.calls.writes.lock().unwrap(), [DEVICE, LINK1]);
}

#[tokio::test]
async fn polkit_and_agent_uid_are_independent_requirements() {
    for (allowed, daemon_uid) in [(false, uid()), (true, uid() ^ 1)] {
        let f = Harness::start(allowed, daemon_uid).await;
        assert_eq!(
            f.apply("eth0", "networkmanager").await,
            Err("org.niti.error.AuthRequired".into())
        );
        assert!(f.calls.writes.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn agent_rejects_wrong_identity_and_nonexclusive_ownership_before_writing() {
    let f = Harness::start(true, uid()).await;
    let identity = format!("nm:{DEVICE}");
    let conflict = ApiError::Conflict.code();
    assert_eq!(f.direct(&f.netd, &identity).await, conflict);
    assert_eq!(f.direct(&f.nm, "nm:/other").await, conflict);
    f.calls.competing.store(true, Ordering::SeqCst);
    assert_eq!(f.direct(&f.nm, &identity).await, conflict);
    f.calls.competing.store(false, Ordering::SeqCst);
    f.calls.unmanaged.store(true, Ordering::SeqCst);
    assert_eq!(f.direct(&f.nm, &identity).await, conflict);
    assert!(f.calls.writes.lock().unwrap().is_empty());
}

#[tokio::test]
async fn in_flight_write_excludes_both_entry_points_but_not_other_links() {
    let f = Harness::start(true, uid()).await;
    let (started, entered) = oneshot::channel();
    let (release, resume) = oneshot::channel();
    *f.calls.hold.lock().unwrap() = Some((started, resume));
    let concurrent = async {
        entered.await.unwrap();
        assert_eq!(
            f.apply("eth0", "networkmanager").await,
            Err("org.niti.error.Conflict".into())
        );
        assert_eq!(
            f.direct(&f.nm, &format!("nm:{DEVICE}")).await,
            ApiError::Conflict.code()
        );
        f.apply("eth1", "networkd").await.unwrap();
        release.send(()).unwrap();
    };
    let (first, ()) = tokio::join!(f.apply("eth0", "networkmanager"), concurrent);
    first.unwrap();
    assert_eq!(*f.calls.writes.lock().unwrap(), [DEVICE, LINK1]);
}

#[tokio::test]
async fn only_unknown_outcomes_quarantine_the_dispatched_link() {
    let f = Harness::start(true, uid()).await;
    for (error, expected) in [
        (
            fdo::Error::Failed("refused".into()),
            "org.niti.error.Failed",
        ),
        (
            fdo::Error::ServiceUnknown("unavailable".into()),
            "org.niti.error.ServiceUnavailable",
        ),
        (
            fdo::Error::NoReply("lost".into()),
            "org.niti.error.ServiceUnavailable",
        ),
    ] {
        *f.calls.rejection.lock().unwrap() = Some(error);
        assert_eq!(
            f.apply("eth0", "networkmanager").await,
            Err(expected.into())
        );
    }
    assert_eq!(
        f.direct(&f.nm, &format!("nm:{DEVICE}")).await,
        ApiError::Conflict.code()
    );
    f.apply("eth1", "networkd").await.unwrap();
    assert_eq!(
        *f.calls.writes.lock().unwrap(),
        [DEVICE, DEVICE, DEVICE, LINK1]
    );
}

struct FixtureTransfers {
    result: ApiError,
    affected: String,
    seen: Mutex<Vec<(String, String)>>,
}

#[async_trait::async_trait]
impl TransferCoordinator for FixtureTransfers {
    fn idle_for(
        &self,
        _bus: &zbus::Connection,
        _config: &NetworkProviderConfig,
        interface: &str,
        link_identity: &str,
    ) -> Result<(), ApiError> {
        self.seen
            .lock()
            .unwrap()
            .push((interface.to_owned(), link_identity.to_owned()));
        if interface == self.affected {
            Err(self.result)
        } else {
            Ok(())
        }
    }

    async fn stage(
        &self,
        _bus: &zbus::Connection,
        _config: &NetworkProviderConfig,
        _serial: u64,
        _token: &str,
        _binding: crate::ownership::Binding,
    ) -> Result<(), ApiError> {
        Err(ApiError::NotInstalled)
    }

    async fn finish(
        &self,
        _bus: &zbus::Connection,
        _config: &NetworkProviderConfig,
        _serial: u64,
        _token: &str,
        _committed: bool,
    ) -> Result<(), ApiError> {
        Err(ApiError::NotInstalled)
    }
}

#[tokio::test]
async fn pending_transfer_on_one_link_does_not_block_reconfigure_on_another() {
    let transfers = Arc::new(FixtureTransfers {
        result: ApiError::Conflict,
        affected: "eth0".into(),
        seen: Mutex::new(Vec::new()),
    });
    let coordinator: Arc<dyn TransferCoordinator> = transfers.clone();
    let f = Harness::start_with_transfers(true, uid(), Some(coordinator)).await;
    assert_eq!(
        f.apply("eth0", "networkmanager").await,
        Err("org.niti.error.Conflict".into())
    );
    f.apply("eth1", "networkd").await.unwrap();
    assert_eq!(
        transfers.seen.lock().unwrap().as_slice(),
        [
            ("eth0".to_owned(), format!("nm:{DEVICE}")),
            (
                "eth1".to_owned(),
                "netd:22:/org/freedesktop/network1/link/_22".to_owned()
            ),
        ]
    );
    assert_eq!(*f.calls.writes.lock().unwrap(), [LINK1]);
}

#[tokio::test]
async fn held_transfer_journal_does_not_block_reconfigure() {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let coordinator: Arc<dyn TransferCoordinator> =
        Arc::new(Transfers::fixture(dir.path()).unwrap());
    let f = Harness::start_with_transfers(true, uid(), Some(coordinator)).await;
    f.apply("eth0", "networkmanager").await.unwrap();
    f.apply("eth1", "networkd").await.unwrap();
    assert_eq!(*f.calls.writes.lock().unwrap(), [DEVICE, LINK1]);
}

#[tokio::test]
async fn corrupt_transfer_journal_blocks_reconfigure_on_every_link() {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let record = dir.path().join("journal.json");
    fs::write(
        &record,
        br#"{"version":2,"serial":1,"token":"00000000-0000-0000-0000-000000000001","status":{"Settled":{"committed":false}}}"#,
    )
    .unwrap();
    fs::set_permissions(&record, fs::Permissions::from_mode(0o600)).unwrap();
    let coordinator: Arc<dyn TransferCoordinator> = Arc::new(Transfers::fixture(dir.path()).unwrap());
    let f = Harness::start_with_transfers(true, uid(), Some(coordinator)).await;
    for (interface, provider) in [("eth0", "networkmanager"), ("eth1", "networkd")] {
        assert_eq!(
            f.apply(interface, provider).await,
            Err("org.niti.error.Failed".into())
        );
    }
    assert!(f.calls.writes.lock().unwrap().is_empty());
}
