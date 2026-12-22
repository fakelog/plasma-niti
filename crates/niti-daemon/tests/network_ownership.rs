use std::{
    collections::HashMap,
    fs,
    future::Future,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use futures::StreamExt;
use niti_core::{
    providers::{LinkCapabilities, Manifest, PROVIDER_CONTRACT},
    ApiError, DaemonApi, EthernetBackend, InterfaceClaim, InterfaceOwnership, OwnershipState,
    StateManager, SYSTEM_AGENT_PATH, SYSTEM_AGENT_SERVICE,
};
use niti_daemon::{
    api::Dictionary,
    authorization::Authorizer,
    network::{
        builtin_provider_id, register_builtin_providers, AdmissionAuthorization, EthernetAdmission,
        EthernetOwnership, NetworkObserver, NetworkProviderConfig, Observation, ObservedIdentity,
    },
};
use tokio::{sync::oneshot, time::timeout};
use zbus::{interface, message::Type, Connection, MatchRule, MessageStream, OwnedObjectPath};

#[path = "network_ownership/execution.rs"]
mod execution;
#[path = "network_ownership/policy.rs"]
mod policy;
#[path = "common/private_bus.rs"]
mod private_bus;
#[path = "common/profile.rs"]
mod profile;

const NM_NAME: &str = "org.freedesktop.NetworkManager";
const NETD_NAME: &str = "org.freedesktop.network1";
const NM_MANAGER_PATH: &str = "/org/freedesktop/NetworkManager";
const NETD_MANAGER_PATH: &str = "/org/freedesktop/network1";
const NM_DEVICE: &str = "/org/freedesktop/NetworkManager/Devices/1";
const OTHER_DEVICE: &str = "/org/freedesktop/NetworkManager/Devices/2";
const NETD_LINK: &str = "/org/freedesktop/network1/link/_22";
const OTHER_LINK: &str = "/org/freedesktop/network1/link/_11";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const PEER: &str = "org.freedesktop.DBus.Peer";
const WAIT: Duration = Duration::from_secs(5);

async fn connect(address: &str) -> Connection {
    zbus::connection::Builder::address(address)
        .build()
        .await
        .unwrap()
}

async fn method_calls(peer: &Connection) -> MessageStream {
    let rule = MatchRule::builder()
        .msg_type(Type::MethodCall)
        .build()
        .unwrap();
    MessageStream::for_match_rule(rule, peer, None)
        .await
        .unwrap()
}

async fn ping(sender: &Connection, peer: &Connection) {
    sender
        .call_method(
            Some(peer.unique_name().unwrap().as_str()),
            "/",
            Some(PEER),
            "Ping",
            &(),
        )
        .await
        .unwrap();
}

async fn assert_read_only(
    observer: &Connection,
    peer: &Connection,
    mut calls: MessageStream,
    enumeration: (&str, &str),
) {
    // The same sender's Ping fences even calls rejected by the object server.
    ping(observer, peer).await;
    let mut enumerated = false;
    let mut read_properties = false;
    loop {
        let message = timeout(WAIT, calls.next()).await.unwrap().unwrap().unwrap();
        let header = message.header();
        assert_ne!(header.path().unwrap().as_str(), SYSTEM_AGENT_PATH);
        assert_eq!(
            header.sender().unwrap().as_str(),
            observer.unique_name().unwrap().as_str()
        );
        match (
            header.interface().unwrap().as_str(),
            header.member().unwrap().as_str(),
        ) {
            (PEER, "Ping") => break,
            (PROPERTIES, "GetAll") => read_properties = true,
            method if method == enumeration => enumerated = true,
            method => panic!("unexpected provider call: {method:?}"),
        }
    }
    assert!(enumerated && read_properties);
}

async fn property_changed(sender: &Connection, path: &str, interface: &str, key: &str) {
    sender
        .emit_signal(
            None::<&str>,
            path,
            PROPERTIES,
            "PropertiesChanged",
            &(
                interface,
                HashMap::<String, zbus::OwnedVariant>::new(),
                vec![key.to_owned()],
            ),
        )
        .await
        .unwrap();
}

async fn device_removed(sender: &Connection, path: &str) {
    sender
        .emit_signal(
            None::<&str>,
            NM_MANAGER_PATH,
            NM_NAME,
            "DeviceRemoved",
            &OwnedObjectPath::try_from(path).unwrap(),
        )
        .await
        .unwrap();
}

#[derive(Clone)]
struct NmDevice {
    iface: String,
    kind: u32,
    managed: bool,
}

#[derive(Default)]
struct NmFixture {
    devices: Mutex<Vec<(String, NmDevice)>>,
}

impl NmFixture {
    fn add(&self, path: &str, iface: &str, kind: u32, managed: bool) {
        self.devices.lock().unwrap().push((
            path.to_owned(),
            NmDevice {
                iface: iface.to_owned(),
                kind,
                managed,
            },
        ));
    }

    fn replace(&self, path: &str, iface: &str, kind: u32, managed: bool) {
        let mut devices = self.devices.lock().unwrap();
        devices.retain(|(candidate, _)| candidate != path);
        devices.push((
            path.to_owned(),
            NmDevice {
                iface: iface.to_owned(),
                kind,
                managed,
            },
        ));
    }

    fn remove(&self, path: &str) {
        self.devices
            .lock()
            .unwrap()
            .retain(|(candidate, _)| candidate != path);
    }
}

struct NmManager {
    fixture: Arc<NmFixture>,
}

#[interface(name = "org.freedesktop.NetworkManager")]
impl NmManager {
    async fn get_devices(&self) -> Vec<OwnedObjectPath> {
        self.fixture
            .devices
            .lock()
            .unwrap()
            .iter()
            .map(|(path, _)| OwnedObjectPath::try_from(path.as_str()).unwrap())
            .collect()
    }
}

struct NmDeviceObject {
    fixture: Arc<NmFixture>,
    path: String,
}

#[interface(name = "org.freedesktop.NetworkManager.Device")]
impl NmDeviceObject {
    #[zbus(property)]
    fn interface(&self) -> String {
        self.lookup().iface
    }

    #[zbus(property)]
    fn device_type(&self) -> u32 {
        self.lookup().kind
    }

    #[zbus(property)]
    fn managed(&self) -> bool {
        self.lookup().managed
    }
}

impl NmDeviceObject {
    fn lookup(&self) -> NmDevice {
        self.fixture
            .devices
            .lock()
            .unwrap()
            .iter()
            .find(|(path, _)| path == &self.path)
            .map(|(_, device)| device.clone())
            .unwrap_or(NmDevice {
                iface: String::new(),
                kind: 0,
                managed: false,
            })
    }
}

#[derive(Default)]
struct NetdFixture {
    links: Mutex<Vec<(i32, String, String, String)>>,
    hold: Mutex<Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>>,
}

impl NetdFixture {
    fn hold_list_links(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (started, entered) = oneshot::channel();
        let (release, resume) = oneshot::channel();
        *self.hold.lock().unwrap() = Some((started, resume));
        (entered, release)
    }

    async fn serve(self: &Arc<Self>, connection: &Connection) {
        connection
            .object_server()
            .at(
                NETD_MANAGER_PATH,
                NetdManager {
                    fixture: self.clone(),
                },
            )
            .await
            .unwrap();
    }

    async fn serve_link(self: &Arc<Self>, connection: &Connection, path: &str) {
        connection
            .object_server()
            .at(
                path,
                NetdLinkObject {
                    fixture: self.clone(),
                    path: path.to_owned(),
                },
            )
            .await
            .unwrap();
    }

    fn add(&self, index: i32, iface: &str, path: &str, admin: &str) {
        self.links.lock().unwrap().push((
            index,
            iface.to_owned(),
            path.to_owned(),
            admin.to_owned(),
        ));
    }

    fn replace(&self, index: i32, iface: &str, path: &str, admin: &str) {
        let mut links = self.links.lock().unwrap();
        links.retain(|(candidate, _, _, _)| *candidate != index);
        links.push((index, iface.to_owned(), path.to_owned(), admin.to_owned()));
    }

    fn remove(&self, index: i32) {
        self.links
            .lock()
            .unwrap()
            .retain(|(candidate, _, _, _)| *candidate != index);
    }
}

struct NetdManager {
    fixture: Arc<NetdFixture>,
}

#[interface(name = "org.freedesktop.network1.Manager")]
impl NetdManager {
    async fn list_links(&self) -> Vec<(i32, String, OwnedObjectPath)> {
        let hold = self.fixture.hold.lock().unwrap().take();
        if let Some((started, resume)) = hold {
            started.send(()).unwrap();
            resume.await.unwrap();
        }
        self.fixture
            .links
            .lock()
            .unwrap()
            .iter()
            .map(|(index, iface, path, _)| {
                (
                    *index,
                    iface.clone(),
                    OwnedObjectPath::try_from(path.as_str()).unwrap(),
                )
            })
            .collect()
    }
}

struct NetdLinkObject {
    fixture: Arc<NetdFixture>,
    path: String,
}

#[interface(name = "org.freedesktop.network1.Link")]
impl NetdLinkObject {
    #[zbus(property)]
    fn administrative_state(&self) -> String {
        self.fixture
            .links
            .lock()
            .unwrap()
            .iter()
            .find(|(_, _, path, _)| path == &self.path)
            .map(|(_, _, _, admin)| admin.clone())
            .unwrap_or_else(|| "unavailable".into())
    }
}

struct Fixture {
    bus: private_bus::PrivateBus,
    nm_conn: Connection,
    netd_conn: Connection,
    observer_conn: Connection,
    nm: Arc<NmFixture>,
    netd: Arc<NetdFixture>,
    api: Arc<DaemonApi>,
    state_dir: tempfile::TempDir,
    config_dir: tempfile::TempDir,
    root: PathBuf,
    ownership: EthernetOwnership,
}

impl Fixture {
    async fn public_api(&self) -> zbus::Proxy<'static> {
        niti_daemon::register_interfaces(
            self.observer_conn.clone(),
            self.api.clone(),
            Arc::new(private_bus::NoAgent),
            Authorizer::mock(false),
            "M1".into(),
            None,
        )
        .await
        .unwrap();
        zbus::Proxy::new_owned(
            connect(&self.bus.address()).await,
            self.observer_conn.unique_name().unwrap().clone(),
            niti_daemon::OBJECT_PATH,
            "org.niti.v1.Connection",
        )
        .await
        .unwrap()
    }

    async fn register_with_ethernet(
        &self,
        agent: Arc<dyn niti_core::AgentClient>,
        authorizer: Authorizer,
    ) {
        niti_daemon::register_interfaces_with_ethernet(
            self.observer_conn.clone(),
            self.api.clone(),
            agent,
            authorizer,
            "M1".into(),
            None,
            self.ownership.clone(),
        )
        .await
        .unwrap();
    }

    async fn start() -> Self {
        Self::with_state(private_bus::isolated_temp_dir().unwrap()).await
    }

    async fn with_state(state_dir: tempfile::TempDir) -> Self {
        let bus = private_bus::PrivateBus::start();
        let address = bus.address();
        let nm_conn = connect(&address).await;
        let netd_conn = connect(&address).await;
        let observer_conn = connect(&address).await;
        let nm = Arc::new(NmFixture::default());
        let netd = Arc::new(NetdFixture::default());
        nm_conn
            .object_server()
            .at(
                NM_MANAGER_PATH,
                NmManager {
                    fixture: nm.clone(),
                },
            )
            .await
            .unwrap();
        netd.serve(&netd_conn).await;
        let config_dir = private_bus::isolated_temp_dir().unwrap();
        fs::set_permissions(config_dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let api = Arc::new(DaemonApi::new(Arc::new(
            StateManager::new(Some(state_dir.path().to_string_lossy().into_owned()))
                .await
                .unwrap(),
        )));
        let uid = rustix::process::geteuid().as_raw();
        let root = config_dir.path().join("network.json");
        let ownership = EthernetOwnership::fixture(
            api.clone(),
            observer_conn.clone(),
            NetworkProviderConfig::fixture(config_dir.path().to_path_buf(), uid),
            state_dir.path().join("net"),
        );
        nm_conn.request_name(NM_NAME).await.unwrap();
        netd_conn.request_name(NETD_NAME).await.unwrap();
        Self {
            bus,
            nm_conn,
            netd_conn,
            observer_conn,
            nm,
            netd,
            api,
            state_dir,
            config_dir,
            root,
            ownership,
        }
    }

    fn configure(&self, entries: serde_json::Value) {
        fs::write(&self.root, entries.to_string()).unwrap();
        fs::set_permissions(&self.root, fs::Permissions::from_mode(0o644)).unwrap();
    }

    async fn pair() -> Self {
        let fixture = Self::start().await;
        for (interface, index) in [("eth0", 11), ("eth1", 22)] {
            let device = fixture.state_dir.path().join("net").join(interface);
            fs::create_dir_all(device.join("device")).unwrap();
            fs::write(device.join("type"), "1\n").unwrap();
            fs::write(device.join("ifindex"), format!("{index}\n")).unwrap();
        }
        fixture.add_nm_device_object(NM_DEVICE).await;
        fixture.nm.add(NM_DEVICE, "eth0", 1, true);
        fixture.netd.serve_link(&fixture.netd_conn, NETD_LINK).await;
        fixture.netd.add(22, "eth1", NETD_LINK, "configured");
        fixture.configure(serde_json::json!([
            {"interface": "eth0", "provider_id": "networkmanager", "backend": "networkmanager"},
            {"interface": "eth1", "provider_id": "networkd", "backend": "networkd"}
        ]));
        fixture
    }

    async fn add_nm_device_object(&self, path: &str) {
        self.nm_conn
            .object_server()
            .at(
                path,
                NmDeviceObject {
                    fixture: self.nm.clone(),
                    path: path.to_owned(),
                },
            )
            .await
            .unwrap();
    }

    fn register_routes(&self) {
        self.register_route("networkmanager", "builtin:networkmanager", "ether");
        self.register_route("networkd", "builtin:networkd", "ether");
    }

    fn register_route(&self, id: &str, identity: &str, kind: &str) {
        let caps = LinkCapabilities {
            operations: ["connect".to_owned(), "disconnect".to_owned()].into(),
            lifecycle: Default::default(),
        };
        self.api
            .providers()
            .register(Manifest {
                id: id.to_owned(),
                identity: identity.into(),
                contract: PROVIDER_CONTRACT.into(),
                minors: [0].into(),
                declared: [(kind.to_owned(), caps.clone())].into(),
                routes: [(kind.to_owned(), caps.clone())].into(),
            })
            .unwrap();
        let instance = self.api.providers().bind(id, identity).unwrap();
        self.api
            .providers()
            .update(&instance, 0, 1, [(kind.to_owned(), caps)].into())
            .unwrap();
    }

    fn observer(&self) -> NetworkObserver {
        NetworkObserver::fixture(
            self.observer_conn.clone(),
            self.state_dir.path().join("net"),
        )
    }

    async fn row(&self, interface: &str) -> InterfaceOwnership {
        self.api
            .state()
            .interface_ownership(interface)
            .await
            .unwrap()
    }

    async fn admit(
        &self,
        interface: &str,
        backend: EthernetBackend,
        token: &str,
    ) -> Result<InterfaceClaim, ApiError> {
        EthernetAdmission::new(&self.api)
            .admit(
                interface,
                builtin_provider_id(backend),
                backend,
                "connect",
                AdmissionAuthorization::Authorized,
                token,
            )
            .await
    }

    async fn claim(&self, claim: &InterfaceClaim) -> Result<InterfaceClaim, ApiError> {
        self.api.state().validate_network_claim(claim).await
    }

    async fn assert_preserved(&self, before: &InterfaceOwnership, claim: &InterfaceClaim) {
        timeout(WAIT, async {
            loop {
                match self.claim(claim).await {
                    Err(ApiError::Conflict) => tokio::task::yield_now().await,
                    result => {
                        assert_eq!(result.unwrap(), *claim);
                        break;
                    }
                }
            }
        })
        .await
        .expect("noncompeting provider left the unrelated claim suspended");
        assert_eq!(self.row(&before.interface).await, *before);
    }

    async fn competing_networkd(&self) -> (Connection, Arc<NetdFixture>) {
        self.netd_conn.release_name(NETD_NAME).await.unwrap();
        let newcomer = connect(&self.bus.address()).await;
        let netd = Arc::new(NetdFixture::default());
        netd.serve(&newcomer).await;
        netd.serve_link(&newcomer, OTHER_LINK).await;
        netd.add(11, "eth0", OTHER_LINK, "configured");
        (newcomer, netd)
    }

    async fn invalidated_after(&self, before: &InterfaceOwnership) -> InterfaceOwnership {
        timeout(WAIT, async {
            loop {
                let row = self.row(&before.interface).await;
                if row.generation > before.generation && row.state == OwnershipState::Invalidated {
                    return row;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("monitor did not invalidate the affected generation")
    }

    async fn refresh_during(
        &self,
        change: impl Future<Output = ()>,
    ) -> Result<InterfaceOwnership, ApiError> {
        // ListLinks is reached after the NM device snapshot, before the final owner check.
        let (entered, release) = self.netd.hold_list_links();
        let (result, ()) = tokio::join!(self.ownership.refresh("eth0"), async {
            timeout(WAIT, entered)
                .await
                .expect("ListLinks not reached")
                .unwrap();
            change.await;
            release.send(()).unwrap();
        });
        result
    }
}

async fn public_owners(proxy: &zbus::Proxy<'_>) -> HashMap<String, String> {
    let caps: Dictionary = proxy.call("GetCapabilities", &()).await.unwrap();
    let owners = &caps["ethernet_ownership"];
    assert_eq!(owners.value_signature().to_string(), "a{ss}");
    owners.clone().try_into().unwrap()
}

async fn expect_owner(
    events: &mut (impl futures::Stream<Item = zbus::Message> + Unpin),
    name: &str,
    owner: Option<&str>,
) {
    let signal = timeout(WAIT, events.next()).await.unwrap().unwrap();
    let body: Dictionary = signal.body().deserialize().unwrap();
    let text = |key: &str| zbus::Str::try_from(body[key].clone()).unwrap();
    assert_eq!(text("link_name").as_str(), name);
    match owner {
        Some(id) => {
            assert_eq!(text("change").as_str(), "verified");
            assert_eq!(text("provider_id").as_str(), id);
        }
        None => {
            assert_eq!(text("change").as_str(), "withdrawn");
            assert!(!body.contains_key("provider_id"));
        }
    }
}

#[tokio::test]
async fn public_ownership_tracks_commits_without_synthesizing_links() {
    let fixture = Fixture::pair().await;
    let _builtins = register_builtin_providers(&fixture.api).unwrap();
    let proxy = fixture.public_api().await;
    let mut events = proxy.receive_signal("OwnershipChanged").await.unwrap();
    assert!(public_owners(&proxy).await.is_empty());
    fixture.ownership.reload_config().await.unwrap();
    let both = HashMap::from([
        ("eth0".into(), "networkmanager".into()),
        ("eth1".into(), "networkd".into()),
    ]);
    assert_eq!(public_owners(&proxy).await, both);
    let links: Vec<Dictionary> = proxy.call("ListLinks", &()).await.unwrap();
    assert!(links.is_empty());
    expect_owner(&mut events, "eth0", Some("networkmanager")).await;
    expect_owner(&mut events, "eth1", Some("networkd")).await;

    fixture.ownership.reload_config().await.unwrap();
    let state = fixture.api.state();
    let checks = state
        .begin_network_rechecks(EthernetBackend::Networkd, Some(OTHER_LINK), true)
        .await
        .unwrap();
    assert_eq!(checks.len(), 2);
    assert!(public_owners(&proxy).await.is_empty());
    expect_owner(&mut events, "eth0", None).await;
    expect_owner(&mut events, "eth1", None).await;
    for (row, check) in checks {
        state.finish_network_recheck(check, true).await.unwrap();
        expect_owner(&mut events, &row.interface, Some(&both[&row.interface])).await;
    }
    assert_eq!(public_owners(&proxy).await, both);
    fixture.api.providers().remove("networkmanager").unwrap();
    fixture.register_route("networkmanager", "builtin:networkmanager", "ether");
    assert!(!public_owners(&proxy).await.contains_key("eth0"));
    fixture.ownership.refresh("eth0").await.unwrap();
    assert_eq!(public_owners(&proxy).await, both);
    expect_owner(&mut events, "eth0", None).await;
    expect_owner(&mut events, "eth0", Some("networkmanager")).await;
}

async fn restart_owners(fixture: &Fixture, phase: &str) -> HashMap<String, String> {
    use futures::FutureExt;

    let proxy = fixture.public_api().await;
    let rule = MatchRule::builder()
        .msg_type(Type::MethodCall)
        .member("GetCapabilities")
        .build()
        .unwrap();
    let mut calls = MessageStream::for_match_rule(rule, &fixture.observer_conn, None)
        .await
        .unwrap();
    timeout(WAIT, public_owners(&proxy)).await.unwrap_or_else(|_| {
        let delivery = match calls.next().now_or_never() {
            Some(Some(Ok(_))) => "observed on server connection",
            Some(Some(Err(_))) => "server stream error",
            Some(None) => "server stream closed",
            None => "not observed on server connection",
        };
        panic!("GetCapabilities timed out {phase} restart: {delivery}");
    })
}

#[tokio::test]
async fn restarted_daemon_does_not_publish_persisted_ownership() {
    let dir = {
        let fixture = Fixture::pair().await;
        let _builtins = register_builtin_providers(&fixture.api).unwrap();
        fixture.ownership.reload_config().await.unwrap();
        let before = restart_owners(&fixture, "before").await;
        assert_eq!(before.len(), 2);
        fixture.state_dir
    };
    let restarted = Fixture::with_state(dir).await;
    let _providers = register_builtin_providers(&restarted.api).unwrap();
    let after = restart_owners(&restarted, "after").await;
    assert!(after.is_empty());
}

#[tokio::test]
async fn ethernet_observation_preserves_same_named_wifi_and_vpn_links() {
    let fixture = Fixture::pair().await;
    let _builtins = register_builtin_providers(&fixture.api).unwrap();
    let proxy = fixture.public_api().await;
    let state = fixture.api.state();
    let vpn = profile::make_test_profile("eth1", "VPN");
    state
        .save_profile(&vpn, &niti_core::OperationId::new())
        .await
        .unwrap();
    state
        .start_connect("eth1", &vpn.id, &niti_core::OperationId::new())
        .await
        .unwrap();
    state
        .start_wifi_connect("eth0", "fixture", &niti_core::OperationId::new())
        .await
        .unwrap();
    let before: Vec<Dictionary> = proxy.call("ListLinks", &()).await.unwrap();
    assert_eq!(before.len(), 2);
    fixture.ownership.reload_config().await.unwrap();
    assert_eq!(public_owners(&proxy).await.len(), 2);
    let after: Vec<Dictionary> = proxy.call("ListLinks", &()).await.unwrap();
    assert_eq!(before, after);
    for row in before {
        let name = zbus::Str::try_from(row["link_name"].clone()).unwrap();
        let link: Dictionary = proxy.call("GetLink", &(name.as_str(),)).await.unwrap();
        assert_eq!(link, row);
    }
}

#[tokio::test]
async fn builtins_verify_both_interfaces_without_advertising_connect() {
    let fixture = Fixture::pair().await;
    let _builtins = register_builtin_providers(&fixture.api).unwrap();
    let snapshot = fixture.ownership.reload_config().await.unwrap();
    assert_eq!(snapshot.len(), 2);
    let providers = fixture.api.providers().snapshot().unwrap();
    for (interface, id, backend, service, link) in [
        (
            "eth0",
            "networkmanager",
            EthernetBackend::NetworkManager,
            &fixture.nm_conn,
            format!("nm:{NM_DEVICE}"),
        ),
        (
            "eth1",
            "networkd",
            EthernetBackend::Networkd,
            &fixture.netd_conn,
            format!("netd:22:{NETD_LINK}"),
        ),
    ] {
        let row = snapshot
            .iter()
            .find(|row| row.interface == interface)
            .unwrap();
        assert_eq!(row.state, OwnershipState::Verified);
        assert_eq!(row.configured_provider_id.as_deref(), Some(id));
        assert_eq!(row.verified_provider_id.as_deref(), Some(id));
        assert_eq!(row.configured_backend, Some(backend));
        assert_eq!(row.verified_backend, Some(backend));
        assert_eq!(row.link_identity.as_deref(), Some(link.as_str()));
        assert_eq!(
            row.service_owner.as_deref(),
            Some(service.unique_name().unwrap().as_str())
        );
        assert_eq!(
            providers[id].declared["ether"].operations,
            ["reconfigure".to_owned(), "transfer".to_owned()].into()
        );
        assert_eq!(providers[id].implemented, providers[id].declared);
        assert!(providers[id].implemented["ether"].lifecycle.is_empty());
        assert_eq!(
            fixture
                .admit(interface, backend, interface)
                .await
                .unwrap_err(),
            ApiError::ServiceUnavailable
        );
    }
}

#[tokio::test]
async fn separate_backends_and_interfaces_verify_and_admit_read_only() {
    let fixture = Fixture::pair().await;
    fixture.register_routes();
    fixture
        .nm_conn
        .request_name(SYSTEM_AGENT_SERVICE)
        .await
        .unwrap();
    let nm_calls = method_calls(&fixture.nm_conn).await;
    let netd_calls = method_calls(&fixture.netd_conn).await;
    fixture.ownership.reload_config().await.unwrap();
    let admission = EthernetAdmission::new(&fixture.api);
    assert_eq!(
        admission
            .admit(
                "eth0",
                "networkmanager",
                EthernetBackend::NetworkManager,
                "connect",
                AdmissionAuthorization::Denied,
                "denied-token",
            )
            .await
            .unwrap_err(),
        ApiError::AuthRequired
    );
    assert_eq!(
        fixture
            .admit("eth0", EthernetBackend::Networkd, "wrong-backend")
            .await
            .unwrap_err(),
        ApiError::Conflict
    );
    assert_eq!(
        admission
            .admit(
                "eth0",
                "networkmanager",
                EthernetBackend::NetworkManager,
                "renew",
                AdmissionAuthorization::Authorized,
                "unsupported",
            )
            .await
            .unwrap_err(),
        ApiError::ServiceUnavailable
    );
    let claim_nm = fixture
        .admit("eth0", EthernetBackend::NetworkManager, "nm-token")
        .await
        .unwrap();
    let claim_netd = fixture
        .admit("eth1", EthernetBackend::Networkd, "netd-token")
        .await
        .unwrap();
    assert_eq!(fixture.claim(&claim_nm).await.unwrap(), claim_nm);
    assert_eq!(fixture.claim(&claim_netd).await.unwrap(), claim_netd);
    assert_eq!(
        fixture
            .admit("eth0", EthernetBackend::NetworkManager, "second")
            .await
            .unwrap_err(),
        ApiError::Conflict
    );
    assert_read_only(
        &fixture.observer_conn,
        &fixture.nm_conn,
        nm_calls,
        (NM_NAME, "GetDevices"),
    )
    .await;
    assert_read_only(
        &fixture.observer_conn,
        &fixture.netd_conn,
        netd_calls,
        ("org.freedesktop.network1.Manager", "ListLinks"),
    )
    .await;
}

#[tokio::test]
async fn ambiguous_objects_and_unmanaged_or_wrong_type_devices_do_not_verify() {
    let fixture = Fixture::pair().await;
    let _builtins = register_builtin_providers(&fixture.api).unwrap();
    fixture.ownership.reload_config().await.unwrap();
    let eth0 = fixture.row("eth0").await;
    assert_eq!(eth0.state, OwnershipState::Verified);
    fixture.netd.add(11, "eth0", NETD_LINK, "configured");
    let duplicate = fixture.ownership.refresh("eth1").await.unwrap();
    assert_eq!(duplicate.state, OwnershipState::Conflict);
    fixture.netd.remove(11);
    fixture.netd.replace(22, "eth1", NETD_LINK, "unmanaged");
    let refreshed = fixture.ownership.refresh("eth1").await.unwrap();
    assert_eq!(refreshed.state, OwnershipState::Unresolved);
    assert_eq!(fixture.row("eth0").await, eth0);

    fixture.add_nm_device_object(OTHER_DEVICE).await;
    fixture.nm.add(OTHER_DEVICE, "eth0", 1, true);
    let ambiguous = fixture.ownership.refresh("eth0").await.unwrap();
    assert_eq!(ambiguous.state, OwnershipState::Conflict);
    assert_eq!(
        fixture.observer().observe("eth0").await,
        Observation::Conflict
    );
    fixture.nm.remove(OTHER_DEVICE);
    fixture.nm.replace(NM_DEVICE, "eth0", 2, true);
    let wrong_type = fixture.ownership.refresh("eth0").await.unwrap();
    assert_eq!(wrong_type.state, OwnershipState::Conflict);
    fixture.nm.replace(NM_DEVICE, "eth0", 1, false);
    let unmanaged = fixture.ownership.refresh("eth0").await.unwrap();
    assert_eq!(unmanaged.state, OwnershipState::Unresolved);
}

#[tokio::test]
async fn unchanged_reload_and_changes_to_one_interface_preserve_the_other_claim() {
    let fixture = Fixture::pair().await;
    fixture.register_routes();
    let before = fixture.ownership.reload_config().await.unwrap();
    let eth1 = fixture.row("eth1").await;
    let nm = fixture
        .admit("eth0", EthernetBackend::NetworkManager, "nm")
        .await
        .unwrap();
    let netd = fixture
        .admit("eth1", EthernetBackend::Networkd, "netd")
        .await
        .unwrap();
    assert_eq!(fixture.ownership.reload_config().await.unwrap(), before);
    assert_eq!(fixture.claim(&nm).await.unwrap(), nm);
    assert_eq!(fixture.claim(&netd).await.unwrap(), netd);
    fixture.configure(serde_json::json!([
        {"interface": "eth0", "provider_id": "networkd", "backend": "networkd"},
        {"interface": "eth1", "provider_id": "networkd", "backend": "networkd"}
    ]));
    fixture.ownership.reload_config().await.unwrap();
    let mismatch = fixture.row("eth0").await;
    assert_eq!(mismatch.state, OwnershipState::Mismatch);
    assert_eq!(mismatch.configured_provider_id.as_deref(), Some("networkd"));
    assert_eq!(mismatch.verified_provider_id, None);
    assert!(mismatch.generation > nm.observation_generation);
    assert_eq!(fixture.claim(&nm).await.unwrap_err(), ApiError::NotFound);
    assert_eq!(fixture.row("eth1").await, eth1);
    assert_eq!(fixture.claim(&netd).await.unwrap(), netd);
    fixture.configure(serde_json::json!([
        {"interface": "eth1", "provider_id": "networkd", "backend": "networkd"}
    ]));
    fixture.ownership.reload_config().await.unwrap();
    let removed = fixture.row("eth0").await;
    assert_eq!(removed.state, OwnershipState::Unconfigured);
    assert!(removed.generation > mismatch.generation);
    assert_eq!(fixture.claim(&netd).await.unwrap(), netd);
}

#[tokio::test]
async fn invalid_config_revokes_claims_and_blocks_refresh_until_valid_reload() {
    let fixture = Fixture::pair().await;
    fixture.register_routes();
    fixture.ownership.reload_config().await.unwrap();
    let claim = fixture
        .admit("eth0", EthernetBackend::NetworkManager, "before")
        .await
        .unwrap();
    let malformed = fixture.root.with_extension("bad");
    fs::write(&malformed, b"{not json").unwrap();
    fs::set_permissions(&malformed, fs::Permissions::from_mode(0o644)).unwrap();
    fs::rename(&malformed, &fixture.root).unwrap();
    assert_eq!(
        fixture.ownership.reload_config().await.unwrap_err(),
        ApiError::InvalidArg
    );
    assert_eq!(fixture.claim(&claim).await.unwrap_err(), ApiError::NotFound);
    for interface in ["eth0", "eth1"] {
        let blocked = fixture.row(interface).await;
        assert_eq!(blocked.state, OwnershipState::Invalidated);
        assert_eq!(blocked.configured_provider_id, None);
        assert_eq!(blocked.verified_provider_id, None);
        assert_eq!(
            fixture.ownership.refresh(interface).await.unwrap_err(),
            ApiError::Conflict
        );
        assert_eq!(fixture.row(interface).await, blocked);
    }
    fixture.configure(serde_json::json!([
        {"interface": "eth0", "provider_id": "networkmanager", "backend": "networkmanager"}
    ]));
    fixture.ownership.reload_config().await.unwrap();
    assert_eq!(fixture.row("eth0").await.state, OwnershipState::Verified);
}

#[tokio::test]
async fn monitor_ignores_foreign_signals_and_revokes_only_the_changed_device() {
    let fixture = Fixture::pair().await;
    fixture.register_routes();
    let stranger = connect(&fixture.bus.address()).await;
    let monitor = fixture.ownership.start_monitor().await.unwrap();
    fixture.ownership.reload_config().await.unwrap();
    let eth0 = fixture.row("eth0").await;
    let eth1 = fixture.row("eth1").await;
    let claim = fixture
        .admit("eth0", EthernetBackend::NetworkManager, "device")
        .await
        .unwrap();
    device_removed(&stranger, NM_DEVICE).await;
    property_changed(
        &stranger,
        NM_DEVICE,
        "org.freedesktop.NetworkManager.Device",
        "Managed",
    )
    .await;
    stranger
        .emit_signal(
            None::<&str>,
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "NameOwnerChanged",
            &(NM_NAME, fixture.nm_conn.unique_name().unwrap().as_str(), ""),
        )
        .await
        .unwrap();
    // Fence the foreign signals on the bus, then in the monitor's own stream.
    ping(&stranger, &fixture.netd_conn).await;
    fixture.netd.replace(22, "eth1", NETD_LINK, "unmanaged");
    property_changed(
        &fixture.netd_conn,
        NETD_LINK,
        "org.freedesktop.network1.Link",
        "AdministrativeState",
    )
    .await;
    fixture.invalidated_after(&eth1).await;
    fixture.assert_preserved(&eth0, &claim).await;

    fixture.nm.remove(NM_DEVICE);
    device_removed(&fixture.nm_conn, NM_DEVICE).await;
    fixture.invalidated_after(&eth0).await;
    assert_eq!(
        fixture
            .admit("eth0", EthernetBackend::NetworkManager, "after-loss")
            .await
            .unwrap_err(),
        ApiError::Conflict
    );
    assert_eq!(fixture.claim(&claim).await.unwrap_err(), ApiError::NotFound);
    monitor.abort();
    assert!(monitor.await.unwrap_err().is_cancelled());
}

#[tokio::test]
async fn networkd_configuring_suspends_then_reconfirms_the_same_owner() {
    let fixture = Fixture::pair().await;
    fixture.configure(serde_json::json!([
        {"interface": "eth1", "provider_id": "networkd", "backend": "networkd"}
    ]));
    let _providers = register_builtin_providers(&fixture.api).unwrap();
    let proxy = fixture.public_api().await;
    let mut events = proxy.receive_signal("OwnershipChanged").await.unwrap();
    let monitor = fixture.ownership.start_monitor().await.unwrap();
    fixture.ownership.reload_config().await.unwrap();
    expect_owner(&mut events, "eth1", Some("networkd")).await;
    let before = fixture.row("eth1").await;

    fixture.netd.replace(22, "eth1", NETD_LINK, "configuring");
    property_changed(
        &fixture.netd_conn,
        NETD_LINK,
        "org.freedesktop.network1.Link",
        "AdministrativeState",
    )
    .await;
    expect_owner(&mut events, "eth1", None).await;
    expect_owner(&mut events, "eth1", Some("networkd")).await;
    assert_eq!(public_owners(&proxy).await["eth1"], "networkd");
    assert_eq!(fixture.row("eth1").await, before);
    monitor.abort();
    assert!(monitor.await.unwrap_err().is_cancelled());
}

#[tokio::test]
async fn pending_competitor_probe_blocks_validation_and_new_admission_before_reply() {
    let fixture = Fixture::pair().await;
    fixture.register_routes();
    let proxy = fixture.public_api().await;
    let (newcomer, netd) = fixture.competing_networkd().await;
    let monitor = fixture.ownership.start_monitor().await.unwrap();
    fixture.ownership.reload_config().await.unwrap();
    let before = fixture.row("eth0").await;
    let claim = fixture
        .admit("eth0", EthernetBackend::NetworkManager, "existing")
        .await
        .unwrap();
    assert_eq!(fixture.claim(&claim).await.unwrap(), claim);
    let (entered, release) = netd.hold_list_links();
    newcomer.request_name(NETD_NAME).await.unwrap();
    timeout(WAIT, entered)
        .await
        .expect("ListLinks not reached")
        .unwrap();

    let (validation, admission) = timeout(WAIT, async {
        assert!(!public_owners(&proxy).await.contains_key("eth0"));
        let validation = fixture.claim(&claim).await;
        // An occupied slot alone must not account for the second denial.
        let released = fixture
            .api
            .state()
            .release_network_claim(&claim)
            .await
            .unwrap();
        assert!(released || matches!(&validation, Err(ApiError::NotFound)));
        let admission = fixture
            .admit("eth0", EthernetBackend::NetworkManager, "during-probe")
            .await;
        (validation, admission)
    })
    .await
    .expect("claim checks waited for the held provider reply");
    release.send(()).unwrap();
    assert!(
        matches!(&validation, Err(ApiError::Conflict | ApiError::NotFound))
            && matches!(&admission, Err(ApiError::Conflict)),
        "held ListLinks: validation={:?}, admission={:?}",
        validation.map(|_| ()),
        admission.map(|_| ())
    );
    fixture.invalidated_after(&before).await;
    assert!(!public_owners(&proxy).await.contains_key("eth0"));
    monitor.abort();
    assert!(monitor.await.unwrap_err().is_cancelled());
}

#[tokio::test]
async fn networkmanager_alone_loses_its_claim_when_competing_networkd_appears() {
    let fixture = Fixture::pair().await;
    fixture.register_routes();
    let (newcomer, _netd) = fixture.competing_networkd().await;
    fixture.add_nm_device_object(OTHER_DEVICE).await;
    fixture.nm.add(OTHER_DEVICE, "eth1", 1, true);
    fixture.configure(serde_json::json!([
        {"interface": "eth0", "provider_id": "networkmanager", "backend": "networkmanager"},
        {"interface": "eth1", "provider_id": "networkmanager", "backend": "networkmanager"}
    ]));
    let monitor = fixture.ownership.start_monitor().await.unwrap();
    fixture.ownership.reload_config().await.unwrap();
    let before = fixture.row("eth0").await;
    assert_eq!(before.state, OwnershipState::Verified);
    assert_eq!(
        before.verified_backend,
        Some(EthernetBackend::NetworkManager)
    );
    let claim = fixture
        .admit("eth0", EthernetBackend::NetworkManager, "sole-owner")
        .await
        .unwrap();
    let other = fixture.row("eth1").await;
    let preserved = fixture
        .admit("eth1", EthernetBackend::NetworkManager, "unrelated")
        .await
        .unwrap();

    newcomer.request_name(NETD_NAME).await.unwrap();
    fixture.invalidated_after(&before).await;
    assert_eq!(fixture.claim(&claim).await.unwrap_err(), ApiError::NotFound);
    fixture.assert_preserved(&other, &preserved).await;
    assert_eq!(
        fixture.ownership.refresh("eth0").await.unwrap().state,
        OwnershipState::Conflict
    );
    monitor.abort();
    assert!(monitor.await.unwrap_err().is_cancelled());
}

#[tokio::test]
async fn competing_backend_claim_invalidates_the_existing_owner_of_that_interface() {
    let fixture = Fixture::pair().await;
    fixture.register_routes();
    fixture
        .netd
        .serve_link(&fixture.netd_conn, OTHER_LINK)
        .await;
    fixture.netd.add(11, "eth0", OTHER_LINK, "unmanaged");
    fixture.add_nm_device_object(OTHER_DEVICE).await;
    fixture.nm.add(OTHER_DEVICE, "eth1", 1, false);
    let monitor = fixture.ownership.start_monitor().await.unwrap();
    fixture.ownership.reload_config().await.unwrap();
    let eth0 = fixture.row("eth0").await;
    let eth1 = fixture.row("eth1").await;
    let nm = fixture
        .admit("eth0", EthernetBackend::NetworkManager, "nm")
        .await
        .unwrap();
    let netd = fixture
        .admit("eth1", EthernetBackend::Networkd, "netd")
        .await
        .unwrap();

    fixture.netd.replace(11, "eth0", OTHER_LINK, "configured");
    property_changed(
        &fixture.netd_conn,
        OTHER_LINK,
        "org.freedesktop.network1.Link",
        "AdministrativeState",
    )
    .await;
    fixture.invalidated_after(&eth0).await;
    assert_eq!(fixture.claim(&nm).await.unwrap_err(), ApiError::NotFound);
    fixture.assert_preserved(&eth1, &netd).await;
    assert_eq!(
        fixture.ownership.refresh("eth0").await.unwrap().state,
        OwnershipState::Conflict
    );

    fixture.nm.replace(OTHER_DEVICE, "eth1", 1, true);
    property_changed(
        &fixture.nm_conn,
        OTHER_DEVICE,
        "org.freedesktop.NetworkManager.Device",
        "Managed",
    )
    .await;
    fixture.invalidated_after(&eth1).await;
    assert_eq!(fixture.claim(&netd).await.unwrap_err(), ApiError::NotFound);
    assert_eq!(
        fixture.ownership.refresh("eth1").await.unwrap().state,
        OwnershipState::Conflict
    );
    monitor.abort();
    assert!(monitor.await.unwrap_err().is_cancelled());
}

#[tokio::test]
async fn unrelated_link_change_during_observation_does_not_strand_verified_ethernet() {
    let fixture = Fixture::pair().await;
    let _builtins = register_builtin_providers(&fixture.api).unwrap();
    let monitor = fixture.ownership.start_monitor().await.unwrap();
    fixture.ownership.reload_config().await.unwrap();
    let before = fixture.row("eth0").await;
    let changed = fixture.row("eth1").await;
    assert_eq!(before.state, OwnershipState::Verified);
    assert_eq!(changed.state, OwnershipState::Verified);

    let observation = fixture
        .refresh_during(async {
            let pending = fixture.row("eth0").await;
            assert_eq!(pending.state, OwnershipState::Observing);
            assert!(pending.generation > before.generation);
            fixture.netd.replace(22, "eth1", NETD_LINK, "unmanaged");
            property_changed(
                &fixture.netd_conn,
                NETD_LINK,
                "org.freedesktop.network1.Link",
                "AdministrativeState",
            )
            .await;
            fixture.invalidated_after(&changed).await;
        })
        .await;
    assert!(matches!(observation, Ok(_) | Err(ApiError::Conflict)));

    let recovered = timeout(WAIT, async {
        loop {
            let row = fixture.row("eth0").await;
            if row.state == OwnershipState::Verified && row.generation > before.generation {
                break row;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("unrelated networkd change left eth0 unverified without a caller reload");
    assert_eq!(recovered.verified_backend, before.verified_backend);
    assert_eq!(recovered.verified_provider_id, before.verified_provider_id);
    assert_eq!(recovered.service_owner, before.service_owner);
    assert_eq!(recovered.link_identity, before.link_identity);
    monitor.abort();
    assert!(monitor.await.unwrap_err().is_cancelled());
}

#[tokio::test]
async fn removing_another_device_during_observation_does_not_strand_ethernet() {
    let fixture = Fixture::pair().await;
    fixture.add_nm_device_object(OTHER_DEVICE).await;
    fixture.nm.add(OTHER_DEVICE, "eth2", 1, true);
    let _builtins = register_builtin_providers(&fixture.api).unwrap();
    let monitor = fixture.ownership.start_monitor().await.unwrap();
    fixture.ownership.reload_config().await.unwrap();
    let before = fixture.row("eth0").await;
    assert_eq!(before.state, OwnershipState::Verified);

    let result = fixture
        .refresh_during(async {
            let pending = fixture.row("eth0").await;
            assert_eq!(pending.state, OwnershipState::Observing);
            fixture.nm.remove(OTHER_DEVICE);
            device_removed(&fixture.nm_conn, OTHER_DEVICE).await;
            fixture.invalidated_after(&pending).await;
        })
        .await;
    assert!(matches!(result, Ok(_) | Err(ApiError::Conflict)));
    let after = fixture.row("eth0").await;
    assert_eq!(after.state, OwnershipState::Verified);
    assert!(after.generation > before.generation);
    assert_eq!(after.verified_provider_id, before.verified_provider_id);
    assert_eq!(after.service_owner, before.service_owner);
    assert_eq!(after.link_identity, before.link_identity);
    monitor.abort();
    assert!(monitor.await.unwrap_err().is_cancelled());
}

#[tokio::test]
async fn removal_seen_only_by_monitor_during_subscription_restarts_observation() {
    let fixture = Fixture::pair().await;
    let _builtins = register_builtin_providers(&fixture.api).unwrap();
    fixture.ownership.reload_config().await.unwrap();
    let before = fixture.row("eth0").await;
    let result = fixture
        .refresh_during(async {
            // A removal before the probe's subscription reaches only the monitor.
            let pending = fixture.row("eth0").await;
            fixture
                .api
                .state()
                .begin_network_rechecks(EthernetBackend::NetworkManager, Some(OTHER_DEVICE), false)
                .await
                .unwrap();
            fixture.invalidated_after(&pending).await;
        })
        .await
        .unwrap();
    assert_eq!(result.state, OwnershipState::Verified);
    assert_eq!(result.link_identity, before.link_identity);
    assert!(result.generation > before.generation + 2);
}

#[tokio::test]
async fn monitor_invalidates_an_in_flight_device_snapshot_before_the_reply() {
    let fixture = Fixture::pair().await;
    let _builtins = register_builtin_providers(&fixture.api).unwrap();
    let monitor = fixture.ownership.start_monitor().await.unwrap();
    fixture.ownership.reload_config().await.unwrap();
    let before = fixture.row("eth0").await;
    assert_eq!(before.state, OwnershipState::Verified);
    let result = fixture
        .refresh_during(async {
            let pending = fixture.row("eth0").await;
            assert_eq!(pending.state, OwnershipState::Observing);
            assert!(pending.generation > before.generation);
            fixture.nm.remove(NM_DEVICE);
            device_removed(&fixture.nm_conn, NM_DEVICE).await;
            fixture.invalidated_after(&pending).await;
        })
        .await;
    assert_eq!(result.unwrap_err(), ApiError::Conflict);
    let after = fixture.row("eth0").await;
    assert_eq!(after.state, OwnershipState::Invalidated);
    assert_eq!(after.verified_provider_id, None);
    assert_eq!(after.link_identity, None);
    monitor.abort();
    assert!(monitor.await.unwrap_err().is_cancelled());
}

#[tokio::test]
async fn observer_rejects_a_managed_change_during_the_probe_even_without_a_monitor() {
    let fixture = Fixture::pair().await;
    let _builtins = register_builtin_providers(&fixture.api).unwrap();
    fixture.ownership.reload_config().await.unwrap();
    assert_eq!(fixture.row("eth0").await.state, OwnershipState::Verified);
    let dbus = zbus::fdo::DBusProxy::new(&fixture.nm_conn).await.unwrap();
    let stale = fixture
        .refresh_during(async {
            fixture.nm.replace(NM_DEVICE, "eth0", 1, false);
            property_changed(
                &fixture.nm_conn,
                NM_DEVICE,
                "org.freedesktop.NetworkManager.Device",
                "Managed",
            )
            .await;
            assert!(dbus
                .name_has_owner(NM_NAME.try_into().unwrap())
                .await
                .unwrap());
        })
        .await
        .unwrap();
    assert_eq!(stale.state, OwnershipState::Unresolved);
    assert_eq!(stale.verified_provider_id, None);
    assert_eq!(fixture.row("eth0").await, stale);
}

#[tokio::test]
async fn provider_config_contract_rejects_untrusted_or_ambiguous_inputs() {
    let fixture = Fixture::start().await;
    assert!(fixture.ownership.config().load().unwrap().is_empty());
    for bad in [
        serde_json::json!([{"interface":"eth0","provider_id":"networkmanager","backend":"unknown"}]),
        serde_json::json!([{"interface":"eth0","provider_id":"other","backend":"networkmanager"}]),
        serde_json::json!([{"interface":"eth0","provider_id":"networkmanager","backend":"networkd"}]),
        serde_json::json!([{
            "interface":"eth0","provider_id":"networkmanager","backend":"networkmanager","extra":true
        }]),
        serde_json::json!([
            {"interface":"eth0","provider_id":"networkmanager","backend":"networkmanager"},
            {"interface":"eth0","provider_id":"networkd","backend":"networkd"}
        ]),
        serde_json::json!({"interface":"eth0"}),
    ] {
        fixture.configure(bad);
        assert_eq!(
            fixture.ownership.config().load().unwrap_err(),
            ApiError::InvalidArg
        );
    }
}

#[tokio::test]
async fn monitor_revokes_a_lost_owner_and_refresh_pins_the_replacement_connection() {
    let fixture = Fixture::pair().await;
    fixture.register_routes();
    let replacement = connect(&fixture.bus.address()).await;
    let new_netd = Arc::new(NetdFixture::default());
    new_netd.serve(&replacement).await;
    new_netd.serve_link(&replacement, NETD_LINK).await;
    new_netd.add(22, "eth1", NETD_LINK, "configured");
    let monitor = fixture.ownership.start_monitor().await.unwrap();
    fixture.ownership.reload_config().await.unwrap();
    let eth0 = fixture.row("eth0").await;
    let original = fixture.row("eth1").await;
    let old = fixture
        .admit("eth1", EthernetBackend::Networkd, "old")
        .await
        .unwrap();
    fixture.netd_conn.release_name(NETD_NAME).await.unwrap();
    let lost = fixture.invalidated_after(&original).await;
    assert_eq!(lost.service_owner, None);
    assert_eq!(fixture.claim(&old).await.unwrap_err(), ApiError::NotFound);
    assert_eq!(
        fixture
            .admit("eth1", EthernetBackend::Networkd, "while-lost")
            .await
            .unwrap_err(),
        ApiError::Conflict
    );
    assert_eq!(
        fixture.observer().observe("eth0").await,
        Observation::Owner(ObservedIdentity {
            backend: EthernetBackend::NetworkManager,
            service_owner: fixture.nm_conn.unique_name().unwrap().to_string(),
            link_identity: format!("nm:{NM_DEVICE}"),
        })
    );
    replacement.request_name(NETD_NAME).await.unwrap();
    fixture.invalidated_after(&lost).await;
    let current = fixture.ownership.refresh("eth1").await.unwrap();
    assert_eq!(current.state, OwnershipState::Verified);
    assert_ne!(current.service_owner, original.service_owner);
    assert_eq!(
        current.service_owner.as_deref(),
        Some(replacement.unique_name().unwrap().as_str())
    );
    assert_eq!(current.link_identity, original.link_identity);
    assert_eq!(fixture.row("eth0").await, eth0);
    new_netd.replace(22, "eth1", NETD_LINK, "unmanaged");
    property_changed(
        &replacement,
        NETD_LINK,
        "org.freedesktop.network1.Link",
        "AdministrativeState",
    )
    .await;
    fixture.invalidated_after(&current).await;
    monitor.abort();
    assert!(monitor.await.unwrap_err().is_cancelled());
}

#[tokio::test]
async fn config_file_swap_and_symlink_are_not_accepted_as_verified_config() {
    let fixture = Fixture::start().await;
    fixture.configure(serde_json::json!([]));
    assert!(fixture.ownership.config().load().unwrap().is_empty());
    let other = fixture.config_dir.path().join("other.json");
    fs::write(&other, b"[]").unwrap();
    fs::set_permissions(&other, fs::Permissions::from_mode(0o644)).unwrap();
    fs::remove_file(&fixture.root).unwrap();
    std::os::unix::fs::symlink(&other, &fixture.root).unwrap();
    assert_eq!(
        fixture.ownership.config().load().unwrap_err(),
        ApiError::ServiceUnavailable
    );
    fs::remove_file(&fixture.root).unwrap();
    fs::write(&fixture.root, b"[]").unwrap();
    fs::set_permissions(&fixture.root, fs::Permissions::from_mode(0o666)).unwrap();
    assert_eq!(
        fixture.ownership.config().load().unwrap_err(),
        ApiError::ServiceUnavailable
    );
}

#[tokio::test]
async fn managed_devices_require_positive_non_wireless_ethernet_evidence() {
    let fixture = Fixture::pair().await;
    let _builtins = register_builtin_providers(&fixture.api).unwrap();
    fixture.ownership.reload_config().await.unwrap();
    for interface in ["eth0", "eth1"] {
        assert_eq!(fixture.row(interface).await.state, OwnershipState::Verified);
        let device = fixture.state_dir.path().join("net").join(interface);
        fs::remove_file(device.join("type")).unwrap();
        let missing = fixture.ownership.refresh(interface).await.unwrap();
        assert_eq!(missing.state, OwnershipState::Unresolved);
        assert_eq!(missing.verified_provider_id, None);
        fs::write(device.join("type"), "772\n").unwrap();
        assert_eq!(
            fixture.observer().observe(interface).await,
            Observation::Unresolved
        );
        fs::write(device.join("type"), "1\n").unwrap();
        for marker in ["wireless", "phy80211"] {
            fs::create_dir(device.join(marker)).unwrap();
            assert_eq!(
                fixture.observer().observe(interface).await,
                Observation::Unresolved,
                "{interface} with {marker}"
            );
            fs::remove_dir(device.join(marker)).unwrap();
        }
        let restored = fixture.ownership.refresh(interface).await.unwrap();
        assert_eq!(restored.state, OwnershipState::Verified);
    }
    fs::write(fixture.state_dir.path().join("net/eth1/ifindex"), "44\n").unwrap();
    let stale = fixture.ownership.refresh("eth1").await.unwrap();
    assert_ne!(stale.state, OwnershipState::Verified);
    assert_eq!(stale.link_identity, None);
}

#[tokio::test]
async fn networkd_alone_cannot_verify_an_ethernet_like_link_without_a_device() {
    let fixture = Fixture::pair().await;
    let _builtins = register_builtin_providers(&fixture.api).unwrap();
    fixture.nm_conn.release_name(NM_NAME).await.unwrap();
    fixture.ownership.reload_config().await.unwrap();
    let before = fixture.row("eth1").await;
    assert_eq!(before.state, OwnershipState::Verified);
    assert_eq!(before.verified_backend, Some(EthernetBackend::Networkd));
    let backing = fixture.state_dir.path().join("net/eth1/device");
    fs::remove_dir(&backing).unwrap();
    let missing = fixture.ownership.refresh("eth1").await.unwrap();
    assert_ne!(missing.state, OwnershipState::Verified);
    assert_eq!(missing.verified_provider_id, None);
    assert_eq!(missing.link_identity, None);
    fs::create_dir(backing).unwrap();
    let restored = fixture.ownership.refresh("eth1").await.unwrap();
    assert_eq!(restored.state, OwnershipState::Verified);
    assert_eq!(restored.link_identity, before.link_identity);
}

#[tokio::test]
async fn trusted_identity_with_only_a_non_ethernet_route_cannot_verify_ethernet() {
    let fixture = Fixture::pair().await;
    fixture.register_route("networkmanager", "builtin:networkmanager", "wifi");
    fixture.register_route("networkd", "builtin:networkd", "ether");
    fixture.ownership.reload_config().await.unwrap();
    assert_eq!(fixture.row("eth1").await.state, OwnershipState::Verified);
    let missing_ether = fixture.row("eth0").await;
    assert_eq!(missing_ether.state, OwnershipState::Unresolved);
    assert_eq!(missing_ether.verified_provider_id, None);
    assert_eq!(missing_ether.verified_provider_epoch, None);
    assert_eq!(
        fixture
            .admit("eth0", EthernetBackend::NetworkManager, "undeclared")
            .await
            .unwrap_err(),
        ApiError::Conflict
    );
}

#[tokio::test]
async fn registry_replacement_needs_a_trusted_identity_and_a_fresh_observation() {
    let fixture = Fixture::pair().await;
    fixture.register_route("networkmanager", "untrusted", "ether");
    fixture.register_route("networkd", "builtin:networkd", "ether");
    fixture.ownership.reload_config().await.unwrap();
    assert_eq!(fixture.row("eth0").await.state, OwnershipState::Unresolved);
    let eth1 = fixture.row("eth1").await;
    assert_eq!(eth1.state, OwnershipState::Verified);

    let replace = || {
        fixture.api.providers().remove("networkmanager").unwrap();
        fixture.register_route("networkmanager", "builtin:networkmanager", "ether");
    };
    replace();
    let verified = fixture.ownership.refresh("eth0").await.unwrap();
    assert_eq!(verified.state, OwnershipState::Verified);
    replace();
    assert_eq!(
        fixture
            .admit("eth0", EthernetBackend::NetworkManager, "old-epoch")
            .await
            .unwrap_err(),
        ApiError::Conflict
    );
    fixture.ownership.reload_config().await.unwrap();
    let rebound = fixture.row("eth0").await;
    assert_eq!(rebound.state, OwnershipState::Verified);
    assert_ne!(
        rebound.verified_provider_epoch,
        verified.verified_provider_epoch
    );
    assert!(rebound.generation > verified.generation);
    let superseded = fixture.refresh_during(async { replace() }).await.unwrap();
    assert_eq!(superseded.state, OwnershipState::Unresolved);
    assert_eq!(superseded.verified_provider_epoch, None);
    fixture.ownership.reload_config().await.unwrap();
    let fresh = fixture.row("eth0").await;
    let claim = fixture
        .admit("eth0", EthernetBackend::NetworkManager, "fresh")
        .await
        .unwrap();
    assert_ne!(
        fresh.verified_provider_epoch,
        rebound.verified_provider_epoch
    );
    assert_eq!(Some(claim.provider_epoch), fresh.verified_provider_epoch);
    assert_eq!(claim.observation_generation, fresh.generation);
    assert_eq!(fixture.row("eth1").await, eth1);
}

#[tokio::test]
async fn authorizer_denial_leaves_ownership_and_the_admission_slot_untouched() {
    let fixture = Fixture::pair().await;
    fixture.register_routes();
    let before = fixture.ownership.reload_config().await.unwrap();
    let mut calls = method_calls(&fixture.nm_conn).await;
    ping(&fixture.observer_conn, &fixture.nm_conn).await;
    let request = timeout(WAIT, calls.next()).await.unwrap().unwrap().unwrap();
    let header = request.header();
    assert_eq!(header.member().unwrap().as_str(), "Ping");
    let admission = EthernetAdmission::new(&fixture.api);
    let connect = "org.niti.v1.connection.connect";
    let disconnect = "org.niti.v1.connection.disconnect";
    for (operation, action, wrong_action) in [
        ("connect", connect, disconnect),
        ("disconnect", disconnect, connect),
    ] {
        for (grant, requested) in [(false, action), (true, wrong_action)] {
            let denied = admission
                .authorize_and_admit(
                    &Authorizer::mock(grant),
                    &header,
                    requested,
                    "eth0",
                    "networkmanager",
                    EthernetBackend::NetworkManager,
                    operation,
                    "request",
                )
                .await;
            assert_eq!(denied.unwrap_err(), ApiError::AuthRequired);
            assert_eq!(
                fixture
                    .api
                    .state()
                    .network_ownership_snapshot()
                    .await
                    .unwrap(),
                before
            );
        }
        let allowed = admission
            .authorize_and_admit(
                &Authorizer::mock(true),
                &header,
                action,
                "eth0",
                "networkmanager",
                EthernetBackend::NetworkManager,
                operation,
                "request",
            )
            .await
            .unwrap();
        assert_eq!(allowed.operation, operation);
        assert_eq!(fixture.claim(&allowed).await.unwrap(), allowed);
        assert!(fixture
            .api
            .state()
            .release_network_claim(&allowed)
            .await
            .unwrap());
    }
}
