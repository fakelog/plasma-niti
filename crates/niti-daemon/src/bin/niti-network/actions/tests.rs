use super::*;
use crate::private_bus::PrivateBus;
use std::sync::{Arc, Mutex};
use zbus::{connection::Builder, interface};

#[test]
fn networkd_varlink_binds_both_selectors_and_rejects_denial() {
    for up in [true, false] {
        let (socket, mut peer) = UnixStream::pair().unwrap();
        let reply = if up {
            r#"{"parameters":{}}"#
        } else {
            r#"{"error":"io.systemd.PermissionDenied"}"#
        };
        peer.write_all(reply.as_bytes()).unwrap();
        peer.write_all(&[0]).unwrap();
        let outcome = change_admin_state(socket, "eth2", 12, up);
        assert_eq!(outcome.is_ok(), up);
        let mut bytes = Vec::new();
        peer.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes.pop(), Some(0));
        let request: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            request["parameters"],
            json!({"InterfaceName":"eth2","InterfaceIndex":12})
        );
        assert_eq!(
            request["method"],
            if up {
                "io.systemd.Network.Link.Up"
            } else {
                "io.systemd.Network.Link.Down"
            }
        );
    }
}

type Calls = Arc<Mutex<Vec<(String, String)>>>;

const ACTIVE: &str = "/org/freedesktop/NetworkManager/ActiveConnection/5";
struct Links(Calls, bool);
#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.freedesktop.NetworkManager")]
enum ActivationError {
    UnknownConnection(String),
}
#[interface(name = "org.freedesktop.NetworkManager")]
impl Links {
    fn get_devices(&self) -> Vec<OwnedObjectPath> {
        vec![crate::tests::DEVICE.try_into().unwrap()]
    }
    fn activate_connection(
        &self,
        _profile: OwnedObjectPath,
        device: OwnedObjectPath,
        _specific: OwnedObjectPath,
    ) -> Result<OwnedObjectPath, ActivationError> {
        self.0
            .lock()
            .unwrap()
            .push(("activate".into(), device.to_string()));
        if self.1 {
            return Err(ActivationError::UnknownConnection(String::new()));
        }
        Ok(ACTIVE.try_into().unwrap())
    }
    fn add_and_activate_connection(
        &self,
        settings: HashMap<String, Props>,
        device: OwnedObjectPath,
        _specific: OwnedObjectPath,
    ) -> (OwnedObjectPath, OwnedObjectPath) {
        assert_eq!(
            text(&settings["connection"], "interface-name"),
            Some("eth9")
        );
        self.0
            .lock()
            .unwrap()
            .push(("add".into(), device.to_string()));
        ("/profile".try_into().unwrap(), ACTIVE.try_into().unwrap())
    }
}
struct Active(u32);
#[interface(name = "org.freedesktop.NetworkManager.Connection.Active")]
impl Active {
    #[zbus(property)]
    fn state(&self) -> u32 {
        self.0
    }
}
struct Nic(Calls, u32, u32);
#[interface(name = "org.freedesktop.NetworkManager.Device")]
impl Nic {
    #[zbus(property)]
    fn interface(&self) -> &str {
        "eth9"
    }
    #[zbus(property)]
    fn device_type(&self) -> u32 {
        self.1
    }
    #[zbus(property)]
    fn managed(&self) -> bool {
        true
    }
    #[zbus(property)]
    fn state(&self) -> u32 {
        self.2
    }
    #[zbus(property)]
    fn active_connection(&self) -> OwnedObjectPath {
        ACTIVE.try_into().unwrap()
    }
    fn disconnect(&self) {
        self.0
            .lock()
            .unwrap()
            .push(("disconnect".into(), "eth9".into()));
    }
    fn reapply(&self, _settings: HashMap<String, Props>, _version: u64, _flags: u32) {
        self.0
            .lock()
            .unwrap()
            .push(("reapply".into(), "eth9".into()));
    }
}
struct Ethernet(Calls);
#[interface(name = "org.niti.v1.Ethernet")]
impl Ethernet {
    fn reconfigure(&self, name: &str, provider: &str) {
        self.0.lock().unwrap().push((name.into(), provider.into()));
    }
}

#[tokio::test]
async fn nm_actions_wait_for_completion_and_respect_device_type() {
    use crate::tests::DEVICE;
    let private = PrivateBus::start();
    let address = private.address();
    for (kind, verb, missing, state, active, result, calls) in [
        (
            1,
            "up",
            false,
            100,
            4,
            Err("link_failed"),
            vec![("activate", DEVICE)],
        ),
        (
            1,
            "up",
            true,
            100,
            2,
            Ok(()),
            vec![("activate", DEVICE), ("add", DEVICE)],
        ),
        (
            11,
            "up",
            true,
            100,
            2,
            Err("link_failed"),
            vec![("activate", DEVICE)],
        ),
        (
            1,
            "disconnect",
            false,
            120,
            4,
            Err("link_failed"),
            vec![("disconnect", "eth9")],
        ),
        (
            1,
            "down",
            false,
            30,
            4,
            Ok(()),
            vec![("disconnect", "eth9")],
        ),
        (1, "renew", false, 100, 2, Err("renew_unsupported"), vec![]),
        (
            11,
            "reconfigure",
            false,
            100,
            2,
            Ok(()),
            vec![("reapply", "eth9")],
        ),
        (
            1,
            "reconfigure",
            false,
            100,
            2,
            Ok(()),
            vec![("eth9", NETWORKMANAGER_PROVIDER_ID)],
        ),
    ] {
        let log = Calls::default();
        let provider = Builder::address(address.as_str()).build().await.unwrap();
        let bus = Builder::address(address.as_str()).build().await.unwrap();
        let server = provider.object_server();
        server
            .at(
                "/org/freedesktop/NetworkManager",
                Links(log.clone(), missing),
            )
            .await
            .unwrap();
        server
            .at(DEVICE, Nic(log.clone(), kind, state))
            .await
            .unwrap();
        server.at(ACTIVE, Active(active)).await.unwrap();
        server
            .at("/org/niti/v1", Ethernet(log.clone()))
            .await
            .unwrap();
        provider.request_name(NM).await.unwrap();
        provider.request_name("org.niti.v1").await.unwrap();
        let view = Snapshot::read(&bus).await.unwrap();
        let binding = view.binding("eth9").unwrap();
        assert_eq!(
            link(&bus, &view, "eth9", verb, &binding).await.map(|_| ()),
            result,
            "{verb}, type {kind}"
        );
        assert_eq!(
            *log.lock().unwrap(),
            calls
                .into_iter()
                .map(|(a, b)| (a.to_string(), b.to_string()))
                .collect::<Vec<_>>()
        );
        provider.release_name(NM).await.unwrap();
        provider.release_name("org.niti.v1").await.unwrap();
    }
}
struct System(Calls, &'static str);

impl System {
    async fn record(
        &self,
        verb: &str,
        unit: &str,
        mode: &str,
        emitter: &zbus::object_server::SignalEmitter<'_>,
    ) -> OwnedObjectPath {
        assert_eq!(mode, "replace");
        self.0.lock().unwrap().push((verb.into(), unit.into()));
        let path: OwnedObjectPath = "/org/freedesktop/systemd1/job/4".try_into().unwrap();
        Self::job_removed(
            emitter,
            3,
            "/org/freedesktop/systemd1/job/3".try_into().unwrap(),
            unit,
            "done",
        )
        .await
        .unwrap();
        Self::job_removed(emitter, 4, path.clone(), unit, self.1)
            .await
            .unwrap();
        path
    }
}

#[interface(name = "org.freedesktop.systemd1.Manager")]
impl System {
    fn subscribe(&self) {}
    fn unsubscribe(&self) {}
    #[zbus(signal)]
    async fn job_removed(
        emitter: &zbus::object_server::SignalEmitter<'_>,
        id: u32,
        job: OwnedObjectPath,
        unit: &str,
        result: &str,
    ) -> zbus::Result<()>;
    async fn start_unit(
        &self,
        unit: &str,
        mode: &str,
        #[zbus(signal_emitter)] emitter: zbus::object_server::SignalEmitter<'_>,
    ) -> OwnedObjectPath {
        self.record("start", unit, mode, &emitter).await
    }
    async fn stop_unit(
        &self,
        unit: &str,
        mode: &str,
        #[zbus(signal_emitter)] emitter: zbus::object_server::SignalEmitter<'_>,
    ) -> OwnedObjectPath {
        self.record("stop", unit, mode, &emitter).await
    }
    async fn restart_unit(
        &self,
        unit: &str,
        mode: &str,
        #[zbus(signal_emitter)] emitter: zbus::object_server::SignalEmitter<'_>,
    ) -> OwnedObjectPath {
        self.record("restart", unit, mode, &emitter).await
    }
    fn enable_unit_files(
        &self,
        names: Vec<String>,
        runtime: bool,
        force: bool,
    ) -> (bool, Vec<(String, String, String)>) {
        assert!(!runtime && !force);
        self.0
            .lock()
            .unwrap()
            .push(("enable".into(), names.join(",")));
        (true, vec![])
    }
    fn disable_unit_files(
        &self,
        names: Vec<String>,
        runtime: bool,
    ) -> Vec<(String, String, String)> {
        assert!(!runtime);
        self.0
            .lock()
            .unwrap()
            .push(("disable".into(), names.join(",")));
        vec![]
    }
    fn reload(&self) {
        self.0
            .lock()
            .unwrap()
            .push(("daemon-reload".into(), String::new()));
    }
}

#[tokio::test]
async fn failed_job_is_not_success_even_if_another_job_completed() {
    let private = PrivateBus::start();
    let address = private.address();
    let provider = Builder::address(address.as_str()).build().await.unwrap();
    let bus = Builder::address(address.as_str()).build().await.unwrap();
    provider
        .object_server()
        .at(
            "/org/freedesktop/systemd1",
            System(Calls::default(), "failed"),
        )
        .await
        .unwrap();
    provider
        .request_name("org.freedesktop.systemd1")
        .await
        .unwrap();
    assert!(service(&bus, "start").await.is_err());
}

struct Resolver(Calls);

#[interface(name = "org.freedesktop.resolve1.Manager")]
impl Resolver {
    fn flush_caches(&self) {
        self.0.lock().unwrap().push(("flush".into(), String::new()));
    }
}

struct Reload(Calls);

#[interface(name = "org.freedesktop.network1.Manager")]
impl Reload {
    fn reload(&self) {
        self.0
            .lock()
            .unwrap()
            .push(("reload".into(), String::new()));
    }
}

#[tokio::test]
async fn service_grants_match_the_fixed_unit_and_owner_methods() {
    let policy: Value =
        serde_json::from_str(include_str!("../../../../../../tests/polkit-actions.json")).unwrap();
    let private = PrivateBus::start();
    let address = private.address();
    let provider = Builder::address(address.as_str()).build().await.unwrap();
    let bus = Builder::address(address.as_str()).build().await.unwrap();
    let calls = Calls::default();
    provider
        .object_server()
        .at("/org/freedesktop/systemd1", System(calls.clone(), "done"))
        .await
        .unwrap();
    provider
        .object_server()
        .at("/org/freedesktop/network1", Reload(calls.clone()))
        .await
        .unwrap();
    provider
        .object_server()
        .at("/org/freedesktop/resolve1", Resolver(calls.clone()))
        .await
        .unwrap();
    for dest in ["org.freedesktop.systemd1", NETD, "org.freedesktop.resolve1"] {
        provider.request_name(dest).await.unwrap();
    }
    let mut expected = Vec::new();
    for verb in policy["networkd"]["verbs"].as_array().unwrap() {
        let action = verb.as_str().unwrap();
        service(&bus, action).await.unwrap();
        expected.push((
            action.to_owned(),
            policy["networkd"]["unit"].as_str().unwrap().to_owned(),
        ));
    }
    for action in ["enable", "disable"] {
        service(&bus, action).await.unwrap();
        expected.push((action.into(), UNIT.into()));
        expected.push(("daemon-reload".into(), String::new()));
    }
    service(&bus, "reload").await.unwrap();
    expected.push(("reload".into(), String::new()));
    flush_dns(&bus).await.unwrap();
    expected.push(("flush".into(), String::new()));
    assert_eq!(service(&bus, "other").await, Err("invalid_arg"));
    assert_eq!(*calls.lock().unwrap(), expected);
}

fn nm_snapshot(name: &str, kind: u32) -> Snapshot {
    let mut props = Props::new();
    props.insert(
        "Interface".into(),
        zbus::OwnedVariant::from(zbus::Str::from(name.to_owned())),
    );
    props.insert("Managed".into(), zbus::OwnedVariant::from(true));
    props.insert("DeviceType".into(), zbus::OwnedVariant::from(kind));
    let mut view = Snapshot::default();
    view.owners.insert(NM.into(), ":1.1".into());
    view.links.insert(
        name.into(),
        Link {
            nm: Some(Node {
                path: "/org/freedesktop/NetworkManager/Devices/9".into(),
                props,
            }),
            ..Default::default()
        },
    );
    view
}

#[test]
fn ownership_marker_presence_fails_closed_without_host_access() {
    assert!(ownership_dir().is_none());
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("ownership");
    assert!(!has_ownership_marker(&root, "eth9"));
    std::fs::create_dir(&root).unwrap();
    assert!(!has_ownership_marker(&root, "eth9"));
    std::fs::write(root.join("eth9"), b"").unwrap();
    assert!(has_ownership_marker(&root, "eth9"));
    assert!(!has_ownership_marker(&root, "eth10"));
    assert!(has_ownership_marker(&root, "../eth9"));
    let blocked = dir.path().join("blocked");
    std::fs::write(&blocked, b"").unwrap();
    assert!(has_ownership_marker(&blocked, "eth9"));
}

#[tokio::test]
async fn opted_in_link_rejects_direct_actions_but_allows_daemon_reconfigure() {
    use crate::tests::DEVICE;
    let private = PrivateBus::start();
    let address = private.address();
    let log = Calls::default();
    let provider = Builder::address(address.as_str()).build().await.unwrap();
    let bus = Builder::address(address.as_str()).build().await.unwrap();
    let server = provider.object_server();
    server
        .at("/org/freedesktop/NetworkManager", Links(log.clone(), false))
        .await
        .unwrap();
    server.at(DEVICE, Nic(log.clone(), 1, 100)).await.unwrap();
    server.at(ACTIVE, Active(2)).await.unwrap();
    server.at("/org/niti/v1", Ethernet(log.clone())).await.unwrap();
    provider.request_name(NM).await.unwrap();
    provider.request_name("org.niti.v1").await.unwrap();
    let view = Snapshot::read(&bus).await.unwrap();
    let binding = view.binding("eth9").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("ownership");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("eth9"), b"020000000001\n").unwrap();
    for action in ["up", "connect", "down", "disconnect", "renew"] {
        let result = link_with_markers(
            &bus,
            &view,
            "eth9",
            action,
            &binding,
            Some(root.as_path()),
            |_, _, _| panic!("admin write must not be reached for an opted-in link"),
        )
        .await;
        assert_eq!(result, Err(OWNERSHIP_MANAGED), "{action}");
    }
    assert!(log.lock().unwrap().is_empty());
    link_with_markers(
        &bus,
        &view,
        "eth9",
        "reconfigure",
        &binding,
        Some(root.as_path()),
        |_, _, _| panic!("direct admin write must not be reached for ethernet reconfigure"),
    )
    .await
    .unwrap();
    assert_eq!(
        *log.lock().unwrap(),
        vec![("eth9".to_string(), NETWORKMANAGER_PROVIDER_ID.to_string())]
    );
    let other = nm_snapshot("eth10", 1);
    let other_binding = other.binding("eth10").unwrap();
    assert_eq!(
        link_with_markers(
            &bus,
            &other,
            "eth10",
            "renew",
            &other_binding,
            Some(root.as_path()),
            |_, _, _| panic!("unexpected admin write"),
        )
        .await,
        Err("renew_unsupported")
    );
}
