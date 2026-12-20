use super::*;
use crate::private_bus::PrivateBus;
use std::sync::{Arc, Mutex};
use zbus::connection::Builder;
use zbus::{interface, object_server::SignalEmitter, OwnedObjectPath, OwnedVariant};

const STA_PATH: &str = "/net/connman/iwd/0/1";
const NET_PATH: &str = "/net/connman/iwd/0/1/Lab";

fn ov_text(value: &str) -> OwnedVariant {
    OwnedVariant::from(zbus::Str::from(value.to_owned()))
}

fn ov_path(value: &str) -> OwnedVariant {
    OwnedVariant::from(zbus::ObjectPath::try_from(value).unwrap())
}

#[derive(Clone)]
enum ScanMode {
    Complete,
    FalseFirstComplete,
    FalseFirstSilent,
    Silent,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PostConnect {
    None,
    ReplaceLink,
    NmTakeover,
}

#[derive(Clone)]
struct State {
    scanning: bool,
    station_state: String,
    connected: Option<String>,
    scan_mode: ScanMode,
    admin: String,
    ipv4_state: String,
    dhcp: Option<String>,
    networks: Vec<(String, String, String, bool)>,
    agents: Vec<(String, String)>,
    passphrases: usize,
    expected_password: String,
    iwd_bus: Option<Connection>,
    scans: usize,
    connects: usize,
    disconnects: usize,
    link_actions: Vec<&'static str>,
    nm_after_register: bool,
    nm_managed: bool,
    link_path: String,
    post_connect: PostConnect,
    disconnect_on_dhcp_read: bool,
    reject_association: bool,
}

impl State {
    fn new() -> Self {
        Self {
            scanning: false,
            station_state: "disconnected".into(),
            connected: None,
            scan_mode: ScanMode::Complete,
            admin: "configured".into(),
            ipv4_state: "routable".into(),
            dhcp: Some("bound".into()),
            networks: vec![(NET_PATH.into(), "Lab".into(), "psk".into(), true)],
            agents: Vec::new(),
            passphrases: 0,
            expected_password: String::new(),
            iwd_bus: None,
            scans: 0,
            connects: 0,
            disconnects: 0,
            link_actions: Vec::new(),
            nm_after_register: false,
            nm_managed: false,
            link_path: "/link".into(),
            post_connect: PostConnect::None,
            disconnect_on_dhcp_read: false,
            reject_association: false,
        }
    }
}

type Shared = Arc<Mutex<State>>;

struct IwdRoot(Shared);

#[interface(name = "org.freedesktop.DBus.ObjectManager")]
impl IwdRoot {
    fn get_managed_objects(&self) -> HashMap<OwnedObjectPath, HashMap<String, Props>> {
        let state = self.0.lock().unwrap();
        let mut objects = HashMap::new();
        let mut device = Props::new();
        device.insert("Name".to_owned(), ov_text("wlan0"));
        device.insert("Powered".to_owned(), true.into());
        let mut station = Props::new();
        station.insert("State".to_owned(), ov_text(&state.station_state));
        station.insert("Scanning".to_owned(), state.scanning.into());
        if let Some(path) = &state.connected {
            station.insert("ConnectedNetwork".into(), ov_path(path));
        }
        let mut ifaces = HashMap::new();
        ifaces.insert(DEVICE.to_owned(), device);
        ifaces.insert(STATION.to_owned(), station);
        objects.insert(OwnedObjectPath::try_from(STA_PATH).unwrap(), ifaces);
        for (path, name, kind, known) in &state.networks {
            let mut network = Props::new();
            network.insert("Name".to_owned(), ov_text(name));
            network.insert("Type".to_owned(), ov_text(kind));
            network.insert("Device".to_owned(), ov_path(STA_PATH));
            if *known {
                network.insert("KnownNetwork".to_owned(), ov_path("/known/Lab"));
            }
            let mut ifaces = HashMap::new();
            ifaces.insert(NETWORK.to_owned(), network);
            objects.insert(OwnedObjectPath::try_from(path.as_str()).unwrap(), ifaces);
        }
        objects
    }
}

struct DeviceObj;

#[interface(name = "net.connman.iwd.Device")]
impl DeviceObj {
    #[zbus(property)]
    fn name(&self) -> &str {
        "wlan0"
    }

    #[zbus(property)]
    fn powered(&self) -> bool {
        true
    }
}

async fn emit_scanning(emitter: &SignalEmitter<'_>, value: bool) {
    let mut changed = Props::new();
    changed.insert("Scanning".to_owned(), value.into());
    let _ = emitter
        .emit(
            PROPS,
            "PropertiesChanged",
            &(STATION, changed, Vec::<String>::new()),
        )
        .await;
}

async fn run_scan(shared: &Shared, emitter: &SignalEmitter<'_>) {
    let mode = {
        let mut state = shared.lock().unwrap();
        state.scans += 1;
        state.scan_mode.clone()
    };
    match mode {
        ScanMode::Complete => {
            shared.lock().unwrap().scanning = true;
            emit_scanning(emitter, true).await;
            shared.lock().unwrap().scanning = false;
            emit_scanning(emitter, false).await;
        }
        ScanMode::FalseFirstComplete => {
            emit_scanning(emitter, false).await;
            shared.lock().unwrap().scanning = true;
            emit_scanning(emitter, true).await;
            shared.lock().unwrap().scanning = false;
            emit_scanning(emitter, false).await;
        }
        ScanMode::FalseFirstSilent => {
            emit_scanning(emitter, false).await;
            shared.lock().unwrap().scanning = true;
            emit_scanning(emitter, true).await;
        }
        ScanMode::Silent => {
            shared.lock().unwrap().scanning = true;
            emit_scanning(emitter, true).await;
        }
    }
}

struct StationObj(Shared);

#[interface(name = "net.connman.iwd.Station")]
impl StationObj {
    #[zbus(property)]
    fn state(&self) -> String {
        self.0.lock().unwrap().station_state.clone()
    }

    #[zbus(property)]
    fn connected_network(&self) -> OwnedObjectPath {
        let value = self.0.lock().unwrap().connected.clone();
        OwnedObjectPath::try_from(value.as_deref().unwrap_or("/")).unwrap()
    }

    #[zbus(property)]
    fn scanning(&self) -> bool {
        self.0.lock().unwrap().scanning
    }

    async fn scan(&self, #[zbus(signal_emitter)] emitter: SignalEmitter<'_>) {
        run_scan(&self.0, &emitter).await;
    }

    fn get_ordered_networks(&self) -> Vec<(OwnedObjectPath, i16)> {
        self.0
            .lock()
            .unwrap()
            .networks
            .iter()
            .map(|(path, _, _, _)| (OwnedObjectPath::try_from(path.as_str()).unwrap(), -6000))
            .collect()
    }

    fn disconnect(&self, #[zbus(signal_emitter)] emitter: SignalEmitter<'_>) {
        let _ = emitter;
        let mut state = self.0.lock().unwrap();
        state.disconnects += 1;
        state.station_state = "disconnected".into();
        state.connected = None;
    }
}

struct NoScanStation(Shared);

#[interface(name = "net.connman.iwd.Station")]
impl NoScanStation {
    #[zbus(property)]
    fn state(&self) -> String {
        self.0.lock().unwrap().station_state.clone()
    }
}

struct NetworkObj(Shared);

#[interface(name = "net.connman.iwd.Network")]
impl NetworkObj {
    #[zbus(property)]
    fn name(&self) -> &str {
        "Lab"
    }

    #[zbus(property)]
    fn kind(&self) -> &str {
        "psk"
    }

    #[zbus(property)]
    fn device(&self) -> OwnedObjectPath {
        OwnedObjectPath::try_from(STA_PATH).unwrap()
    }

    async fn connect(&self) -> Result<(), AgentError> {
        let (bus, agents, network_path, post_connect) = {
            let mut state = self.0.lock().unwrap();
            state.connects += 1;
            (
                state.iwd_bus.clone(),
                state.agents.clone(),
                state.connected.clone().unwrap_or_else(|| NET_PATH.into()),
                state.post_connect,
            )
        };
        if let Some((sender, path)) = agents.first() {
            let bus = bus.ok_or(AgentError::Canceled(String::new()))?;
            let reply = bus
                .call_method(
                    Some(sender.as_str()),
                    path.as_str(),
                    Some(AGENT),
                    "RequestPassphrase",
                    &(OwnedObjectPath::try_from(network_path.as_str()).unwrap(),),
                )
                .await
                .map_err(|_| AgentError::Canceled(String::new()))?;
            let answer: String = reply
                .body()
                .deserialize::<String>()
                .map_err(|_| AgentError::Canceled(String::new()))?;
            let mut state = self.0.lock().unwrap();
            state.passphrases += 1;
            if answer != state.expected_password || state.reject_association {
                return Err(AgentError::Canceled(String::new()));
            }
        }
        let mut state = self.0.lock().unwrap();
        state.station_state = "connected".into();
        state.connected = Some(network_path);
        match post_connect {
            PostConnect::None => {}
            PostConnect::ReplaceLink => state.link_path = "/new_link".into(),
            PostConnect::NmTakeover => {
                state.nm_managed = true;
                state.admin = "unmanaged".into();
            }
        }
        Ok(())
    }
}

struct AgentManagerObj(Shared, Option<Connection>);

#[interface(name = "net.connman.iwd.AgentManager")]
impl AgentManagerObj {
    async fn register_agent(
        &self,
        path: OwnedObjectPath,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), zbus::fdo::Error> {
        let sender = header.sender().map(|s| s.to_string()).unwrap_or_default();
        let trigger = self.0.lock().unwrap().nm_after_register;
        self.0
            .lock()
            .unwrap()
            .agents
            .push((sender, path.to_string()));
        if trigger {
            let connection = self
                .1
                .as_ref()
                .ok_or_else(|| zbus::fdo::Error::Failed("missing NetworkManager fixture".into()))?;
            let nm = zbus::Proxy::new(connection, NM, NM_PATH, NM)
                .await
                .map_err(|_| zbus::fdo::Error::Failed("NetworkManager unavailable".into()))?;
            nm.call::<_, _, ()>("RegisterWithCapabilities", &("fixture", 0u32))
                .await
                .map_err(|_| zbus::fdo::Error::Failed("takeover failed".into()))?;
            self.0.lock().unwrap().admin = "unmanaged".into();
        }
        Ok(())
    }

    fn unregister_agent(&self, path: OwnedObjectPath) {
        self.0
            .lock()
            .unwrap()
            .agents
            .retain(|(_, p)| p != path.as_str());
    }
}

struct NetdManager(Shared);

#[interface(name = "org.freedesktop.network1.Manager")]
impl NetdManager {
    fn list_links(&self) -> Vec<(i32, String, OwnedObjectPath)> {
        let path = self.0.lock().unwrap().link_path.clone();
        vec![(
            2,
            "wlan0".into(),
            OwnedObjectPath::try_from(path.as_str()).unwrap(),
        )]
    }
}

struct NetdLink(Shared);

#[interface(name = "org.freedesktop.network1.Link")]
impl NetdLink {
    fn reconfigure(&self) {
        self.0.lock().unwrap().link_actions.push("reconfigure");
    }
    fn renew(&self) {
        self.0.lock().unwrap().link_actions.push("renew");
    }
    #[zbus(property)]
    fn administrative_state(&self) -> String {
        self.0.lock().unwrap().admin.clone()
    }

    #[zbus(property)]
    fn operational_state(&self) -> &str {
        "routable"
    }

    #[zbus(property)]
    fn address_state(&self) -> &str {
        "routable"
    }

    #[zbus(property, name = "IPv4AddressState")]
    fn ipv4_address_state(&self) -> String {
        self.0.lock().unwrap().ipv4_state.clone()
    }
}

struct DhcpObj(Shared);

#[interface(name = "org.freedesktop.network1.DHCPv4Client")]
impl DhcpObj {
    #[zbus(property)]
    fn state(&self) -> Result<String, zbus::fdo::Error> {
        let disconnect = self.0.lock().unwrap().disconnect_on_dhcp_read;
        if disconnect {
            let mut state = self.0.lock().unwrap();
            state.station_state = "disconnected".into();
            state.connected = None;
        }
        let state = self.0.lock().unwrap();
        state
            .dhcp
            .clone()
            .ok_or_else(|| zbus::fdo::Error::UnknownProperty("State".into()))
    }
}

struct Rig {
    _private: PrivateBus,
    bus: Connection,
    iwd: Connection,
    netd: Connection,
    state: Shared,
    view: Snapshot,
}

async fn ready_station(iwd_bus: Connection, state: &Shared, nm: Option<Connection>) {
    iwd_bus
        .object_server()
        .at("/", IwdRoot(state.clone()))
        .await
        .unwrap();
    iwd_bus
        .object_server()
        .at(STA_PATH, DeviceObj)
        .await
        .unwrap();
    iwd_bus
        .object_server()
        .at(STA_PATH, StationObj(state.clone()))
        .await
        .unwrap();
    let networks = state.lock().unwrap().networks.clone();
    for (path, _, _, _) in networks {
        iwd_bus
            .object_server()
            .at(path.as_str(), NetworkObj(state.clone()))
            .await
            .unwrap();
    }
    iwd_bus
        .object_server()
        .at(IWD_MANAGER_PATH, AgentManagerObj(state.clone(), nm.clone()))
        .await
        .unwrap();
    iwd_bus.request_name(IWD).await.unwrap();
}

const NM_PATH: &str = "/org/freedesktop/NetworkManager";
const NM_DEVICE_PATH: &str = "/org/freedesktop/NetworkManager/Devices/1";

struct NmTakeover(Shared);

#[interface(name = "org.freedesktop.NetworkManager")]
impl NmTakeover {
    fn get_devices(&self) -> Vec<OwnedObjectPath> {
        if self.0.lock().unwrap().nm_managed {
            vec![OwnedObjectPath::try_from(NM_DEVICE_PATH).unwrap()]
        } else {
            Vec::new()
        }
    }

    fn register_with_capabilities(&self, _identifier: &str, _capabilities: u32) {
        self.0.lock().unwrap().nm_managed = true;
    }
}

struct NmDevice(Shared);

#[interface(name = "org.freedesktop.NetworkManager.Device")]
impl NmDevice {
    #[zbus(property)]
    fn interface(&self) -> &str {
        "wlan0"
    }

    #[zbus(property)]
    fn device_type(&self) -> u32 {
        2
    }

    #[zbus(property)]
    fn managed(&self) -> bool {
        self.0.lock().unwrap().nm_managed
    }

    #[zbus(property)]
    fn state(&self) -> u32 {
        100
    }
}

struct Daemon;

#[interface(name = "net.connman.iwd.Daemon")]
impl Daemon {
    fn get_info(&self) -> Props {
        Props::from([("NetworkConfigurationEnabled".into(), false.into())])
    }
}

async fn rig_with(state: State, no_scan: bool) -> Rig {
    let private = PrivateBus::start();
    let address = private.address();
    let state = Arc::new(Mutex::new(state));
    let iwd = Builder::address(address.as_str()).build().await.unwrap();
    state.lock().unwrap().iwd_bus = Some(iwd.clone());
    let nm = Builder::address(address.as_str()).build().await.unwrap();
    nm.object_server()
        .at(NM_PATH, NmTakeover(state.clone()))
        .await
        .unwrap();
    nm.object_server()
        .at(NM_DEVICE_PATH, NmDevice(state.clone()))
        .await
        .unwrap();
    nm.request_name(NM).await.unwrap();
    iwd.object_server()
        .at(IWD_MANAGER_PATH, Daemon)
        .await
        .unwrap();
    if no_scan {
        iwd.object_server()
            .at("/", IwdRoot(state.clone()))
            .await
            .unwrap();
        iwd.object_server().at(STA_PATH, DeviceObj).await.unwrap();
        iwd.object_server()
            .at(STA_PATH, NoScanStation(state.clone()))
            .await
            .unwrap();
        iwd.object_server()
            .at(
                IWD_MANAGER_PATH,
                AgentManagerObj(state.clone(), Some(nm.clone())),
            )
            .await
            .unwrap();
        iwd.request_name(IWD).await.unwrap();
    } else {
        ready_station(iwd.clone(), &state, Some(nm.clone())).await;
    }
    let netd = Builder::address(address.as_str()).build().await.unwrap();
    netd.object_server()
        .at("/org/freedesktop/network1", NetdManager(state.clone()))
        .await
        .unwrap();
    netd.object_server()
        .at("/link", NetdLink(state.clone()))
        .await
        .unwrap();
    netd.object_server()
        .at("/new_link", NetdLink(state.clone()))
        .await
        .unwrap();
    netd.object_server()
        .at("/link", DhcpObj(state.clone()))
        .await
        .unwrap();
    netd.object_server()
        .at("/new_link", DhcpObj(state.clone()))
        .await
        .unwrap();
    netd.request_name(NETD).await.unwrap();
    let bus = Builder::address(address.as_str()).build().await.unwrap();
    let view = Snapshot::read(&bus).await.unwrap();
    Rig {
        _private: private,
        bus,
        iwd,
        netd,
        state,
        view,
    }
}

async fn rig() -> Rig {
    rig_with(State::new(), false).await
}

#[tokio::test]
async fn scan_returns_python_shape_and_cleans_up_match_rules() {
    let rig = rig().await;
    let result = scan_for(&rig.bus, &rig.view, "wlan0", Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(result["success"], true);
    let networks = result["networks"].as_array().unwrap();
    assert_eq!(networks.len(), 1);
    assert_eq!(networks[0]["ssid"], "Lab");
    assert_eq!(networks[0]["security"], "psk");
    assert_eq!(networks[0]["signal"], 80);
    assert_eq!(networks[0]["connected"], false);
    assert_eq!(networks[0]["known"], true);
    assert_eq!(networks[0]["interface"], "wlan0");
    assert_eq!(rig.state.lock().unwrap().scans, 1);
}

#[tokio::test]
async fn scan_ignores_false_before_it_starts_and_reports_timeout() {
    let mut state = State::new();
    state.scan_mode = ScanMode::FalseFirstSilent;
    let rig = rig_with(state, false).await;
    let error = scan_for(&rig.bus, &rig.view, "wlan0", Duration::from_millis(150))
        .await
        .unwrap_err();
    assert_eq!(error, "scan_timeout");
    assert_eq!(rig.state.lock().unwrap().scans, 1);
}

#[tokio::test]
async fn scan_without_documented_scanning_property_is_unconfirmed() {
    let rig = rig_with(State::new(), true).await;
    let error = scan_for(&rig.bus, &rig.view, "wlan0", Duration::from_secs(1))
        .await
        .unwrap_err();
    assert_eq!(error, "scan_unconfirmed");
    assert_eq!(rig.state.lock().unwrap().scans, 0);
}

#[tokio::test]
async fn scan_false_first_then_true_false_succeeds() {
    let mut state = State::new();
    state.scan_mode = ScanMode::FalseFirstComplete;
    let rig = rig_with(state, false).await;
    let result = scan_for(&rig.bus, &rig.view, "wlan0", Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(result["success"], true);
    assert_eq!(rig.state.lock().unwrap().scans, 1);
}

#[tokio::test]
async fn scan_owner_replaced_before_dispatch_has_no_scan() {
    let rig = rig().await;
    let address = rig._private.address();
    let replacement = Builder::address(address.as_str()).build().await.unwrap();
    rig.iwd.release_name(IWD).await.unwrap();
    replacement.request_name(IWD).await.unwrap();
    let error = scan_for(&rig.bus, &rig.view, "wlan0", Duration::from_secs(1))
        .await
        .unwrap_err();
    assert_eq!(error, "owner_changed");
    assert_eq!(rig.state.lock().unwrap().scans, 0);
}

#[tokio::test]
async fn scan_reports_owner_loss_as_owner_changed() {
    let mut state = State::new();
    state.scan_mode = ScanMode::Silent;
    let rig = rig_with(state, false).await;
    let peer = rig.iwd.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        let _ = peer.release_name(IWD).await;
    });
    let error = scan_for(&rig.bus, &rig.view, "wlan0", Duration::from_secs(2))
        .await
        .unwrap_err();
    assert_eq!(error, "owner_changed");
}

#[tokio::test]
async fn connect_uses_scoped_agent_and_never_confirms_lease() {
    let mut state = State::new();
    state.expected_password = "synthetic-secret".into();
    let rig = rig_with(state, false).await;
    let error = connect_for(
        &rig.bus,
        &rig.view,
        "wlan0",
        "Lab",
        "synthetic-secret",
        Duration::from_millis(200),
        Duration::from_millis(20),
    )
    .await
    .unwrap_err();
    assert_eq!(error, "dhcp_unconfirmed");
    let state = rig.state.lock().unwrap();
    assert_eq!(state.passphrases, 1);
    assert!(state.agents.is_empty());
    assert_eq!(state.connects, 1);
}

#[tokio::test]
async fn connect_without_password_uses_unique_owner_and_no_agent() {
    let rig = rig().await;
    let error = connect_for(
        &rig.bus,
        &rig.view,
        "wlan0",
        "Lab",
        "",
        Duration::from_millis(100),
        Duration::from_millis(20),
    )
    .await
    .unwrap_err();
    assert_eq!(error, "dhcp_unconfirmed");
    let state = rig.state.lock().unwrap();
    assert_eq!(state.passphrases, 0);
    assert_eq!(state.connects, 1);
}

#[tokio::test]
async fn connect_validates_input_and_network_selection() {
    let rig = rig().await;
    for (ssid, password, expected) in [
        ("", "", "invalid_arg"),
        ("Lab", "a\nb", "invalid_arg"),
        ("Other", "", "network_not_found"),
    ] {
        let error = connect_for(
            &rig.bus,
            &rig.view,
            "wlan0",
            ssid,
            password,
            Duration::from_millis(50),
            Duration::from_millis(10),
        )
        .await
        .unwrap_err();
        assert_eq!(error, expected);
    }
    assert_eq!(rig.state.lock().unwrap().connects, 0);
    let mut state = rig.state.lock().unwrap();
    state.networks.push((
        "/net/connman/iwd/0/1/Lab2".into(),
        "Lab".into(),
        "psk".into(),
        true,
    ));
    drop(state);
    let view = Snapshot::read(&rig.bus).await.unwrap();
    let error = connect_for(
        &rig.bus,
        &view,
        "wlan0",
        "Lab",
        "",
        Duration::from_millis(50),
        Duration::from_millis(10),
    )
    .await
    .unwrap_err();
    assert_eq!(error, "network_not_unique");
    assert_eq!(rig.state.lock().unwrap().connects, 0);
}

#[tokio::test]
async fn connect_blocks_mutation_when_management_changes_during_register_agent() {
    let mut state = State::new();
    state.nm_after_register = true;
    state.expected_password = "synthetic-secret".into();
    let rig = rig_with(state, false).await;
    let error = connect_for(
        &rig.bus,
        &rig.view,
        "wlan0",
        "Lab",
        "synthetic-secret",
        Duration::from_millis(200),
        Duration::from_millis(20),
    )
    .await
    .unwrap_err();
    assert_eq!(error, "owner_changed");
    let state = rig.state.lock().unwrap();
    assert_eq!(state.connects, 0);
    assert_eq!(state.passphrases, 0);
    assert!(state.agents.is_empty());
}

#[tokio::test]
async fn connect_reports_missing_dhcp_status_and_failed_ip() {
    let mut state = State::new();
    state.dhcp = None;
    let rig = rig_with(state, false).await;
    let error = connect_for(
        &rig.bus,
        &rig.view,
        "wlan0",
        "Lab",
        "",
        Duration::from_millis(100),
        Duration::from_millis(20),
    )
    .await
    .unwrap_err();
    assert_eq!(error, "dhcp_status_unavailable");

    let mut state = State::new();
    state.admin = "failed".into();
    state.station_state = "connected".into();
    state.connected = Some(NET_PATH.into());
    let rig = rig_with(state, false).await;
    let error = connect_for(
        &rig.bus,
        &rig.view,
        "wlan0",
        "Lab",
        "",
        Duration::from_millis(100),
        Duration::from_millis(20),
    )
    .await
    .unwrap_err();
    assert_eq!(error, "ip_configuration_failed");
}

#[tokio::test]
async fn connect_times_out_without_ipv4_readiness_and_detects_lost_association() {
    let mut state = State::new();
    state.station_state = "connected".into();
    state.connected = Some(NET_PATH.into());
    state.admin = "configuring".into();
    let rig = rig_with(state, false).await;
    let error = connect_for(
        &rig.bus,
        &rig.view,
        "wlan0",
        "Lab",
        "",
        Duration::from_millis(80),
        Duration::from_millis(20),
    )
    .await
    .unwrap_err();
    assert_eq!(error, "ip_configuration_timeout");

    let rig = rig_with(State::new(), false).await;
    rig.state.lock().unwrap().connected = Some("/other".into());
    let error = connect_for(
        &rig.bus,
        &rig.view,
        "wlan0",
        "Lab",
        "",
        Duration::from_millis(80),
        Duration::from_millis(20),
    )
    .await
    .unwrap_err();
    assert_eq!(error, "association_lost");
}

#[tokio::test]
async fn connect_detects_association_lost_while_reading_dhcp_state() {
    let mut state = State::new();
    state.disconnect_on_dhcp_read = true;
    let rig = rig_with(state, false).await;
    let error = connect_for(
        &rig.bus,
        &rig.view,
        "wlan0",
        "Lab",
        "",
        Duration::from_millis(200),
        Duration::from_millis(20),
    )
    .await
    .unwrap_err();
    assert_eq!(error, "association_lost");
}

#[tokio::test]
async fn connect_blocks_second_write_when_link_or_owner_changes_while_waiting() {
    let mut state = State::new();
    state.post_connect = PostConnect::ReplaceLink;
    let rig = rig_with(state, false).await;
    let error = connect_for(
        &rig.bus,
        &rig.view,
        "wlan0",
        "Lab",
        "",
        Duration::from_millis(200),
        Duration::from_millis(20),
    )
    .await
    .unwrap_err();
    assert_eq!(error, "owner_changed");
    let state = rig.state.lock().unwrap();
    assert_eq!(state.connects, 1);
    assert_eq!(state.disconnects, 0);
    drop(state);

    let mut state = State::new();
    state.post_connect = PostConnect::NmTakeover;
    let rig = rig_with(state, false).await;
    let error = connect_for(
        &rig.bus,
        &rig.view,
        "wlan0",
        "Lab",
        "",
        Duration::from_millis(200),
        Duration::from_millis(20),
    )
    .await
    .unwrap_err();
    assert_eq!(error, "owner_changed");
    let state = rig.state.lock().unwrap();
    assert_eq!(state.connects, 1);
    assert_eq!(state.disconnects, 0);
}

#[tokio::test]
async fn connect_degraded_ipv4_timeouts_even_with_routable_ipv6() {
    let mut state = State::new();
    state.ipv4_state = "degraded".into();
    let rig = rig_with(state, false).await;
    let error = connect_for(
        &rig.bus,
        &rig.view,
        "wlan0",
        "Lab",
        "",
        Duration::from_millis(120),
        Duration::from_millis(20),
    )
    .await
    .unwrap_err();
    assert_eq!(error, "ip_configuration_timeout");
}

#[tokio::test]
async fn connect_nonempty_dhcp_state_never_confirms_lease() {
    for dhcp in [
        "bound",
        "renewing",
        "requesting",
        "initialization",
        "failed",
    ] {
        let mut state = State::new();
        state.dhcp = Some(dhcp.into());
        let rig = rig_with(state, false).await;
        let error = connect_for(
            &rig.bus,
            &rig.view,
            "wlan0",
            "Lab",
            "",
            Duration::from_millis(150),
            Duration::from_millis(20),
        )
        .await
        .unwrap_err();
        assert_eq!(error, "dhcp_unconfirmed", "{dhcp}");
    }
}

#[tokio::test]
async fn rejected_association_is_only_association_failed_and_cleans_agent() {
    let mut state = State::new();
    state.expected_password = "marker-secret-only".into();
    state.reject_association = true;
    let rig = rig_with(state, false).await;
    let error = connect_for(
        &rig.bus,
        &rig.view,
        "wlan0",
        "Lab",
        "marker-secret-only",
        Duration::from_millis(500),
        Duration::from_millis(20),
    )
    .await
    .unwrap_err();
    assert_eq!(error, "association_failed");
    assert!(!error.contains("marker-secret-only"));
    let state = rig.state.lock().unwrap();
    assert_eq!(state.passphrases, 1);
    assert!(state.agents.is_empty());
    assert_eq!(state.connects, 1);
}

#[tokio::test]
async fn administrative_actions_stay_with_networkd_and_recheck_after_up() {
    let rig = rig().await;
    let binding = rig.view.binding("wlan0").unwrap();
    for verb in ["up", "renew"] {
        actions::link_with(
            &rig.bus,
            &rig.view,
            "wlan0",
            verb,
            &binding,
            |iface, index, up| {
                assert_eq!((iface, index, up), ("wlan0", 2, true));
                rig.state.lock().unwrap().link_actions.push("up");
                Ok(())
            },
        )
        .await
        .unwrap();
    }
    let result = actions::link_with(&rig.bus, &rig.view, "wlan0", "up", &binding, |_, _, _| {
        rig.state.lock().unwrap().admin = "unmanaged".into();
        Ok(())
    })
    .await;
    assert_eq!(result, Err("owner_unknown"));
    let state = rig.state.lock().unwrap();
    assert_eq!(state.link_actions, ["up", "reconfigure", "renew"]);
    assert_eq!(state.disconnects, 0);
}

#[tokio::test]
async fn disconnect_only_mutates_when_station_is_connected() {
    let rig = rig().await;
    let result = disconnect(&rig.bus, &rig.view, "wlan0").await.unwrap();
    assert_eq!(result["success"], true);
    assert_eq!(rig.state.lock().unwrap().disconnects, 0);

    {
        let mut state = rig.state.lock().unwrap();
        state.station_state = "connected".into();
        state.connected = Some(NET_PATH.into());
    }
    let view = Snapshot::read(&rig.bus).await.unwrap();
    let binding = view.binding("wlan0").unwrap();
    assert_eq!(
        actions::link(&rig.bus, &view, "wlan0", "connect", &binding).await,
        Err("select_wifi_network")
    );
    let result = actions::link(&rig.bus, &view, "wlan0", "disconnect", &binding)
        .await
        .unwrap();
    assert_eq!(result["success"], true);
    assert_eq!(rig.state.lock().unwrap().disconnects, 1);
}

#[tokio::test]
async fn iwd_discovery_failure_blocks_operations() {
    let rig = rig().await;
    rig.iwd
        .object_server()
        .remove::<IwdRoot, _>("/")
        .await
        .unwrap();
    for args in [
        vec!["wifi_scan", "wlan0"],
        vec!["wifi_connect", "Lab", "wlan0"],
        vec!["wifi_disconnect", "wlan0"],
    ] {
        let cmd: Vec<_> = args.into_iter().map(str::to_owned).collect();
        assert_eq!(dispatch(&rig.bus, &cmd, "").await, Err("owner_unknown"));
    }
    let state = rig.state.lock().unwrap();
    assert_eq!((state.scans, state.connects, state.disconnects), (0, 0, 0));
}
