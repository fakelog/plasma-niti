use super::*;
use crate::private_bus::PrivateBus;

use std::sync::{Arc, Mutex};
use zbus::connection::Builder;
use zbus::{interface, object_server::SignalEmitter, OwnedObjectPath, OwnedVariant};

const NM_DEV: &str = "/org/freedesktop/NetworkManager/Devices/7";
const NM_AP1: &str = "/org/freedesktop/NetworkManager/AccessPoint/1";
const NM_AP2: &str = "/org/freedesktop/NetworkManager/AccessPoint/2";
const WPA_ROOT: &str = "/fi/w1/wpa_supplicant1";
const WPA_IFACE_PATH: &str = "/fi/w1/wpa_supplicant1/Interfaces/1";
const WPA_BSS1: &str = "/fi/w1/wpa_supplicant1/Interfaces/1/BSSs/1";
const WPA_BSS2: &str = "/fi/w1/wpa_supplicant1/Interfaces/1/BSSs/2";

#[derive(Clone)]
struct State {
    scans: usize,
    scan_mode: ScanMode,
    last_scan: i64,
    active: Option<String>,
    admin: String,
    connected: bool,
    wifi_enabled: bool,
    managed: bool,
    disconnects: usize,
    wpa_scans: usize,
    wpa_disconnects: usize,
    wpa_scan_mode: ScanMode,
    wpa_connected: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum ScanMode {
    Complete,
    Silent,
    FalseFirst,
}

impl State {
    fn nm() -> Self {
        Self {
            scans: 0,
            scan_mode: ScanMode::Complete,
            last_scan: 1,
            active: Some(NM_AP1.into()),
            admin: "unmanaged".into(),
            connected: true,
            wifi_enabled: true,
            managed: true,
            disconnects: 0,
            wpa_scans: 0,
            wpa_disconnects: 0,
            wpa_scan_mode: ScanMode::Complete,
            wpa_connected: true,
        }
    }
}

type Shared = Arc<Mutex<State>>;

struct NmRoot(Shared);
#[interface(name = "org.freedesktop.NetworkManager")]
impl NmRoot {
    fn get_devices(&self) -> Vec<OwnedObjectPath> {
        let _ = &self.0;
        vec![NM_DEV.try_into().unwrap()]
    }

    #[zbus(property)]
    fn wireless_enabled(&self) -> bool {
        self.0.lock().unwrap().wifi_enabled
    }

    #[zbus(property)]
    fn set_wireless_enabled(&self, value: bool) {
        self.0.lock().unwrap().wifi_enabled = value;
    }
}

struct NmDevice(Shared);
#[interface(name = "org.freedesktop.NetworkManager.Device")]
impl NmDevice {
    #[zbus(property)]
    fn interface(&self) -> &str {
        "wlan7"
    }

    #[zbus(property)]
    fn device_type(&self) -> u32 {
        2
    }

    #[zbus(property)]
    fn managed(&self) -> bool {
        self.0.lock().unwrap().managed
    }

    #[zbus(property)]
    fn state(&self) -> u32 {
        if self.0.lock().unwrap().connected {
            100
        } else {
            30
        }
    }

    fn disconnect(&self) {
        let mut state = self.0.lock().unwrap();
        state.disconnects += 1;
        state.connected = false;
    }
}

async fn emit_nm_scan(emitter: &SignalEmitter<'_>, last: i64) {
    let mut changed = Props::new();
    changed.insert("LastScan".to_owned(), last.into());
    let _ = emitter
        .emit(
            PROPS,
            "PropertiesChanged",
            &(NM_WIRELESS, changed, Vec::<String>::new()),
        )
        .await;
}

struct NmWireless(Shared);
#[interface(name = "org.freedesktop.NetworkManager.Device.Wireless")]
impl NmWireless {
    #[zbus(property)]
    fn last_scan(&self) -> i64 {
        self.0.lock().unwrap().last_scan
    }

    #[zbus(property)]
    fn active_access_point(&self) -> OwnedObjectPath {
        let active = self.0.lock().unwrap().active.clone();
        OwnedObjectPath::try_from(active.as_deref().unwrap_or("/")).unwrap()
    }

    async fn request_scan(
        &self,
        _options: Props,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> zbus::fdo::Result<()> {
        let mode = {
            let mut state = self.0.lock().unwrap();
            state.scans += 1;
            state.scan_mode
        };
        match mode {
            ScanMode::Complete => {
                let last = {
                    let mut state = self.0.lock().unwrap();
                    state.last_scan += 1;
                    state.last_scan
                };
                emit_nm_scan(&emitter, last).await;
            }
            ScanMode::FalseFirst => {
                let stale = self.0.lock().unwrap().last_scan;
                emit_nm_scan(&emitter, stale).await;
            }
            ScanMode::Silent => {}
        }
        Ok(())
    }

    fn get_all_access_points(&self) -> Vec<OwnedObjectPath> {
        vec![
            OwnedObjectPath::try_from(NM_AP1).unwrap(),
            OwnedObjectPath::try_from(NM_AP2).unwrap(),
        ]
    }
}

struct NmAp;
#[interface(name = "org.freedesktop.NetworkManager.AccessPoint")]
impl NmAp {
    #[zbus(property)]
    fn ssid(&self) -> Vec<u8> {
        b"Lab".to_vec()
    }

    #[zbus(property)]
    fn flags(&self) -> u32 {
        1
    }

    #[zbus(property)]
    fn wpa_flags(&self) -> u32 {
        0x100
    }

    #[zbus(property)]
    fn rsn_flags(&self) -> u32 {
        0x400
    }

    #[zbus(property)]
    fn strength(&self) -> u8 {
        80
    }
}

struct NmApOpen;
#[interface(name = "org.freedesktop.NetworkManager.AccessPoint")]
impl NmApOpen {
    #[zbus(property)]
    fn ssid(&self) -> Vec<u8> {
        b"Open".to_vec()
    }

    #[zbus(property)]
    fn flags(&self) -> u32 {
        0
    }

    #[zbus(property)]
    fn wpa_flags(&self) -> u32 {
        0
    }

    #[zbus(property)]
    fn rsn_flags(&self) -> u32 {
        0
    }

    #[zbus(property)]
    fn strength(&self) -> u8 {
        30
    }
}

struct NetdManager;
#[interface(name = "org.freedesktop.network1.Manager")]
impl NetdManager {
    fn list_links(&self) -> Vec<(i32, String, OwnedObjectPath)> {
        vec![(
            7,
            "wlan7".into(),
            OwnedObjectPath::try_from("/link/7").unwrap(),
        )]
    }
}

struct NetdLink(Shared);
#[interface(name = "org.freedesktop.network1.Link")]
impl NetdLink {
    #[zbus(property)]
    fn administrative_state(&self) -> String {
        self.0.lock().unwrap().admin.clone()
    }
}

struct WpaRoot(Shared);
#[interface(name = "fi.w1.wpa_supplicant1")]
impl WpaRoot {
    #[zbus(property)]
    fn interfaces(&self) -> Vec<OwnedObjectPath> {
        let _ = &self.0;
        vec![OwnedObjectPath::try_from(WPA_IFACE_PATH).unwrap()]
    }
}

#[test]
fn scan_keeps_current_then_strongest_bss_per_ssid() {
    let entry =
        |ssid, signal, connected| json!({"ssid":ssid,"signal":signal,"connected":connected});
    let result = scan_reply(vec![
        entry("A", 90, false),
        entry("B", 10, false),
        entry("A", 40, true),
        entry("B", 80, false),
    ]);
    assert_eq!(
        result["networks"],
        json!([entry("A", 40, true), entry("B", 80, false)])
    );
}

struct OtherLinks(&'static str);
#[interface(name = "org.freedesktop.network1.Manager")]
impl OtherLinks {
    fn list_links(&self) -> Vec<(i32, String, OwnedObjectPath)> {
        vec![(8, self.0.into(), "/link/8".try_into().unwrap())]
    }
}
struct OtherStation;
#[interface(name = "fi.w1.wpa_supplicant1.Interface")]
impl OtherStation {
    #[zbus(property)]
    fn driver(&self) -> &str {
        "nl80211"
    }
    #[zbus(property)]
    fn ifname(&self) -> &str {
        "other8"
    }
}

#[tokio::test]
async fn radio_rechecks_every_link_even_when_supplicant_is_inaccessible() {
    let rig = nm_rig(State::nm()).await;
    rig.netd.release_name(NETD).await.unwrap();
    let other = Builder::address(rig._private.address().as_str())
        .build()
        .await
        .unwrap();
    let mut state = State::nm();
    state.admin = "configured".into();
    let server = other.object_server();
    server
        .at("/org/freedesktop/network1", OtherLinks("other8"))
        .await
        .unwrap();
    server
        .at("/link/8", NetdLink(Arc::new(Mutex::new(state))))
        .await
        .unwrap();
    other.request_name(NETD).await.unwrap();
    other.request_name(WPA).await.unwrap();
    let view = Snapshot::read(&rig.bus).await.unwrap();
    assert_eq!(view.owner("wlan7"), Ok(NM));
    assert_eq!(
        radio(&rig.bus, &view, "wlan7", false).await,
        Err("owner_unknown")
    );
    assert!(view_radio(&rig));
    server
        .at(WPA_ROOT, WpaRoot(rig.state.clone()))
        .await
        .unwrap();
    server.at(WPA_IFACE_PATH, OtherStation).await.unwrap();
    let view = Snapshot::read(&rig.bus).await.unwrap();
    assert_eq!(
        radio(&rig.bus, &view, "wlan7", false).await,
        Err("owner_conflict")
    );
    assert!(view_radio(&rig));
}

struct WpaInterface(Shared);
#[interface(name = "fi.w1.wpa_supplicant1.Interface")]
impl WpaInterface {
    #[zbus(property)]
    fn state(&self) -> &str {
        if self.0.lock().unwrap().wpa_connected {
            "completed"
        } else {
            "disconnected"
        }
    }
    #[zbus(property)]
    fn driver(&self) -> &str {
        "nl80211"
    }
    #[zbus(property)]
    fn ifname(&self) -> &str {
        "wlan7"
    }

    #[zbus(property, name = "BSSs")]
    fn bsss(&self) -> Vec<OwnedObjectPath> {
        vec![
            OwnedObjectPath::try_from(WPA_BSS1).unwrap(),
            OwnedObjectPath::try_from(WPA_BSS2).unwrap(),
        ]
    }

    #[zbus(property, name = "CurrentBSS")]
    fn current_bss(&self) -> OwnedObjectPath {
        let connected = self.0.lock().unwrap().wpa_connected;
        OwnedObjectPath::try_from(if connected { WPA_BSS1 } else { "/" }).unwrap()
    }

    async fn scan(
        &self,
        args: Props,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> zbus::fdo::Result<()> {
        let Some(kind) = args
            .get("Type")
            .and_then(|value| value.downcast_ref::<&str>().ok())
        else {
            return Err(zbus::fdo::Error::InvalidArgs("Type".into()));
        };
        if kind != "active" {
            return Err(zbus::fdo::Error::InvalidArgs("Type".into()));
        }
        let mode = {
            let mut state = self.0.lock().unwrap();
            state.wpa_scans += 1;
            state.wpa_scan_mode
        };
        match mode {
            ScanMode::Complete => {
                let _ = emitter.emit(WPA_INTERFACE, "ScanDone", &(true,)).await;
            }
            ScanMode::FalseFirst => {
                let _ = emitter.emit(WPA_INTERFACE, "ScanDone", &(false,)).await;
            }
            ScanMode::Silent => {}
        }
        Ok(())
    }

    fn disconnect(&self) -> zbus::fdo::Result<()> {
        let mut state = self.0.lock().unwrap();
        state.wpa_disconnects += 1;
        state.wpa_connected = false;
        Ok(())
    }
}

struct WpaBssLab;
#[interface(name = "fi.w1.wpa_supplicant1.BSS")]
impl WpaBssLab {
    #[zbus(property, name = "SSID")]
    fn ssid(&self) -> Vec<u8> {
        b"Lab".to_vec()
    }

    #[zbus(property)]
    fn signal(&self) -> i16 {
        -60
    }

    #[zbus(property)]
    fn privacy(&self) -> bool {
        true
    }

    #[zbus(property, name = "RSN")]
    fn rsn(&self) -> HashMap<String, OwnedVariant> {
        let mut list = zbus::Array::new(&zbus::Signature::from_bytes(b"s").unwrap());
        list.append(zbus::Variant::from(zbus::Str::from("sae")))
            .unwrap();
        let mut dict = HashMap::new();
        dict.insert("KeyMgmt".to_owned(), OwnedVariant::try_from(list).unwrap());
        dict
    }
}

struct WpaBssOpen;
#[interface(name = "fi.w1.wpa_supplicant1.BSS")]
impl WpaBssOpen {
    #[zbus(property, name = "SSID")]
    fn ssid(&self) -> Vec<u8> {
        b"Open".to_vec()
    }

    #[zbus(property)]
    fn signal(&self) -> i16 {
        -80
    }

    #[zbus(property)]
    fn privacy(&self) -> bool {
        false
    }

    #[zbus(property, name = "RSN")]
    fn rsn(&self) -> HashMap<String, OwnedVariant> {
        HashMap::new()
    }
}

struct NmRig {
    _private: PrivateBus,
    bus: Connection,
    nm: Connection,
    netd: Connection,
    state: Shared,
    view: Snapshot,
}

async fn nm_rig(state: State) -> NmRig {
    let private = PrivateBus::start();
    let address = private.address();
    let state = Arc::new(Mutex::new(state));
    let nm = Builder::address(address.as_str()).build().await.unwrap();
    nm.object_server()
        .at("/org/freedesktop/NetworkManager", NmRoot(state.clone()))
        .await
        .unwrap();
    nm.object_server()
        .at(NM_DEV, NmDevice(state.clone()))
        .await
        .unwrap();
    nm.object_server()
        .at(NM_DEV, NmWireless(state.clone()))
        .await
        .unwrap();
    nm.object_server().at(NM_AP1, NmAp).await.unwrap();
    nm.object_server().at(NM_AP2, NmApOpen).await.unwrap();
    nm.request_name(NM).await.unwrap();
    let netd = Builder::address(address.as_str()).build().await.unwrap();
    netd.object_server()
        .at("/org/freedesktop/network1", NetdManager)
        .await
        .unwrap();
    netd.object_server()
        .at("/link/7", NetdLink(state.clone()))
        .await
        .unwrap();
    netd.request_name(NETD).await.unwrap();
    let bus = Builder::address(address.as_str()).build().await.unwrap();
    let view = Snapshot::read(&bus).await.unwrap();
    NmRig {
        _private: private,
        bus,
        nm,
        netd,
        state,
        view,
    }
}

#[tokio::test]
async fn nm_scan_requests_lastscan_and_lists_access_points() {
    let rig = nm_rig(State::nm()).await;
    let result = scan_for(&rig.bus, &rig.view, "wlan7", Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(result["success"], true);
    let networks = result["networks"].as_array().unwrap();
    assert_eq!(networks.len(), 2);
    assert_eq!(networks[0]["ssid"], "Lab");
    assert_eq!(networks[0]["security"], "wpa3");
    assert_eq!(networks[0]["signal"], 80);
    assert_eq!(networks[0]["connected"], true);
    assert_eq!(networks[0]["interface"], "wlan7");
    assert_eq!(networks[1]["ssid"], "Open");
    assert_eq!(networks[1]["security"], "open");
    assert_eq!(networks[1]["connected"], false);
    assert_eq!(networks[1]["signal"], 30);
    assert_eq!(rig.state.lock().unwrap().scans, 1);
}

#[tokio::test]
async fn nm_scan_stale_lastscan_signal_does_not_complete() {
    let mut state = State::nm();
    state.scan_mode = ScanMode::FalseFirst;
    let rig = nm_rig(state).await;
    let error = scan_for(&rig.bus, &rig.view, "wlan7", Duration::from_millis(150))
        .await
        .unwrap_err();
    assert_eq!(error, "scan_timeout");
    assert_eq!(rig.state.lock().unwrap().scans, 1);
}

#[tokio::test]
async fn nm_scan_silent_returns_timeout() {
    let mut state = State::nm();
    state.scan_mode = ScanMode::Silent;
    let rig = nm_rig(state).await;
    let error = scan_for(&rig.bus, &rig.view, "wlan7", Duration::from_millis(150))
        .await
        .unwrap_err();
    assert_eq!(error, "scan_timeout");
    assert_eq!(rig.state.lock().unwrap().scans, 1);
}

#[tokio::test]
async fn nm_scan_owner_loss_is_owner_changed() {
    let rig = nm_rig(State::nm()).await;
    rig.nm.release_name(NM).await.unwrap();
    let error = scan_for(&rig.bus, &rig.view, "wlan7", Duration::from_secs(1))
        .await
        .unwrap_err();
    assert_eq!(error, "owner_changed");
}

#[tokio::test]
async fn nm_disconnect_targets_only_the_selected_device() {
    let rig = nm_rig(State::nm()).await;
    assert_eq!(
        disconnect(&rig.bus, &rig.view, "wlan7").await.unwrap()["success"],
        true
    );
    assert_eq!(rig.state.lock().unwrap().disconnects, 1);
    let view = Snapshot::read(&rig.bus).await.unwrap();
    assert_eq!(
        disconnect(&rig.bus, &view, "wlan7").await.unwrap()["success"],
        true
    );
    assert_eq!(rig.state.lock().unwrap().disconnects, 2);
}

#[tokio::test]
async fn nm_disconnect_refuses_networkd_conflict_without_writing() {
    let rig = nm_rig(State::nm()).await;
    rig.state.lock().unwrap().admin = "configured".into();
    let view = Snapshot::read(&rig.bus).await.unwrap();
    assert_eq!(
        disconnect(&rig.bus, &view, "wlan7").await,
        Err("owner_conflict")
    );
    assert_eq!(rig.state.lock().unwrap().disconnects, 0);
}

#[tokio::test]
async fn radio_refused_without_exclusive_networkmanager() {
    let mut state = State::nm();
    state.managed = false;
    state.admin = "configured".into();
    let rig = nm_rig(state).await;
    let view = Snapshot::read(&rig.bus).await.unwrap();
    assert_eq!(view.owner("wlan7"), Ok(NETD));
    assert_eq!(
        radio(&rig.bus, &view, "wlan7", false).await,
        Err("radio_unavailable")
    );
    assert!(view_radio(&rig));
}

fn view_radio(rig: &NmRig) -> bool {
    rig.state.lock().unwrap().wifi_enabled
}

#[tokio::test]
async fn radio_sets_networkmanager_wireless_enabled() {
    let rig = nm_rig(State::nm()).await;
    assert_eq!(
        radio(&rig.bus, &rig.view, "wlan7", false).await.unwrap(),
        json!({"success": true, "radio": "off"})
    );
    assert!(!rig.state.lock().unwrap().wifi_enabled);
    assert_eq!(
        radio(&rig.bus, &rig.view, "wlan7", true).await.unwrap(),
        json!({"success": true, "radio": "on"})
    );
    assert!(rig.state.lock().unwrap().wifi_enabled);
}

struct WpaRig {
    _private: PrivateBus,
    bus: Connection,
    wpa: Connection,
    netd: Connection,
    state: Shared,
    view: Snapshot,
}

async fn wpa_rig(mut state: State) -> WpaRig {
    state.admin = "configured".into();
    let private = PrivateBus::start();
    let address = private.address();
    let state = Arc::new(Mutex::new(state));
    let wpa = Builder::address(address.as_str()).build().await.unwrap();
    wpa.object_server()
        .at(WPA_ROOT, WpaRoot(state.clone()))
        .await
        .unwrap();
    wpa.object_server()
        .at(WPA_IFACE_PATH, WpaInterface(state.clone()))
        .await
        .unwrap();
    wpa.object_server().at(WPA_BSS1, WpaBssLab).await.unwrap();
    wpa.object_server().at(WPA_BSS2, WpaBssOpen).await.unwrap();
    wpa.request_name(WPA).await.unwrap();
    let netd = Builder::address(address.as_str()).build().await.unwrap();
    netd.object_server()
        .at("/org/freedesktop/network1", NetdManager)
        .await
        .unwrap();
    netd.object_server()
        .at("/link/7", NetdLink(state.clone()))
        .await
        .unwrap();
    netd.request_name(NETD).await.unwrap();
    let bus = Builder::address(address.as_str()).build().await.unwrap();
    let view = Snapshot::read(&bus).await.unwrap();
    WpaRig {
        _private: private,
        bus,
        wpa,
        netd,
        state,
        view,
    }
}

#[tokio::test]
async fn lowercase_completed_keeps_the_associated_ssid() {
    let mut state = State::nm();
    state.wpa_connected = true;
    let rig = wpa_rig(state).await;
    let status = crate::status::status(&rig.bus, &rig.view).await.unwrap();
    assert_eq!(status["links"][0]["ssid"], "Lab");
}

#[tokio::test]
async fn standalone_station_is_discovered_alongside_a_dbus_supplicant() {
    let rig = wpa_rig(State::nm()).await;
    rig.netd.release_name(NETD).await.unwrap();
    let iface = "wifi-mixed";
    let server = rig.wpa.object_server();
    server
        .at("/org/freedesktop/network1", OtherLinks(iface))
        .await
        .unwrap();
    server
        .at("/link/8", NetdLink(rig.state.clone()))
        .await
        .unwrap();
    rig.wpa.request_name(NETD).await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let _env = crate::wpa::test_env(&[iface], Some(dir.path().to_owned()));
    let socket = std::os::unix::net::UnixDatagram::bind(dir.path().join(iface)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let station = std::thread::spawn(move || {
        let mut buf = [0; 32];
        let (len, sender) = socket.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"STATUS");
        socket
            .send_to_addr(b"wpa_state=DISCONNECTED\n", &sender)
            .unwrap();
    });
    let view = Snapshot::read(&rig.bus).await.unwrap();
    let target = view.target(iface);
    station.join().unwrap();
    assert_eq!(target.as_deref(), Ok(iface));
    assert!(view
        .link(iface)
        .unwrap()
        .wpa
        .as_ref()
        .is_some_and(crate::wpa::is_control));
    assert_eq!(
        view.link("wlan7").unwrap().wpa.as_ref().unwrap().path,
        WPA_IFACE_PATH
    );
}

#[tokio::test]
async fn wpa_scan_returns_python_shape_and_interface() {
    let rig = wpa_rig(State::nm()).await;
    let result = scan_for(&rig.bus, &rig.view, "wlan7", Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(result["success"], true);
    let networks = result["networks"].as_array().unwrap();
    assert_eq!(networks.len(), 2);
    assert_eq!(networks[0]["ssid"], "Lab");
    assert_eq!(networks[0]["security"], "wpa3");
    assert_eq!(networks[0]["signal"], 80);
    assert_eq!(networks[0]["connected"], true);
    assert_eq!(networks[0]["interface"], "wlan7");
    assert_eq!(networks[1]["ssid"], "Open");
    assert_eq!(networks[1]["security"], "open");
    assert_eq!(networks[1]["connected"], false);
    assert_eq!(rig.state.lock().unwrap().wpa_scans, 1);
}

#[tokio::test]
async fn wpa_scan_failure_and_timeout() {
    let mut state = State::nm();
    state.wpa_scan_mode = ScanMode::FalseFirst;
    let rig = wpa_rig(state).await;
    let error = scan_for(&rig.bus, &rig.view, "wlan7", Duration::from_secs(1))
        .await
        .unwrap_err();
    assert_eq!(error, "scan_unavailable");

    let mut state = State::nm();
    state.wpa_scan_mode = ScanMode::Silent;
    let rig = wpa_rig(state).await;
    let error = scan_for(&rig.bus, &rig.view, "wlan7", Duration::from_millis(150))
        .await
        .unwrap_err();
    assert_eq!(error, "scan_timeout");
}

#[tokio::test]
async fn wpa_scan_reports_owner_loss_as_owner_changed() {
    let mut state = State::nm();
    state.wpa_scan_mode = ScanMode::Silent;
    let rig = wpa_rig(state).await;
    let peer = rig.wpa.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        let _ = peer.release_name(WPA).await;
    });
    let error = scan_for(&rig.bus, &rig.view, "wlan7", Duration::from_secs(2))
        .await
        .unwrap_err();
    assert_eq!(error, "owner_changed");
}

#[tokio::test]
async fn wpa_disconnect_targets_the_supplicant_interface() {
    let rig = wpa_rig(State::nm()).await;
    assert_eq!(
        disconnect(&rig.bus, &rig.view, "wlan7").await.unwrap()["success"],
        true
    );
    assert_eq!(rig.state.lock().unwrap().wpa_disconnects, 1);
}
