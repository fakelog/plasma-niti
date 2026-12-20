use super::*;
use crate::private_bus::PrivateBus;
use std::collections::BTreeMap;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use zbus::interface;

fn props(items: Vec<(&str, zbus::OwnedVariant)>) -> Props {
    items
        .into_iter()
        .map(|(key, value)| (key.to_string(), value))
        .collect()
}

fn value(text: &str) -> zbus::OwnedVariant {
    zbus::OwnedVariant::from(zbus::Str::from(text))
}

#[test]
fn link_wifi_and_ready_require_documented_properties() {
    let mut link = Link::default();
    assert!(!link.wifi());
    assert!(!link.ready());
    link.nm = Some(Node {
        path: "/nm".into(),
        props: props(vec![("DeviceType", zbus::OwnedVariant::from(2u32))]),
    });
    assert!(link.wifi());
    link.iwd = Some(Node {
        path: "/iwd".into(),
        props: Props::new(),
    });
    link.netd = Some(Node {
        path: "/link".into(),
        props: props(vec![
            ("AdministrativeState", value("configured")),
            ("OperationalState", value("routable")),
            ("AddressState", value("routable")),
        ]),
    });
    assert!(link.ready());
    link.netd
        .as_mut()
        .unwrap()
        .props
        .insert("AddressState".into(), value("degraded"));
    assert!(!link.ready());
    link.netd.as_mut().unwrap().props.remove("AddressState");
    assert!(!link.ready());
}

fn snapshot() -> Snapshot {
    let mut view = Snapshot::default();
    view.owners.insert(NM.into(), ":1.2".into());
    view.owners.insert(NETD.into(), ":1.3".into());
    view.owners.insert(IWD.into(), ":1.4".into());
    view.iwd_ip = Some(false);
    view.links.insert(
        "wlan0".into(),
        Link {
            nm: Some(Node {
                path: "/nm/0".into(),
                props: props(vec![
                    ("Interface", value("wlan0")),
                    ("Managed", zbus::OwnedVariant::from(true)),
                    ("DeviceType", zbus::OwnedVariant::from(2u32)),
                ]),
            }),
            netd: Some(Node {
                path: "/link/0".into(),
                props: props(vec![("AdministrativeState", value("unmanaged"))]),
            }),
            iwd: Some(Node {
                path: "/iwd/0".into(),
                props: props(vec![("Name", value("wlan0"))]),
            }),
            index: Some(7),
            ..Default::default()
        },
    );
    view
}

#[test]
fn owner_conflict_and_iwd_ip_are_fail_closed() {
    let mut view = snapshot();
    assert_eq!(view.owner("wlan0"), Ok(NM));
    view.iwd_ip = Some(false);
    assert_eq!(view.owner("wlan0"), Ok(NM));
    view.iwd_ip = Some(true);
    assert_eq!(view.owner("wlan0"), Err("iwd_ip_conflict"));
    view.iwd_ip = None;
    assert_eq!(view.owner("wlan0"), Err("iwd_ip_unknown"));
    view.iwd_ip = Some(false);
    view.links
        .get_mut("wlan0")
        .unwrap()
        .netd
        .as_mut()
        .unwrap()
        .props
        .insert("AdministrativeState".into(), value("configured"));
    assert_eq!(view.owner("wlan0"), Err("owner_conflict"));
    view.ambiguous.insert("wlan0".into());
    assert_eq!(view.owner("wlan0"), Err("owner_unknown"));
    view.ambiguous.clear();
    view.ambiguous.insert(UNKNOWN.into());
    assert_eq!(view.owner("wlan0"), Err("owner_unknown"));
}

#[test]
fn binding_is_stable_and_contains_unique_owner_and_link_identity() {
    let view = snapshot();
    let binding = view.binding("wlan0").unwrap();
    assert_eq!(binding, view.binding("wlan0").unwrap());
    let parsed: serde_json::Value = serde_json::from_str(&binding).unwrap();
    assert_eq!(parsed["v"], 1);
    assert_eq!(parsed["iface"], "wlan0");
    assert_eq!(parsed["owner"], NM);
    assert_eq!(parsed["service"], ":1.2");
    assert_eq!(parsed["device"], "/nm/0");
    assert_eq!(parsed["ifindex"], "");
    assert_eq!(parsed["iwd_service"], ":1.4");
    assert_eq!(parsed["iwd_device"], "/iwd/0");
    assert_eq!(parsed["owners"][NM], ":1.2");
    assert_eq!(parsed["owners"][NETD], ":1.3");

    let mut netd_view = view;
    netd_view.iwd_ip = Some(false);
    let link = netd_view.links.get_mut("wlan0").unwrap();
    link.nm
        .as_mut()
        .unwrap()
        .props
        .insert("Managed".into(), zbus::OwnedVariant::from(false));
    link.netd
        .as_mut()
        .unwrap()
        .props
        .insert("AdministrativeState".into(), value("configured"));
    link.iwd = None;
    let identity: serde_json::Value =
        serde_json::from_str(&netd_view.binding("wlan0").unwrap()).unwrap();
    assert_eq!(identity["owner"], NETD);
    assert_eq!(identity["service"], ":1.3");
    assert_eq!(identity["device"], "/link/0");
    assert_eq!(identity["ifindex"], "7");
    assert_eq!(identity["iwd_service"], "");
    assert_eq!(identity["iwd_device"], "");
}

#[test]
fn target_selects_unique_requested_or_wpa_networkd_link() {
    let mut view = snapshot();
    view.iwd_ip = Some(false);
    assert_eq!(view.target(""), Ok("wlan0".into()));
    assert_eq!(view.target("wlan0"), Ok("wlan0".into()));
    assert_eq!(view.target("eth0"), Err("station_unavailable"));
    view.links.insert(
        "wlan1".into(),
        Link {
            nm: Some(Node {
                path: "/nm/1".into(),
                props: props(vec![("DeviceType", zbus::OwnedVariant::from(2u32))]),
            }),
            ..Default::default()
        },
    );
    assert_eq!(view.target(""), Err("select_wifi_interface"));
    assert_eq!(view.target("wlan1"), Ok("wlan1".into()));
    let mut view = Snapshot {
        owners: view.owners,
        links: BTreeMap::from([(
            "wlan2".into(),
            Link {
                netd: Some(Node {
                    path: "/link/2".into(),
                    props: props(vec![("AdministrativeState", value("configured"))]),
                }),
                wpa: Some(Node {
                    path: "/wpa/2".into(),
                    props: props(vec![
                        ("Ifname", value("wlan2")),
                        ("Driver", value("nl80211")),
                    ]),
                }),
                index: Some(8),
                ..Default::default()
            },
        )]),
        ..Default::default()
    };
    assert_eq!(view.target(""), Ok("wlan2".into()));
    assert_eq!(view.target("wlan2"), Ok("wlan2".into()));
    view.links
        .get_mut("wlan2")
        .unwrap()
        .wpa
        .as_mut()
        .unwrap()
        .props
        .insert("Driver".into(), value("wired"));
    assert_eq!(view.target(""), Err("station_unavailable"));
    assert_eq!(view.target("wlan2"), Err("station_unavailable"));
}

struct Nm;
const NM_DEV: &str = "/nm/0";
const NM_OTHER: &str = "/nm/other";

#[interface(name = "org.freedesktop.NetworkManager")]
impl Nm {
    fn get_devices(&self) -> Vec<zbus::OwnedObjectPath> {
        vec![NM_DEV.try_into().unwrap(), NM_OTHER.try_into().unwrap()]
    }
}

struct NmDevice {
    iface: String,
    managed: Arc<AtomicBool>,
}

#[interface(name = "org.freedesktop.NetworkManager.Device")]
impl NmDevice {
    #[zbus(property)]
    fn interface(&self) -> String {
        self.iface.clone()
    }

    #[zbus(property)]
    fn device_type(&self) -> u32 {
        2
    }

    #[zbus(property)]
    fn managed(&self) -> bool {
        self.managed.load(Ordering::SeqCst)
    }
}

struct Netd;
const NETD_LINK: &str = "/org/freedesktop/network1/link/_24";

#[interface(name = "org.freedesktop.network1.Manager")]
impl Netd {
    fn list_links(&self) -> Vec<(i32, String, zbus::OwnedObjectPath)> {
        vec![(24, "wlan0".into(), NETD_LINK.try_into().unwrap())]
    }
}

struct NetdLink {
    admin: Arc<std::sync::Mutex<String>>,
}

#[interface(name = "org.freedesktop.network1.Link")]
impl NetdLink {
    #[zbus(property)]
    fn administrative_state(&self) -> String {
        self.admin.lock().unwrap().clone()
    }
}

struct IwdDevice;

#[interface(name = "net.connman.iwd.Device")]
impl IwdDevice {
    #[zbus(property)]
    fn name(&self) -> &str {
        "wlan0"
    }

    #[zbus(property)]
    fn powered(&self) -> bool {
        true
    }
}

struct IwdDaemon {
    ip: Option<bool>,
}

#[interface(name = "net.connman.iwd.Daemon")]
impl IwdDaemon {
    fn get_info(&self) -> Props {
        self.ip
            .map(|ip| {
                Props::from([(
                    "NetworkConfigurationEnabled".to_string(),
                    zbus::OwnedVariant::from(ip),
                )])
            })
            .unwrap_or_default()
    }
}

struct WpaRoot;

#[interface(name = "fi.w1.wpa_supplicant1")]
impl WpaRoot {
    #[zbus(property)]
    fn interfaces(&self) -> Vec<OwnedObjectPath> {
        vec!["/wpa/0".try_into().unwrap()]
    }
}

struct WpaInterface;

#[interface(name = "fi.w1.wpa_supplicant1.Interface")]
impl WpaInterface {
    #[zbus(property)]
    fn driver(&self) -> &str {
        "nl80211"
    }
    #[zbus(property)]
    fn ifname(&self) -> &str {
        "wlan0"
    }
}

#[tokio::test]
async fn private_bus_read_binding_and_recheck_owner_changes() {
    let private = PrivateBus::start();
    let address = private.address();
    let managed = Arc::new(AtomicBool::new(false));
    let admin = Arc::new(std::sync::Mutex::new("configured".to_string()));

    let nm = zbus::connection::Builder::address(address.as_str())
        .build()
        .await
        .unwrap();
    nm.object_server()
        .at("/org/freedesktop/NetworkManager", Nm)
        .await
        .unwrap();
    nm.object_server()
        .at(
            NM_DEV,
            NmDevice {
                iface: "wlan0".into(),
                managed: managed.clone(),
            },
        )
        .await
        .unwrap();
    nm.object_server()
        .at(
            NM_OTHER,
            NmDevice {
                iface: "other".into(),
                managed: managed.clone(),
            },
        )
        .await
        .unwrap();
    nm.request_name(NM).await.unwrap();

    let netd = zbus::connection::Builder::address(address.as_str())
        .build()
        .await
        .unwrap();
    netd.object_server()
        .at("/org/freedesktop/network1", Netd)
        .await
        .unwrap();
    netd.object_server()
        .at(
            NETD_LINK,
            NetdLink {
                admin: admin.clone(),
            },
        )
        .await
        .unwrap();
    netd.request_name(NETD).await.unwrap();

    let iwd = zbus::connection::Builder::address(address.as_str())
        .build()
        .await
        .unwrap();
    iwd.object_server()
        .at("/", zbus::fdo::ObjectManager)
        .await
        .unwrap();
    iwd.object_server().at("/iwd/0", IwdDevice).await.unwrap();
    iwd.object_server()
        .at("/net/connman/iwd", IwdDaemon { ip: Some(false) })
        .await
        .unwrap();
    iwd.request_name(IWD).await.unwrap();

    let wpa = zbus::connection::Builder::address(address.as_str())
        .build()
        .await
        .unwrap();
    wpa.object_server()
        .at("/fi/w1/wpa_supplicant1", WpaRoot)
        .await
        .unwrap();
    wpa.object_server()
        .at("/wpa/0", WpaInterface)
        .await
        .unwrap();
    wpa.request_name(WPA).await.unwrap();

    let bus = zbus::connection::Builder::address(address.as_str())
        .build()
        .await
        .unwrap();
    let view = Snapshot::read(&bus).await.unwrap();
    assert_eq!(view.owner("wlan0"), Ok(NETD));
    assert_eq!(view.owner("other"), Err("owner_unknown"));
    let link = view.link("wlan0").unwrap();
    assert!(link.wifi());
    assert!(!link.ready());
    assert_eq!(link.index, Some(24));
    assert!(view.link("wlan0").unwrap().wpa.is_some());
    assert_eq!(view.iwd_ip, Some(false));
    let binding = view.binding("wlan0").unwrap();
    assert_eq!(view.binding("wlan0").unwrap(), binding);
    assert_eq!(view.target("wlan0").unwrap(), "wlan0");

    let fresh = view.recheck(&bus, "wlan0").await.unwrap();
    assert_eq!(fresh.binding("wlan0").unwrap(), binding);

    *admin.lock().unwrap() = "unmanaged".to_string();
    managed.store(true, Ordering::SeqCst);
    assert!(matches!(
        view.recheck(&bus, "wlan0").await,
        Err("owner_changed")
    ));
}

#[tokio::test]
async fn private_bus_discovery_failure_is_fail_closed() {
    let private = PrivateBus::start();
    let address = private.address();
    let bus = zbus::connection::Builder::address(address.as_str())
        .build()
        .await
        .unwrap();

    let empty = Snapshot::read(&bus).await.unwrap();
    assert!(empty.links.is_empty());
    assert_eq!(empty.owner("wlan0"), Err("owner_unknown"));

    let netd = zbus::connection::Builder::address(address.as_str())
        .build()
        .await
        .unwrap();
    netd.object_server()
        .at("/org/freedesktop/network1", Netd)
        .await
        .unwrap();
    netd.object_server()
        .at(
            NETD_LINK,
            NetdLink {
                admin: Arc::new(std::sync::Mutex::new("configured".into())),
            },
        )
        .await
        .unwrap();
    netd.request_name(NETD).await.unwrap();
    let iwd = zbus::connection::Builder::address(address.as_str())
        .build()
        .await
        .unwrap();
    iwd.object_server()
        .at("/net/connman/iwd", IwdDaemon { ip: None })
        .await
        .unwrap();
    iwd.request_name(IWD).await.unwrap();

    let view = Snapshot::read(&bus).await.unwrap();
    assert!(view.unknown());
    assert_eq!(view.owner("wlan0"), Err("owner_unknown"));
    assert_eq!(view.binding("wlan0"), Err("owner_unknown"));
    assert_eq!(view.target("wlan0"), Err("owner_unknown"));
}
