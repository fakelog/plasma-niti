use super::*;
use crate::{Link, Node, Snapshot, IWD, NETD, NM, WPA};
use serde_json::json;

fn ov_text(value: &str) -> zbus::OwnedVariant {
    zbus::OwnedVariant::from(zbus::Str::from(value.to_owned()))
}

fn ov_path(value: &str) -> zbus::OwnedVariant {
    zbus::OwnedVariant::from(zbus::ObjectPath::try_from(value).unwrap())
}

fn props(items: Vec<(&str, zbus::OwnedVariant)>) -> Props {
    items
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect()
}

fn node(path: &str, items: Vec<(&str, zbus::OwnedVariant)>) -> Node {
    Node {
        path: path.into(),
        props: props(items),
    }
}

fn detail(link_type: &str) -> Detail {
    Detail {
        link_type: link_type.into(),
        up: true,
        carrier: true,
        state: "routable".into(),
        connection_name: None,
        mac: "02:00:00:00:00:01".into(),
        mtu: 1500,
        rx_bytes: 100,
        tx_bytes: 200,
        ipv4: vec!["192.0.2.10/24".into()],
        ipv6: vec!["2001:db8::10/64".into()],
        gateway: "192.0.2.1".into(),
        dns: vec!["192.0.2.53".into()],
        ssid: None,
        signal: None,
        security: None,
    }
}

#[test]
fn nm_wifi_projection_matches_python_shape() {
    let mut view = Snapshot::default();
    view.owners.insert(NM.into(), ":1.2".into());
    view.links.insert(
        "wlan0".into(),
        Link {
            nm: Some(node(
                "/nm/0",
                vec![
                    ("Interface", ov_text("wlan0")),
                    ("Managed", true.into()),
                    ("DeviceType", 2u32.into()),
                    ("State", 100u32.into()),
                ],
            )),
            ..Default::default()
        },
    );

    let mut details = Details::default();
    details.nm_wifi_available = Some(true);
    let mut wifi = detail("wlan");
    wifi.connection_name = Some("Lab".into());
    wifi.ssid = Some("Lab".into());
    wifi.signal = Some(80);
    wifi.security = Some("psk".into());
    details.nm.insert("wlan0".into(), wifi);

    let status = status_injected(&view, &details);
    assert_eq!(status["online"], json!(true));
    assert_eq!(status["active_link"], json!("wlan0"));
    assert_eq!(status["systemd_networkd"]["active"], json!(false));
    let link = &status["links"][0];
    assert_eq!(link["name"], "wlan0");
    assert_eq!(link["type"], "wlan");
    assert_eq!(link["provider_id"], NM);
    assert_eq!(link["provider_state"], "100");
    assert_eq!(link["state"], "Connected");
    assert_eq!(link["connected"], true);
    assert_eq!(link["connection_name"], "Lab");
    assert_eq!(link["ipv4"], json!(["192.0.2.10/24"]));
    assert_eq!(link["ipv6"], json!(["2001:db8::10/64"]));
    assert_eq!(link["gateway"], "192.0.2.1");
    assert_eq!(link["dns"], json!(["192.0.2.53"]));
    assert_eq!(link["ssid"], "Lab");
    assert_eq!(link["signal"], 80);
    assert_eq!(link["security"], "psk");
    assert_eq!(link["rx_bytes"], 100);
    assert_eq!(link["tx_bytes"], 200);
    assert!(link["binding"]
        .as_str()
        .is_some_and(|value| value.contains("\"owner\":\"org.freedesktop.NetworkManager\"")));
    assert_eq!(status["wifi"]["interfaces"], json!(["wlan0"]));
    assert_eq!(status["wifi"]["available"], true);
    assert_eq!(status["wifi"]["interface"], "wlan0");
    assert_eq!(status["wifi"]["primary_interface"], "wlan0");
    assert_eq!(
        status["wifi"]["connected"],
        json!({"interface": "wlan0", "ssid": "Lab", "signal": 80})
    );
}

#[test]
fn owner_conflict_projects_error_and_clears_details() {
    let mut view = Snapshot::default();
    view.owners.insert(NM.into(), ":1.2".into());
    view.owners.insert(NETD.into(), ":1.3".into());
    view.links.insert(
        "eth0".into(),
        Link {
            nm: Some(node(
                "/nm/1",
                vec![
                    ("Interface", ov_text("eth0")),
                    ("Managed", true.into()),
                    ("DeviceType", 1u32.into()),
                    ("State", 100u32.into()),
                ],
            )),
            netd: Some(node(
                "/link/1",
                vec![
                    ("AdministrativeState", ov_text("configured")),
                    ("OperationalState", ov_text("routable")),
                    ("AddressState", ov_text("routable")),
                ],
            )),
            index: Some(2),
            ..Default::default()
        },
    );
    let mut details = Details::default();
    details.nm.insert("eth0".into(), detail("ether"));

    let status = status_injected(&view, &details);
    let link = &status["links"][0];
    assert_eq!(link["error"], "owner_conflict");
    assert_eq!(link["provider_id"], "");
    assert_eq!(link["state"], "Disconnected");
    assert_eq!(link["connected"], false);
    assert_eq!(link["binding"], "");
    assert_eq!(link["ipv4"], json!([]));
    assert_eq!(link["ipv6"], json!([]));
    assert_eq!(link["dns"], json!([]));
    assert_eq!(link["gateway"], "");
    assert_eq!(status["online"], false);
    assert_eq!(status["active_link"], "");
}

#[test]
fn networkd_detail_projects_ready_ethernet() {
    let mut view = Snapshot::default();
    view.owners.insert(NETD.into(), ":1.3".into());
    view.links.insert(
        "eth0".into(),
        Link {
            netd: Some(node(
                "/link/7",
                vec![
                    ("AdministrativeState", ov_text("configured")),
                    ("OperationalState", ov_text("routable")),
                    ("AddressState", ov_text("routable")),
                ],
            )),
            index: Some(7),
            ..Default::default()
        },
    );
    let mut details = Details::default();
    let mut eth = detail("ether");
    eth.rx_bytes = 1234;
    eth.tx_bytes = 5678;
    details.netd.insert("eth0".into(), eth);

    let status = status_injected(&view, &details);
    let link = &status["links"][0];
    assert_eq!(link["provider_id"], NETD);
    assert_eq!(link["provider_state"], "routable");
    assert_eq!(link["state"], "Connected");
    assert_eq!(link["connected"], true);
    assert_eq!(link["mac"], "02:00:00:00:00:01");
    assert_eq!(link["mtu"], 1500);
    assert_eq!(link["rx_bytes"], 1234);
    assert_eq!(link["tx_bytes"], 5678);
    assert_eq!(link["ipv4"], json!(["192.0.2.10/24"]));
    assert_eq!(link["gateway"], "192.0.2.1");
    assert_eq!(link["dns"], json!(["192.0.2.53"]));
    assert_eq!(status["systemd_networkd"]["active"], true);
    assert_eq!(status["wifi"]["available"], false);
    assert_eq!(status["wifi"]["interfaces"], json!([]));
    let binding: serde_json::Value =
        serde_json::from_str(link["binding"].as_str().unwrap()).unwrap();
    assert_eq!(binding["owner"], NETD);
    assert_eq!(binding["ifindex"], "7");
}

#[test]
fn iwd_projection_requires_association_and_ready_link() {
    let mut view = Snapshot::default();
    view.owners.insert(IWD.into(), ":1.11".into());
    view.owners.insert(NETD.into(), ":1.13".into());
    view.iwd_ip = Some(false);
    view.networks.insert(
        "/net".into(),
        props(vec![("Name", ov_text("Lab")), ("Type", ov_text("psk"))]),
    );
    view.links.insert(
        "wlan0".into(),
        Link {
            iwd: Some(node(
                "/iwd/0",
                vec![("Name", ov_text("wlan0")), ("Powered", true.into())],
            )),
            station: Some(props(vec![
                ("State", ov_text("connected")),
                ("ConnectedNetwork", ov_path("/net")),
            ])),
            netd: Some(node(
                "/link/7",
                vec![
                    ("AdministrativeState", ov_text("configured")),
                    ("OperationalState", ov_text("routable")),
                    ("AddressState", ov_text("routable")),
                    ("IPv4AddressState", ov_text("routable")),
                ],
            )),
            index: Some(7),
            ..Default::default()
        },
    );
    let mut details = Details::default();
    details.netd.insert("wlan0".into(), detail("wlan"));
    details.iwd_signal.insert("wlan0".into(), 80);

    let status = status_injected(&view, &details);
    let link = &status["links"][0];
    assert_eq!(link["type"], "wlan");
    assert_eq!(link["provider_id"], NETD);
    assert_eq!(link["state"], "Connected");
    assert_eq!(link["ssid"], "Lab");
    assert_eq!(link["security"], "psk");
    assert_eq!(link["signal"], 80);
    assert_eq!(status["wifi"]["available"], true);
    assert_eq!(
        status["wifi"]["connected"],
        json!({"interface": "wlan0", "ssid": "Lab", "signal": 80})
    );

    view.links
        .get_mut("wlan0")
        .unwrap()
        .netd
        .as_mut()
        .unwrap()
        .props
        .insert("AddressState".into(), ov_text("degraded"));
    assert_eq!(
        status_injected(&view, &details)["links"][0]["state"],
        "Connecting"
    );
    view.links
        .get_mut("wlan0")
        .unwrap()
        .netd
        .as_mut()
        .unwrap()
        .props
        .insert("AddressState".into(), ov_text("routable"));
    view.links
        .get_mut("wlan0")
        .unwrap()
        .station
        .as_mut()
        .unwrap()
        .insert("State".into(), ov_text("disconnected"));
    let status = status_injected(&view, &details);
    let link = &status["links"][0];
    assert_eq!(link["state"], "Disconnected");
    assert_eq!(link["ssid"], "");
    assert_eq!(link["ipv4"], json!([]));
    assert_eq!(status["online"], false);
    assert!(status["wifi"].get("connected").is_none());
}

#[test]
fn wpa_projection_marks_incomplete_state_disconnected() {
    let mut view = Snapshot::default();
    view.owners.insert(WPA.into(), ":1.4".into());
    view.owners.insert(NETD.into(), ":1.3".into());
    view.links.insert(
        "wlan0".into(),
        Link {
            netd: Some(node(
                "/link/3",
                vec![
                    ("AdministrativeState", ov_text("configured")),
                    ("OperationalState", ov_text("routable")),
                    ("AddressState", ov_text("routable")),
                ],
            )),
            wpa: Some(node("/wpa/0", vec![("Ifname", ov_text("wlan0"))])),
            index: Some(3),
            ..Default::default()
        },
    );
    let mut details = Details::default();
    details.netd.insert("wlan0".into(), detail("wlan"));
    details.wpa.insert(
        "wlan0".into(),
        WpaInfo {
            ssid: "Cafe".into(),
            completed: false,
        },
    );

    let status = status_injected(&view, &details);
    let link = &status["links"][0];
    assert_eq!(link["state"], "Disconnected");
    assert_eq!(link["ssid"], "");
    assert_eq!(link["ipv4"], json!([]));
    assert_eq!(status["wifi"]["available"], true);
    assert!(status["wifi"].get("connected").is_none());

    details.wpa.insert(
        "wlan0".into(),
        WpaInfo {
            ssid: "Cafe".into(),
            completed: true,
        },
    );
    let status = status_injected(&view, &details);
    let link = &status["links"][0];
    assert_eq!(link["state"], "Connected");
    assert_eq!(link["ssid"], "Cafe");
    assert_eq!(status["wifi"]["connected"]["ssid"], "Cafe");
    assert_eq!(status["wifi"]["connected"]["signal"], 0);
}

#[test]
fn networkd_describe_json_is_parsed_without_sysfs_or_netlink() {
    let value = json!({
        "Index": 2,
        "Name": "eth0",
        "Type": "ether",
        "Flags": 65537,
        "FlagsString": "up,broadcast,running,lower-up",
        "KernelOperationalStateString": "up",
        "MTU": 1500,
        "HardwareAddress": [2, 0, 0, 0, 0, 1],
        "AdministrativeState": "configured",
        "OperationalState": "routable",
        "CarrierState": "carrier",
        "Addresses": [
            {"Family": 2, "AddressString": "192.0.2.10", "PrefixLength": 24},
            {"Family": 10, "AddressString": "2001:db8::10", "PrefixLength": 64},
            {"Family": 10, "AddressString": "fe80::1", "PrefixLength": 64}
        ],
        "Routes": [
            {
                "Family": 2,
                "DestinationPrefixLength": 0,
                "DestinationString": "0.0.0.0",
                "GatewayString": "192.0.2.1"
            },
            {
                "Family": 10,
                "DestinationPrefixLength": 0,
                "DestinationString": "::",
                "GatewayString": "fe80::1"
            }
        ],
        "DNS": [
            {"Family": 2, "AddressString": "192.0.2.53"},
            {"Family": 10, "AddressString": "2001:db8::53"}
        ]
    });
    let parsed = netd_detail("eth0", &value);
    assert_eq!(parsed.link_type, "ether");
    assert!(parsed.up);
    assert!(parsed.carrier);
    assert_eq!(parsed.state, "up");
    assert_eq!(parsed.mac, "02:00:00:00:00:01");
    assert_eq!(parsed.mtu, 1500);
    assert_eq!(parsed.rx_bytes, 0);
    assert_eq!(parsed.tx_bytes, 0);
    assert_eq!(parsed.ipv4, vec!["192.0.2.10/24"]);
    assert_eq!(parsed.ipv6, vec!["2001:db8::10/64"]);
    assert_eq!(parsed.gateway, "192.0.2.1");
    assert_eq!(parsed.dns, vec!["192.0.2.53", "2001:db8::53"]);
}

#[test]
fn nm_security_flags_follow_documented_enum_values() {
    let ap = |flags: u32, wpa: u32, rsn: u32| {
        props(vec![
            ("Flags", flags.into()),
            ("WpaFlags", wpa.into()),
            ("RsnFlags", rsn.into()),
        ])
    };
    assert_eq!(nm_security(&ap(0, 0, 0)), "");
    assert_eq!(nm_security(&ap(1, 0, 0)), "wep");
    assert_eq!(nm_security(&ap(0, 0, 0x100)), "wpa2");
    assert_eq!(nm_security(&ap(0, 0, 0x400)), "wpa3");
    assert_eq!(nm_security(&ap(0, 0, 0x800)), "owe");
    assert_eq!(nm_security(&ap(0, 0, 0x200)), "wpa2 802.1x");
}
