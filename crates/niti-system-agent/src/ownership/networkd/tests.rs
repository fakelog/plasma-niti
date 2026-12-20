use super::*;
use serde_json::json;

fn fixture(selected: bool) -> (kernel::Link, Value) {
    let link = serde_json::from_value(json!({
        "index": 7, "mac": "020000000001", "selected": selected,
        "interface": "eth0", "names": ["niti-ready-020000000001"], "mtu": 1500, "up": true
    })).unwrap();
    let mut description = json!({
        "Index": 7, "Name": "eth0", "Type": "ether",
        "HardwareAddress": [2,0,0,0,0,1], "PermanentHardwareAddress": [2,0,0,0,0,1],
        "AlternativeNames": ["niti-ready-020000000001"], "AdministrativeState": "unmanaged"
    });
    if selected {
        description["AlternativeNames"] = json!(["niti-ready-020000000001", "niti-networkd-020000000001"]);
        description["AdministrativeState"] = json!("configured");
        description["ActivationPolicy"] = json!("manual");
        description["RequiredForOnline"] = json!(false);
        description["NetworkFile"] = json!("/etc/systemd/network/10-niti-020000000001.network");
    }
    (link, description)
}

#[test]
fn requires_consistent_selector_state_and_profile() {
    for (selected, state) in [(false, "unmanaged"), (true, "configured")] {
        let (mut link, data) = fixture(selected);
        assert_eq!(validate_describe(&data.to_string(), "eth0", &link, state), Ok(selected));
        link.selected = !selected;
        assert_eq!(validate_describe(&data.to_string(), "eth0", &link, state), Err(ApiError::Conflict));
    }
}

#[test]
fn refuses_foreign_profiles_and_network_dependencies() {
    let (link, data) = fixture(true);
    for (key, value) in [
        ("NetworkFile", json!("/etc/systemd/network/other.network")),
        ("NetworkFile", json!("/run/systemd/network/10-niti-020000000001.network")),
        ("AlternativeNames", json!(["niti-ready-020000000001", "niti-networkd-020000000001", "lan0"])),
        ("ActivationPolicy", json!("up")), ("RequiredForOnline", json!(true)),
        ("DNSSettings", json!([{"DNSDefaultRoute": true}])),
        ("NetworkFileDropins", json!(["override.conf"])),
        ("DHCPv4Client", json!({})), ("DHCPv6Client", json!({})),
        ("NDisc", json!({})), ("DNS", json!([{}])), ("Routes", json!([{}])),
        ("Addresses", json!([{}])), ("NextHops", json!([{}])),
    ] {
        let mut changed = data.clone();
        changed[key] = value;
        assert_eq!(validate_describe(&changed.to_string(), "eth0", &link, "configured"),
                   Err(ApiError::Conflict), "{key}");
    }
}
