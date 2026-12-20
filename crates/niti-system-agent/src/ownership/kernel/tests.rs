use super::*;

const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];

fn device(selected: bool) -> Vec<u8> {
    let mut data = vec![0; 16];
    data[2..4].copy_from_slice(&1u16.to_ne_bytes());
    data[4..8].copy_from_slice(&7u32.to_ne_bytes());
    data.extend(attribute(3, b"eth0\0"));
    data.extend(attribute(1, &MAC));
    data.extend(attribute(54, &MAC));
    data.extend(attribute(4, &1500u32.to_ne_bytes()));
    let mut properties = attribute(53, b"niti-ready-020000000001\0");
    if selected {
        properties.extend(attribute(53, b"niti-networkd-020000000001\0"));
    }
    data.extend(attribute(52, &properties));
    data
}

#[test]
fn only_the_reserved_selector_changes() {
    let old = parse_link(&device(false), "eth0").unwrap().unwrap();
    let mut new = parse_link(&device(true), "eth0").unwrap().unwrap();
    assert!(new.selected);
    new.selected = false;
    assert_eq!(old, new);
    for (enabled, kind) in [(true, 108), (false, 109)] {
        let packet = selector_request(&old, enabled);
        assert_eq!(short(&packet, 4), Ok(kind));
        assert_eq!(word(&packet, 20), Ok(0));
        assert_eq!(short(&packet, 34), Ok(53));
        assert_eq!(&packet[36..60], b"niti-ready-020000000001\0");
        assert_eq!(short(&packet, 62), Ok(0x8034));
        assert_eq!(short(&packet, 66), Ok(53));
        assert_eq!(&packet[68..95], b"niti-networkd-020000000001\0");
        assert_eq!(packet.len(), 96);
    }
}

#[test]
fn remote_peer_does_not_shadow_a_local_index_or_hide_a_local_master() {
    let mut data = device(false);
    data.extend(attribute(libc::IFLA_LINK, &2u32.to_ne_bytes()));
    data.extend(attribute(libc::IFLA_MASTER, &3u32.to_ne_bytes()));
    let mut dependencies = BTreeSet::new();
    collect_dependencies(&data, &mut dependencies).unwrap();
    assert_eq!(dependencies, BTreeSet::from([2, 3]));
    data.extend(attribute(libc::IFLA_LINK_NETNSID, &0u32.to_ne_bytes()));
    dependencies.clear();
    collect_dependencies(&data, &mut dependencies).unwrap();
    assert_eq!(dependencies, BTreeSet::from([3]));
}

#[test]
fn network_topology_or_identity_drift_is_not_eligible() {
    for extra in [
        attribute(10, &4u32.to_ne_bytes()),
        attribute(5, &8u32.to_ne_bytes()),
        attribute(18, &[]),
        attribute(1, &[2, 0, 0, 0, 0, 2]),
    ] {
        let mut data = device(false);
        data.extend(extra);
        assert_eq!(parse_link(&data, "eth0"), Err(Conflict));
    }
    let mut truncated = device(true);
    truncated.pop();
    assert_eq!(parse_link(&truncated, "eth0"), Err(ServiceUnavailable));
    assert_eq!(parse_link(&device(true), "eth1"), Ok(None));
}

#[test]
fn routes_on_this_interface_include_multipath_and_indirect_routes() {
    let route = |kind, value: &[u8]| {
        let mut body = vec![0; 12];
        body.extend(attribute(kind, value));
        route_clear(&body, 7)
    };
    assert_eq!(route(4, &8u32.to_ne_bytes()), Ok(()));
    assert_eq!(route(4, &7u32.to_ne_bytes()), Err(Conflict));
    assert_eq!(route(3, &7u32.to_ne_bytes()), Err(Conflict));
    assert_eq!(route(30, &42u32.to_ne_bytes()), Err(Conflict));
    let mut paths = Vec::new();
    for index in [8u32, 7] {
        paths.extend(8u16.to_ne_bytes());
        paths.extend([0, 0]);
        paths.extend(index.to_ne_bytes());
    }
    assert_eq!(route(9, &paths[..8]), Ok(()));
    assert_eq!(route(9, &paths), Err(Conflict));
    assert_eq!(route(9, &[0; 8]), Err(Conflict));
}

#[test]
fn only_complete_kernel_results_confirm_an_operation() {
    let mut packet = request(2, 0, &[0; 4]);
    let mut reject = |_: &[u8]| Err(Conflict);
    assert_eq!(receive(&packet, None, &mut reject), Ok(true));
    assert_eq!(receive(&packet, Some(16), &mut reject), Err(ServiceUnavailable));
    packet[16..].copy_from_slice(&(-1i32).to_ne_bytes());
    assert_eq!(receive(&packet, None, &mut reject), Err(ServiceUnavailable));
    let mut done = request(3, 0, &[0; 4]);
    assert_eq!(receive(&done, Some(16), &mut reject), Ok(true));
    done[6..8].copy_from_slice(&16u16.to_ne_bytes());
    assert_eq!(receive(&done, Some(16), &mut reject), Err(ServiceUnavailable));
    done[8..12].copy_from_slice(&9u32.to_ne_bytes());
    assert_eq!(receive(&done, Some(16), &mut reject), Err(ServiceUnavailable));
}
