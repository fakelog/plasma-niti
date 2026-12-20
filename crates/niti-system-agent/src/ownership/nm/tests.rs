use super::*;

#[test]
fn requires_the_prepared_ethernet_identity() {
    assert_eq!(normalize_hwaddr("02:00:00:00:0A:ff").as_deref(), Some("020000000aff"));
    for value in ["", "02:00:00:00:00", "02:00:00:00:00:00:01", "02-00-00-00-00-01", "02:00:00:00:00:X1"] {
        assert_eq!(normalize_hwaddr(value), None);
    }
}

#[test]
fn empty_ip_objects_are_not_leases_but_routes_and_resolvers_block_transfer() {
    let mut props = HashMap::from([("Gateway".to_owned(), OwnedVariant::from(zbus::Str::from("")))]);
    for key in ["AddressData", "RouteData", "Nameservers", "Domains", "Searches", "DnsOptions",
                "NameserverData", "WinsServerData"] {
        props.insert(key.to_owned(), OwnedVariant::try_from(zbus::Variant::from(Vec::<String>::new())).unwrap());
    }
    assert_eq!(check_ip_config(&props, true), Ok(()));
    for key in ["AddressData", "RouteData", "NameserverData", "Domains"] {
        let value = OwnedVariant::try_from(zbus::Variant::from(vec!["entry".to_owned()])).unwrap();
        let old = props.insert(key.to_owned(), value).unwrap();
        assert_eq!(check_ip_config(&props, true), Err(ApiError::Conflict));
        props.insert(key.to_owned(), old);
    }
}

#[test]
fn uncertain_set_managed_reply_never_means_refusal() {
    let error = zbus::Error::FDO(Box::new(fdo::Error::NoReply(String::new())));
    assert_eq!(dispatch_error(error), ApiError::ServiceUnavailable);
}
