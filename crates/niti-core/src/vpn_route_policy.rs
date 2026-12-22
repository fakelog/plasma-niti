#![allow(dead_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::valid_interface_name;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct CanonicalPrefix {
    address: IpAddr,
    prefix_len: u8,
}

impl CanonicalPrefix {
    pub(crate) fn new(address: IpAddr, prefix_len: u8) -> Option<Self> {
        let address = match address {
            IpAddr::V4(address) => {
                if prefix_len > 32 {
                    return None;
                }
                let mask = if prefix_len == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix_len)
                };
                IpAddr::V4(Ipv4Addr::from(u32::from(address) & mask))
            }
            IpAddr::V6(address) => {
                if prefix_len > 128 {
                    return None;
                }
                let mask = if prefix_len == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix_len)
                };
                IpAddr::V6(Ipv6Addr::from(u128::from(address) & mask))
            }
        };
        Some(Self {
            address,
            prefix_len,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VpnRoute {
    network_space: String,
    table: u32,
    prefix: CanonicalPrefix,
    interface: String,
}

impl VpnRoute {
    pub(crate) fn new(
        network_space: impl Into<String>,
        table: u32,
        prefix: CanonicalPrefix,
        interface: impl Into<String>,
    ) -> Option<Self> {
        let network_space = network_space.into();
        let interface = interface.into();
        if network_space.is_empty() || !valid_interface_name(&interface) {
            return None;
        }
        Some(Self {
            network_space,
            table,
            prefix,
            interface,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RoutePolicyDecision {
    NoCompetingInterface,
    RejectCompetingInterface,
}

/// `NoCompetingInterface` only means the route key has no competing outgoing
/// interface; it does not authorize a write or a provider transfer.
pub(crate) fn decide_route(existing: &[VpnRoute], candidate: &VpnRoute) -> RoutePolicyDecision {
    if existing.iter().any(|route| {
        route.network_space == candidate.network_space
            && route.table == candidate.table
            && route.prefix == candidate.prefix
            && route.interface != candidate.interface
    }) {
        RoutePolicyDecision::RejectCompetingInterface
    } else {
        RoutePolicyDecision::NoCompetingInterface
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(a: u8, b: u8, c: u8, d: u8, prefix_len: u8) -> CanonicalPrefix {
        CanonicalPrefix::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), prefix_len).unwrap()
    }

    fn v6(segments: [u16; 8], prefix_len: u8) -> CanonicalPrefix {
        CanonicalPrefix::new(
            IpAddr::V6(Ipv6Addr::new(
                segments[0],
                segments[1],
                segments[2],
                segments[3],
                segments[4],
                segments[5],
                segments[6],
                segments[7],
            )),
            prefix_len,
        )
        .unwrap()
    }

    fn route(
        network_space: &str,
        table: u32,
        prefix: CanonicalPrefix,
        interface: &str,
    ) -> VpnRoute {
        VpnRoute::new(network_space, table, prefix, interface).unwrap()
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum RouteWritePlan {
        RejectCompetingInterface,
        WriteThenCompensate { candidate: VpnRoute },
    }

    fn plan_route_write(existing: &[VpnRoute], candidate: &VpnRoute) -> RouteWritePlan {
        match decide_route(existing, candidate) {
            RoutePolicyDecision::NoCompetingInterface => RouteWritePlan::WriteThenCompensate {
                candidate: candidate.clone(),
            },
            RoutePolicyDecision::RejectCompetingInterface => {
                RouteWritePlan::RejectCompetingInterface
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ApplyOutcome {
        RejectedWithoutWrite,
        InjectedErrorAfterWrite,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum RollbackError {
        RestorationUnverified,
    }

    fn prefix_contains(prefix: CanonicalPrefix, destination: Ipv4Addr) -> bool {
        CanonicalPrefix::new(IpAddr::V4(destination), prefix.prefix_len) == Some(prefix)
    }

    struct RouteTableFixture {
        routes: Vec<VpnRoute>,
        write_attempts: usize,
        fail_next_removal: bool,
    }

    impl RouteTableFixture {
        fn new(routes: Vec<VpnRoute>) -> Self {
            Self {
                routes,
                write_attempts: 0,
                fail_next_removal: false,
            }
        }

        fn selected_interface(
            &self,
            network_space: &str,
            table: u32,
            destination: Ipv4Addr,
        ) -> Option<&str> {
            self.routes
                .iter()
                .filter(|route| {
                    route.network_space == network_space
                        && route.table == table
                        && prefix_contains(route.prefix, destination)
                })
                .max_by_key(|route| route.prefix.prefix_len)
                .map(|route| route.interface.as_str())
        }

        fn apply_candidate_with_injected_error(&mut self, plan: &RouteWritePlan) -> ApplyOutcome {
            match plan {
                RouteWritePlan::WriteThenCompensate { candidate } => {
                    self.write_attempts += 1;
                    self.routes.push(candidate.clone());
                    ApplyOutcome::InjectedErrorAfterWrite
                }
                RouteWritePlan::RejectCompetingInterface => ApplyOutcome::RejectedWithoutWrite,
            }
        }

        fn compensate_after_error(
            &mut self,
            plan: &RouteWritePlan,
            expected_routes: &[VpnRoute],
        ) -> Result<(), RollbackError> {
            if let RouteWritePlan::WriteThenCompensate { candidate } = plan {
                if !self.fail_next_removal {
                    if let Some(index) = self.routes.iter().rposition(|route| route == candidate) {
                        self.routes.remove(index);
                    }
                }
                self.fail_next_removal = false;
            }
            if self.routes.as_slice() == expected_routes {
                Ok(())
            } else {
                Err(RollbackError::RestorationUnverified)
            }
        }
    }

    #[test]
    fn canonical_prefix_masks_host_bits_and_rejects_invalid_lengths() {
        assert_eq!(v4(10, 0, 0, 7, 24), v4(10, 0, 0, 0, 24));
        assert_eq!(v4(192, 0, 2, 1, 0), v4(0, 0, 0, 0, 0));
        assert_eq!(v4(255, 255, 255, 255, 32), v4(255, 255, 255, 255, 32));
        assert_eq!(
            v6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x1234], 64),
            v6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0], 64)
        );
        assert_eq!(v6([0xffff; 8], 128), v6([0xffff; 8], 128));
        assert_eq!(v6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1], 0), v6([0; 8], 0));
        assert!(CanonicalPrefix::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 33).is_none());
        assert!(CanonicalPrefix::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 129).is_none());
    }

    #[test]
    fn route_requires_network_space_and_valid_interface() {
        let prefix = v4(10, 0, 0, 0, 24);
        assert!(VpnRoute::new("", 100, prefix, "vpn0").is_none());
        assert!(VpnRoute::new("netns-a", 100, prefix, "").is_none());
        assert!(VpnRoute::new("netns-a", 100, prefix, "vpn/0").is_none());
        assert!(VpnRoute::new("netns-a", 100, prefix, "vpn0").is_some());
    }

    #[test]
    fn competing_interface_is_rejected_only_within_same_network_space_table_and_prefix() {
        let prefix = v4(10, 10, 0, 1, 16);
        let existing = route("netns-a", 100, prefix, "vpn0");
        let competing = route("netns-a", 100, prefix, "vpn1");
        assert_eq!(
            decide_route(&[existing.clone()], &competing),
            RoutePolicyDecision::RejectCompetingInterface
        );

        let other_space = route("netns-b", 100, prefix, "vpn1");
        assert_eq!(
            decide_route(&[existing.clone()], &other_space),
            RoutePolicyDecision::NoCompetingInterface
        );

        let other_table = route("netns-a", 200, prefix, "vpn1");
        assert_eq!(
            decide_route(&[existing.clone()], &other_table),
            RoutePolicyDecision::NoCompetingInterface
        );

        let other_prefix = route("netns-a", 100, v4(10, 11, 0, 0, 16), "vpn1");
        assert_eq!(
            decide_route(&[existing.clone()], &other_prefix),
            RoutePolicyDecision::NoCompetingInterface
        );

        let other_length = route("netns-a", 100, v4(10, 10, 0, 0, 24), "vpn1");
        assert_eq!(
            decide_route(&[existing], &other_length),
            RoutePolicyDecision::NoCompetingInterface
        );
    }

    #[test]
    fn same_interface_and_canonical_equivalent_prefix_do_not_conflict() {
        let existing = route("netns-a", 100, v4(10, 10, 0, 1, 16), "vpn0");
        let same_interface = route("netns-a", 100, v4(10, 10, 0, 9, 16), "vpn0");
        assert_eq!(
            decide_route(&[existing.clone()], &same_interface),
            RoutePolicyDecision::NoCompetingInterface
        );

        let competing = route("netns-a", 100, v4(10, 10, 0, 9, 16), "vpn1");
        assert_eq!(
            decide_route(&[existing], &competing),
            RoutePolicyDecision::RejectCompetingInterface
        );
    }

    #[test]
    fn rejection_is_independent_of_registration_order() {
        let a = route("netns-a", 100, v4(10, 0, 0, 0, 8), "vpn0");
        let b = route("netns-a", 100, v4(10, 0, 0, 0, 8), "vpn1");
        assert_eq!(
            decide_route(&[a.clone()], &b),
            RoutePolicyDecision::RejectCompetingInterface
        );
        assert_eq!(
            decide_route(&[b.clone()], &a),
            RoutePolicyDecision::RejectCompetingInterface
        );
        assert_eq!(
            decide_route(&[], &a),
            RoutePolicyDecision::NoCompetingInterface
        );
    }

    #[test]
    fn any_competing_interface_in_snapshot_rejects_candidate() {
        let prefix = v4(10, 0, 0, 0, 8);
        let other_table = route("netns-a", 200, prefix, "vpn0");
        let competing = route("netns-a", 100, prefix, "vpn1");
        let candidate = route("netns-a", 100, prefix, "vpn2");
        let mut snapshot = [other_table, competing];
        assert_eq!(
            decide_route(&snapshot, &candidate),
            RoutePolicyDecision::RejectCompetingInterface
        );
        snapshot.reverse();
        assert_eq!(
            decide_route(&snapshot, &candidate),
            RoutePolicyDecision::RejectCompetingInterface
        );
    }

    #[test]
    fn ipv6_competing_interface_uses_canonical_prefix() {
        let existing = route(
            "netns-a",
            100,
            v6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1], 64),
            "vpn0",
        );
        let competing = route(
            "netns-a",
            100,
            v6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2], 64),
            "vpn1",
        );
        assert_eq!(
            decide_route(&[existing], &competing),
            RoutePolicyDecision::RejectCompetingInterface
        );
    }

    #[test]
    fn partial_route_write_rollback_restores_effective_route_without_removing_unrelated_routes() {
        let network_space = "netns-a";
        let table = 100;
        let baseline = route(network_space, table, v4(10, 0, 0, 0, 8), "base0");
        let unrelated = route(network_space, table, v4(192, 168, 0, 0, 16), "lan0");
        let candidate = route(network_space, table, v4(10, 20, 0, 0, 16), "vpn0");
        let destination = Ipv4Addr::new(10, 20, 0, 5);
        let mut fixture = RouteTableFixture::new(vec![baseline, unrelated]);
        let baseline_routes = fixture.routes.clone();
        assert_eq!(
            fixture.selected_interface(network_space, table, destination),
            Some("base0")
        );

        let plan = plan_route_write(&fixture.routes, &candidate);
        assert_eq!(
            plan,
            RouteWritePlan::WriteThenCompensate {
                candidate: candidate.clone()
            }
        );
        assert_eq!(
            fixture.apply_candidate_with_injected_error(&plan),
            ApplyOutcome::InjectedErrorAfterWrite
        );
        assert_eq!(
            fixture.selected_interface(network_space, table, destination),
            Some("vpn0")
        );

        assert_eq!(
            fixture.compensate_after_error(&plan, &baseline_routes),
            Ok(())
        );
        assert_eq!(fixture.routes, baseline_routes);
        assert_eq!(
            fixture.selected_interface(network_space, table, destination),
            Some("base0")
        );
        assert!(fixture
            .routes
            .iter()
            .any(|route| route.prefix == v4(192, 168, 0, 0, 16) && route.interface == "lan0"));
    }

    #[test]
    fn equal_competing_prefix_is_rejected_without_a_write() {
        let existing = route("netns-a", 100, v4(10, 20, 0, 0, 16), "base0");
        let candidate = route("netns-a", 100, v4(10, 20, 0, 0, 16), "vpn0");
        let mut fixture = RouteTableFixture::new(vec![existing]);
        let initial_routes = fixture.routes.clone();
        let plan = plan_route_write(&fixture.routes, &candidate);
        assert_eq!(plan, RouteWritePlan::RejectCompetingInterface);
        assert_eq!(
            fixture.apply_candidate_with_injected_error(&plan),
            ApplyOutcome::RejectedWithoutWrite
        );
        assert_eq!(fixture.write_attempts, 0);
        assert_eq!(fixture.routes, initial_routes);
        assert_eq!(
            fixture.compensate_after_error(&plan, &initial_routes),
            Ok(())
        );
    }

    #[test]
    fn unverified_rollback_does_not_report_success() {
        let baseline = route("netns-a", 100, v4(10, 0, 0, 0, 8), "base0");
        let candidate = route("netns-a", 100, v4(10, 20, 0, 0, 16), "vpn0");
        let destination = Ipv4Addr::new(10, 20, 0, 5);
        let mut fixture = RouteTableFixture::new(vec![baseline]);
        let baseline_routes = fixture.routes.clone();
        let plan = plan_route_write(&fixture.routes, &candidate);
        assert_eq!(
            fixture.apply_candidate_with_injected_error(&plan),
            ApplyOutcome::InjectedErrorAfterWrite
        );
        fixture.fail_next_removal = true;
        assert_eq!(
            fixture.compensate_after_error(&plan, &baseline_routes),
            Err(RollbackError::RestorationUnverified)
        );
        assert_eq!(
            fixture.selected_interface("netns-a", 100, destination),
            Some("vpn0")
        );
    }
}
