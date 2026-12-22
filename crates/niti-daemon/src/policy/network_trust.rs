use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Epoch(u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Generation {
    epoch: Epoch,
    sequence: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Connection {
    link: &'static str,
    provider_instance: &'static str,
    provider_interface: &'static str,
    generation: Generation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AdminMatch {
    entry: &'static str,
    expected_network: &'static str,
    revision: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AdminIncarnation {
    admin: AdminMatch,
    sequence: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Binding {
    connection: Connection,
    admin: AdminIncarnation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Evidence {
    IndependentFixture(SourceInstance),
    ClientDecision(bool),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SourceInstance {
    epoch: Epoch,
    sequence: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Proof {
    binding: Binding,
    attested_network: &'static str,
    request: u64,
    expires_at: u64,
    evidence: Evidence,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AdminObservation {
    Matched(AdminMatch),
    Missing,
    Ambiguous,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Change {
    link: &'static str,
}

#[derive(Default)]
struct LinkState {
    connection: Option<Connection>,
    admin: Option<AdminIncarnation>,
    admin_sequence: u64,
    request_sequence: u64,
    pending: Option<PendingRequest>,
    last_observed: Option<u64>,
    proof: Option<Proof>,
    trusted: bool,
}

struct PendingRequest {
    id: u64,
    deadline: u64,
}

struct NetworkTrust {
    epoch: Epoch,
    max_lifetime: u64,
    sequence: u64,
    source: Option<SourceInstance>,
    source_sequence: u64,
    links: BTreeMap<&'static str, LinkState>,
}

impl NetworkTrust {
    fn new(epoch: Epoch, max_lifetime: u64) -> Self {
        Self {
            epoch,
            max_lifetime,
            sequence: 0,
            source: None,
            source_sequence: 0,
            links: BTreeMap::new(),
        }
    }

    fn attach_source(&mut self) -> SourceInstance {
        assert!(self.source.is_none());
        self.source_sequence += 1;
        let source = SourceInstance { epoch: self.epoch, sequence: self.source_sequence };
        self.source = Some(source);
        source
    }

    fn lose_source(&mut self, source: SourceInstance) -> Vec<Change> {
        if self.source != Some(source) {
            return Vec::new();
        }
        self.source = None;
        let mut changes = Vec::new();
        for (&link, state) in &mut self.links {
            state.pending = None;
            state.proof = None;
            if state.trusted {
                state.trusted = false;
                changes.push(Change { link });
            }
        }
        changes
    }

    fn connect(
        &mut self,
        link: &'static str,
        provider_instance: &'static str,
        provider_interface: &'static str,
    ) -> Option<Change> {
        self.sequence += 1;
        let connection = Connection {
            link,
            provider_instance,
            provider_interface,
            generation: Generation {
                epoch: self.epoch,
                sequence: self.sequence,
            },
        };
        let state = self.links.entry(link).or_default();
        let change = state.trusted.then_some(Change { link });
        state.connection = Some(connection);
        state.pending = None;
        state.admin = None;
        state.proof = None;
        state.trusted = false;
        change
    }

    fn disconnect(&mut self, link: &'static str) -> Option<Change> {
        let state = self.links.get_mut(link)?;
        let change = state.trusted.then_some(Change { link });
        state.connection = None;
        state.pending = None;
        state.admin = None;
        state.proof = None;
        state.trusted = false;
        change
    }

    fn observe_admin(
        &mut self,
        link: &'static str,
        generation: Generation,
        observation: AdminObservation,
    ) -> Option<Change> {
        let state = self.links.get_mut(link)?;
        if state.connection?.generation != generation {
            return None;
        }
        match observation {
            AdminObservation::Matched(admin) => {
                if state.admin.is_some_and(|current| current.admin == admin) {
                    return None;
                }
                state.admin_sequence += 1;
                let admin = AdminIncarnation {
                    admin,
                    sequence: state.admin_sequence,
                };
                let change = state.trusted.then_some(Change { link });
                state.admin = Some(admin);
                state.pending = None;
                state.proof = None;
                state.trusted = false;
                change
            }
            AdminObservation::Missing | AdminObservation::Ambiguous => {
                let change = state.trusted.then_some(Change { link });
                state.admin = None;
                state.pending = None;
                state.proof = None;
                state.trusted = false;
                change
            }
        }
    }

    fn begin_request(&mut self, link: &'static str, now: u64) -> (Option<u64>, Option<Change>) {
        let (reversed, change) = self.observe_time(link, now);
        if reversed {
            return (None, change);
        }
        (self.issue_request(link, now), change)
    }

    fn issue_request(&mut self, link: &str, now: u64) -> Option<u64> {
        self.source?;
        let state = self.links.get_mut(link)?;
        state.connection?;
        state.admin?;
        state.pending = None;
        state.request_sequence = state.request_sequence.checked_add(1)?;
        state.pending = Some(PendingRequest {
            id: state.request_sequence,
            deadline: now.checked_add(self.max_lifetime)?,
        });
        Some(state.request_sequence)
    }

    fn submit_proof(&mut self, link: &'static str, proof: Proof, now: u64) -> Vec<Change> {
        let mut changes = Vec::new();
        if let Some(change) = self.expire(link, now) {
            changes.push(change);
        }
        let Some(state) = self.links.get_mut(link) else {
            return changes;
        };
        let Some((connection, admin)) = state.connection.zip(state.admin) else {
            return changes;
        };
        let Some(pending) = state.pending.as_ref() else {
            return changes;
        };
        if Some(proof.evidence) != self.source.map(Evidence::IndependentFixture)
            || proof.binding != (Binding { connection, admin })
            || pending.id != proof.request
        {
            return changes;
        }
        let mut proof = proof;
        proof.expires_at = proof.expires_at.min(pending.deadline);
        state.pending = None;
        if proof.expires_at <= now {
            return changes;
        }
        if proof.attested_network != admin.admin.expected_network {
            state.proof = None;
            if state.trusted {
                state.trusted = false;
                changes.push(Change { link });
            }
            return changes;
        }
        if state
            .proof
            .is_some_and(|current| proof.expires_at <= current.expires_at)
        {
            return changes;
        }
        state.proof = Some(proof);
        if !state.trusted {
            state.trusted = true;
            changes.push(Change { link });
        }
        changes
    }

    fn expire(&mut self, link: &'static str, now: u64) -> Option<Change> {
        self.observe_time(link, now).1
    }

    fn observe_time(&mut self, link: &'static str, now: u64) -> (bool, Option<Change>) {
        let Some(state) = self.links.get_mut(link) else {
            return (false, None);
        };
        let reversed = state.last_observed.replace(now).is_some_and(|last| now < last);
        if reversed {
            state.pending = None;
        } else if state.proof.is_none_or(|proof| now < proof.expires_at) {
            return (false, None);
        }
        state.proof = None;
        let change = state.trusted.then_some(Change { link });
        state.trusted = false;
        (reversed, change)
    }

    fn snapshot(&mut self, link: &'static str, now: u64) -> (Option<bool>, Option<Change>) {
        let change = self.expire(link, now);
        let decision = self.links.get(link).and_then(|state| state.connection.map(|_| state.trusted));
        (decision, change)
    }

    fn is_trusted(&self, link: &str) -> bool {
        self.links.get(link).is_some_and(|state| state.trusted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADMIN: AdminMatch = AdminMatch {
        entry: "home",
        expected_network: "network-a",
        revision: 1,
    };

    fn ready(
        epoch: u64,
        link: &'static str,
        provider_instance: &'static str,
        provider_interface: &'static str,
    ) -> NetworkTrust {
        let mut model = NetworkTrust::new(Epoch(epoch), 500);
        model.attach_source();
        assert_eq!(
            model.connect(link, provider_instance, provider_interface),
            None
        );
        let generation = model
            .links
            .get(link)
            .unwrap()
            .connection
            .unwrap()
            .generation;
        assert_eq!(
            model.observe_admin(link, generation, AdminObservation::Matched(ADMIN)),
            None
        );
        model
    }

    fn independent(model: &mut NetworkTrust, link: &'static str, expires_at: u64) -> Proof {
        let now = model.links[link].last_observed.unwrap_or(0);
        independent_at(model, link, now, expires_at)
    }

    fn independent_at(
        model: &mut NetworkTrust,
        link: &'static str,
        issued_at: u64,
        expires_at: u64,
    ) -> Proof {
        let (request, change) = model.begin_request(link, issued_at);
        assert_eq!(change, None);
        let request = request.unwrap();
        let state = model.links.get(link).unwrap();
        Proof {
            request,
            attested_network: "network-a",
            binding: Binding {
                connection: state.connection.unwrap(),
                admin: state.admin.unwrap(),
            },
            expires_at,
            evidence: Evidence::IndependentFixture(model.source.unwrap()),
        }
    }

    fn trusted(
        epoch: u64,
        link: &'static str,
        provider_instance: &'static str,
        provider_interface: &'static str,
        expires_at: u64,
        now: u64,
    ) -> NetworkTrust {
        let mut model = ready(epoch, link, provider_instance, provider_interface);
        let proof = independent(&mut model, link, expires_at);
        assert_eq!(
            model.submit_proof(link, proof, now),
            vec![Change { link }]
        );
        model
    }

    #[test]
    fn independent_proof_with_admin_match_is_only_trust_source() {
        let mut model = NetworkTrust::new(Epoch(1), 500);
        let source = model.attach_source();
        assert!(!model.is_trusted("eth0"));
        assert_eq!(model.connect("eth0", "NetworkManager", "wlan0"), None);
        let generation = model
            .links
            .get("eth0")
            .unwrap()
            .connection
            .unwrap()
            .generation;
        let connection = model.links.get("eth0").unwrap().connection.unwrap();
        let admin = AdminIncarnation {
            admin: ADMIN,
            sequence: 1,
        };

        let before_admin = Proof {
            request: 1,
            attested_network: "network-a",
            binding: Binding { connection, admin },
            expires_at: 100,
            evidence: Evidence::IndependentFixture(source),
        };
        assert_eq!(model.submit_proof("eth0", before_admin, 10), Vec::new());
        assert!(!model.is_trusted("eth0"));

        assert_eq!(
            model.observe_admin(
                "eth0",
                generation,
                AdminObservation::Matched(ADMIN)
            ),
            None
        );
        assert!(!model.is_trusted("eth0"));

        let mut client = independent(&mut model, "eth0", 100);
        client.evidence = Evidence::ClientDecision(true);
        assert_eq!(model.submit_proof("eth0", client, 10), Vec::new());
        assert!(!model.is_trusted("eth0"));

        let proof = independent(&mut model, "eth0", 100);
        assert_eq!(
            model.submit_proof("eth0", proof, 10),
            vec![Change { link: "eth0" }]
        );
        assert!(model.is_trusted("eth0"));
        assert_eq!(model.submit_proof("eth0", proof, 10), Vec::new());
        assert!(model.is_trusted("eth0"));

        let mut client_deny = independent(&mut model, "eth0", 101);
        client_deny.evidence = Evidence::ClientDecision(false);
        assert_eq!(model.submit_proof("eth0", client_deny, 20), Vec::new());
        assert!(model.is_trusted("eth0"));
    }

    #[test]
    fn proof_must_match_every_binding_component() {
        let mut model = ready(1, "eth0", "NetworkManager", "wlan0");
        let valid = independent(&mut model, "eth0", 100);
        let invalid = [
            Proof {
                binding: Binding {
                    connection: Connection {
                        provider_instance: "other",
                        ..valid.binding.connection
                    },
                    admin: valid.binding.admin,
                },
                ..valid
            },
            Proof {
                binding: Binding {
                    connection: Connection {
                        provider_interface: "wlan1",
                        ..valid.binding.connection
                    },
                    admin: valid.binding.admin,
                },
                ..valid
            },
            Proof {
                binding: Binding {
                    connection: valid.binding.connection,
                    admin: AdminIncarnation {
                        admin: AdminMatch {
                            entry: "other",
                            ..ADMIN
                        },
                        sequence: valid.binding.admin.sequence,
                    },
                },
                ..valid
            },
            Proof {
                binding: Binding {
                    connection: valid.binding.connection,
                    admin: AdminIncarnation {
                        admin: AdminMatch {
                            revision: 2,
                            ..ADMIN
                        },
                        sequence: valid.binding.admin.sequence,
                    },
                },
                ..valid
            },
            Proof {
                binding: Binding {
                    connection: valid.binding.connection,
                    admin: AdminIncarnation {
                        admin: valid.binding.admin.admin,
                        sequence: valid.binding.admin.sequence + 1,
                    },
                },
                ..valid
            },
            Proof {
                binding: Binding {
                    connection: Connection {
                        generation: Generation {
                            epoch: Epoch(1),
                            sequence: 99,
                        },
                        ..valid.binding.connection
                    },
                    admin: valid.binding.admin,
                },
                ..valid
            },
        ];
        for proof in invalid {
            assert_eq!(model.submit_proof("eth0", proof, 10), Vec::new());
            assert!(!model.is_trusted("eth0"));
        }
        assert_eq!(
            model.submit_proof("eth0", valid, 10),
            vec![Change { link: "eth0" }]
        );
    }

    #[test]
    fn transitions_are_scoped_and_carry_only_link_name() {
        let mut model = trusted(
            1,
            "eth0",
            "NetworkManager",
            "wlan0",
            100,
            10,
        );
        assert_eq!(model.connect("eth1", "NetworkManager", "wlan1"), None);
        let generation = model
            .links
            .get("eth1")
            .unwrap()
            .connection
            .unwrap()
            .generation;
        assert_eq!(
            model.observe_admin(
                "eth1",
                generation,
                AdminObservation::Matched(ADMIN)
            ),
            None
        );
        let proof = independent(&mut model, "eth1", 80);
        assert_eq!(
            model.submit_proof("eth1", proof, 10),
            vec![Change { link: "eth1" }]
        );
        assert!(model.is_trusted("eth0"));
        assert!(model.is_trusted("eth1"));

        assert_eq!(
            model.expire("eth1", 80),
            Some(Change { link: "eth1" })
        );
        assert!(model.is_trusted("eth0"));
        assert!(!model.is_trusted("eth1"));
        assert_eq!(model.expire("eth1", 80), None);
    }

    #[test]
    fn disconnect_and_aba_reconnect_reject_late_proof() {
        let mut model = trusted(
            1,
            "eth0",
            "NetworkManager",
            "wlan0",
            200,
            10,
        );
        let old = independent(&mut model, "eth0", 200);
        assert_eq!(
            model.disconnect("eth0"),
            Some(Change { link: "eth0" })
        );
        assert!(!model.is_trusted("eth0"));
        assert_eq!(model.submit_proof("eth0", old, 20), Vec::new());

        assert_eq!(model.connect("eth0", "NetworkManager", "wlan0"), None);
        let generation = model
            .links
            .get("eth0")
            .unwrap()
            .connection
            .unwrap()
            .generation;
        assert_ne!(old.binding.connection.generation, generation);
        assert_eq!(
            model.observe_admin(
                "eth0",
                old.binding.connection.generation,
                AdminObservation::Matched(AdminMatch {
                    revision: 2,
                    ..ADMIN
                })
            ),
            None
        );
        assert_eq!(model.links.get("eth0").unwrap().admin, None);
        assert_eq!(
            model.observe_admin("eth0", generation, AdminObservation::Matched(ADMIN)),
            None
        );
        assert_eq!(model.submit_proof("eth0", old, 20), Vec::new());
        assert!(!model.is_trusted("eth0"));

        let fresh = independent(&mut model, "eth0", 200);
        assert_eq!(
            model.submit_proof("eth0", fresh, 20),
            vec![Change { link: "eth0" }]
        );
        assert!(model.is_trusted("eth0"));
    }

    #[test]
    fn restart_rejects_old_epoch_proof_for_identical_aba_binding() {
        let mut old_model = trusted(
            1,
            "eth0",
            "NetworkManager",
            "wlan0",
            200,
            10,
        );
        let old = independent(&mut old_model, "eth0", 200);
        let mut restarted = ready(2, "eth0", "NetworkManager", "wlan0");
        let fresh = independent(&mut restarted, "eth0", 200);
        assert_eq!(restarted.submit_proof("eth0", old, 20), Vec::new());
        let stale_binding = Proof { binding: old.binding, ..fresh };
        assert!(restarted.submit_proof("eth0", stale_binding, 20).is_empty());
        let stale_source = Proof { evidence: old.evidence, ..fresh };
        assert!(restarted.submit_proof("eth0", stale_source, 20).is_empty());
        assert!(!restarted.is_trusted("eth0"));

        assert_eq!(
            restarted.submit_proof("eth0", fresh, 20),
            vec![Change { link: "eth0" }]
        );
        assert!(restarted.is_trusted("eth0"));
    }

    #[test]
    fn provider_interface_and_admin_revision_changes_revoke() {
        let mut model = trusted(
            1,
            "eth0",
            "NetworkManager",
            "wlan0",
            200,
            10,
        );
        let before_provider = independent(&mut model, "eth0", 200);
        assert_eq!(
            model.connect("eth0", "iwd", "wlan0"),
            Some(Change { link: "eth0" })
        );
        let generation = model
            .links
            .get("eth0")
            .unwrap()
            .connection
            .unwrap()
            .generation;
        assert_eq!(
            model.observe_admin("eth0", generation, AdminObservation::Matched(ADMIN)),
            None
        );
        assert_eq!(model.submit_proof("eth0", before_provider, 20), Vec::new());
        let first = independent(&mut model, "eth0", 200);
        assert_eq!(
            model.submit_proof("eth0", first, 20),
            vec![Change { link: "eth0" }]
        );

        assert_eq!(
            model.connect("eth0", "iwd", "wlan1"),
            Some(Change { link: "eth0" })
        );
        let generation = model
            .links
            .get("eth0")
            .unwrap()
            .connection
            .unwrap()
            .generation;
        assert_eq!(
            model.observe_admin("eth0", generation, AdminObservation::Matched(ADMIN)),
            None
        );
        assert_eq!(model.submit_proof("eth0", first, 30), Vec::new());

        let revision_one = independent(&mut model, "eth0", 200);
        assert_eq!(
            model.submit_proof("eth0", revision_one, 30),
            vec![Change { link: "eth0" }]
        );
        assert_eq!(
            model.observe_admin("eth0", generation, AdminObservation::Matched(ADMIN)),
            None
        );
        assert!(model.is_trusted("eth0"));
        assert_eq!(
            model.observe_admin(
                "eth0",
                generation,
                AdminObservation::Matched(AdminMatch {
                    revision: 2,
                    ..ADMIN
                })
            ),
            Some(Change { link: "eth0" })
        );
        assert!(!model.is_trusted("eth0"));
        assert_eq!(model.submit_proof("eth0", revision_one, 40), Vec::new());
    }

    #[test]
    fn admin_ambiguity_or_removal_revokes_and_blocks_proof() {
        let mut model = trusted(
            1,
            "eth0",
            "NetworkManager",
            "wlan0",
            200,
            10,
        );
        let generation = model
            .links
            .get("eth0")
            .unwrap()
            .connection
            .unwrap()
            .generation;
        let proof = independent(&mut model, "eth0", 200);
        assert_eq!(
            model.observe_admin("eth0", generation, AdminObservation::Ambiguous),
            Some(Change { link: "eth0" })
        );
        assert!(!model.is_trusted("eth0"));
        assert_eq!(model.submit_proof("eth0", proof, 20), Vec::new());
        assert_eq!(
            model.observe_admin("eth0", generation, AdminObservation::Ambiguous),
            None
        );

        assert_eq!(
            model.observe_admin("eth0", generation, AdminObservation::Matched(ADMIN)),
            None
        );
        assert_eq!(model.submit_proof("eth0", proof, 20), Vec::new());
        assert!(!model.is_trusted("eth0"));
        let fresh = independent(&mut model, "eth0", 200);
        assert_eq!(
            model.submit_proof("eth0", fresh, 20),
            vec![Change { link: "eth0" }]
        );
        assert_eq!(
            model.observe_admin("eth0", generation, AdminObservation::Missing),
            Some(Change { link: "eth0" })
        );
        assert!(!model.is_trusted("eth0"));
        assert_eq!(model.submit_proof("eth0", fresh, 20), Vec::new());
        assert_eq!(
            model.observe_admin("eth0", generation, AdminObservation::Missing),
            None
        );
        assert_eq!(
            model.observe_admin("eth0", generation, AdminObservation::Matched(ADMIN)),
            None
        );
        assert_eq!(model.submit_proof("eth0", fresh, 20), Vec::new());
        assert!(!model.is_trusted("eth0"));
        let fresh_after_missing = independent(&mut model, "eth0", 200);
        assert_eq!(
            model.submit_proof("eth0", fresh_after_missing, 20),
            vec![Change { link: "eth0" }]
        );
    }

    #[test]
    fn admin_aba_requires_new_match_incarnation_and_keeps_duplicate_observation_idempotent() {
        let mut model = trusted(
            1,
            "eth0",
            "NetworkManager",
            "wlan0",
            200,
            10,
        );
        let generation = model
            .links
            .get("eth0")
            .unwrap()
            .connection
            .unwrap()
            .generation;
        let old = independent(&mut model, "eth0", 200);
        let admin_b = AdminMatch {
            revision: 2,
            ..ADMIN
        };
        assert_eq!(
            model.observe_admin(
                "eth0",
                generation,
                AdminObservation::Matched(admin_b)
            ),
            Some(Change { link: "eth0" })
        );
        assert_eq!(
            model.observe_admin(
                "eth0",
                generation,
                AdminObservation::Matched(admin_b)
            ),
            None
        );
        assert_eq!(model.submit_proof("eth0", old, 20), Vec::new());
        let at_b = independent(&mut model, "eth0", 200);
        assert_eq!(
            model.submit_proof("eth0", at_b, 20),
            vec![Change { link: "eth0" }]
        );
        assert_eq!(
            model.observe_admin("eth0", generation, AdminObservation::Matched(ADMIN)),
            Some(Change { link: "eth0" })
        );
        assert_eq!(
            model.observe_admin("eth0", generation, AdminObservation::Matched(ADMIN)),
            None
        );
        assert_eq!(model.submit_proof("eth0", old, 30), Vec::new());
        assert_eq!(model.submit_proof("eth0", at_b, 30), Vec::new());
        assert!(!model.is_trusted("eth0"));
        let fresh = independent(&mut model, "eth0", 200);
        assert_eq!(
            model.submit_proof("eth0", fresh, 30),
            vec![Change { link: "eth0" }]
        );
        assert!(model.is_trusted("eth0"));
    }

    #[test]
    fn expired_or_stale_proof_never_restores_or_shortens_trust() {
        let mut model = ready(1, "eth0", "NetworkManager", "wlan0");
        let expired = independent(&mut model, "eth0", 10);
        assert_eq!(model.submit_proof("eth0", expired, 10), Vec::new());
        assert!(!model.is_trusted("eth0"));

        let valid = independent(&mut model, "eth0", 200);
        assert_eq!(
            model.submit_proof("eth0", valid, 20),
            vec![Change { link: "eth0" }]
        );
        let shorter = independent(&mut model, "eth0", 150);
        assert_eq!(model.submit_proof("eth0", shorter, 30), Vec::new());
        assert!(model.is_trusted("eth0"));
        assert_eq!(model.expire("eth0", 150), None);
        assert!(model.is_trusted("eth0"));
        assert_eq!(model.expire("eth0", 199), None);
        assert!(model.is_trusted("eth0"));
    }

    #[test]
    fn replacing_a_request_cannot_hide_clock_reversal() {
        let mut model = trusted(1, "eth0", "NetworkManager", "wlan0", 100, 10);
        let pending = independent_at(&mut model, "eth0", 50, 200);
        assert_eq!(model.begin_request("eth0", 49), (None, Some(Change { link: "eth0" })));
        assert_eq!(model.snapshot("eth0", 49), (Some(false), None));
        assert!(model.submit_proof("eth0", pending, 51).is_empty());
        assert_eq!(model.snapshot("eth0", 51), (Some(false), None));
        let fresh = independent_at(&mut model, "eth0", 52, 200);
        assert_eq!(model.submit_proof("eth0", fresh, 53), vec![Change { link: "eth0" }]);
    }

    #[test]
    fn snapshot_clock_reversal_revokes_once_and_invalidates_pending_evidence() {
        let mut model = trusted(1, "eth0", "NetworkManager", "wlan0", 100, 10);
        assert_eq!(model.snapshot("eth0", 40), (Some(true), None));
        assert_eq!(
            model.snapshot("eth0", 39),
            (Some(false), Some(Change { link: "eth0" }))
        );
        assert_eq!(model.snapshot("eth0", 39), (Some(false), None));
        let fresh = independent_at(&mut model, "eth0", 41, 150);
        assert_eq!(model.submit_proof("eth0", fresh, 42), vec![Change { link: "eth0" }]);
        let pending = independent_at(&mut model, "eth0", 50, 200);
        assert_eq!(model.snapshot("eth0", 49), (Some(false), Some(Change { link: "eth0" })));
        assert!(model.submit_proof("eth0", pending, 51).is_empty());
        assert_eq!(model.snapshot("eth0", 51), (Some(false), None));
    }

    #[test]
    fn renewal_before_issuance_revokes_once_and_requires_a_new_request() {
        let mut model = trusted(1, "eth0", "NetworkManager", "wlan0", 100, 10);
        let renewal = independent_at(&mut model, "eth0", 50, 200);
        let change = Change { link: "eth0" };
        assert_eq!(model.submit_proof("eth0", renewal, 49), vec![change]);
        assert_eq!(model.snapshot("eth0", 49), (Some(false), None));
        assert!(model.submit_proof("eth0", renewal, 51).is_empty());
        assert_eq!(model.snapshot("eth0", 51), (Some(false), None));
        assert_eq!(model.expire("eth0", 100), None);
        let fresh = independent_at(&mut model, "eth0", 101, 200);
        assert_eq!(model.submit_proof("eth0", fresh, 102), vec![change]);
    }

    #[test]
    fn request_lifetime_starts_at_issue_and_never_extends_source_validity() {
        let mut model = ready(1, "eth0", "NetworkManager", "wlan0");
        model.max_lifetime = 30;
        let change = Change { link: "eth0" };
        let delayed = independent_at(&mut model, "eth0", 10, 200);
        assert!(model.submit_proof("eth0", delayed, 40).is_empty());
        assert_eq!(model.snapshot("eth0", 40), (Some(false), None));

        let limited = independent_at(&mut model, "eth0", 50, 200);
        assert_eq!(model.submit_proof("eth0", limited, 79), vec![change]);
        assert_eq!(model.expire("eth0", 80), Some(change));
        let shorter = independent_at(&mut model, "eth0", 90, 100);
        assert_eq!(model.submit_proof("eth0", shorter, 91), vec![change]);
        assert_eq!(model.expire("eth0", 100), Some(change));
        let expired = independent_at(&mut model, "eth0", 110, 115);
        assert!(model.submit_proof("eth0", expired, 115).is_empty());
        assert_eq!(model.snapshot("eth0", 115), (Some(false), None));
        assert_eq!(model.begin_request("eth0", u64::MAX - 1), (None, None));
    }

    #[test]
    fn attested_network_mismatch_revokes_only_for_the_current_request() {
        let mut model = trusted(1, "eth0", "NetworkManager", "wlan0", 100, 10);
        let wrong = Proof {
            attested_network: "network-b",
            ..independent(&mut model, "eth0", 200)
        };
        let current = independent(&mut model, "eth0", 200);
        assert!(model.submit_proof("eth0", wrong, 20).is_empty());
        assert_eq!(model.snapshot("eth0", 20), (Some(true), None));
        let mismatch = Proof { attested_network: "network-b", ..current };
        assert_eq!(model.submit_proof("eth0", mismatch, 30), vec![Change { link: "eth0" }]);
        assert!(model.submit_proof("eth0", current, 31).is_empty());
        assert_eq!(model.snapshot("eth0", 31), (Some(false), None));
        let fresh = independent(&mut model, "eth0", 200);
        assert_eq!(model.submit_proof("eth0", fresh, 40), vec![Change { link: "eth0" }]);
    }

    #[test]
    fn only_latest_request_can_grant_trust_and_its_response_is_consumed_once() {
        let mut model = ready(1, "eth0", "NetworkManager", "wlan0");
        let old = independent(&mut model, "eth0", 300);
        let current = independent(&mut model, "eth0", 100);
        assert!(model.submit_proof("eth0", old, 10).is_empty());
        assert_eq!(model.snapshot("eth0", 10), (Some(false), None));
        assert_eq!(model.submit_proof("eth0", current, 20), vec![Change { link: "eth0" }]);
        assert!(model.submit_proof("eth0", old, 30).is_empty());
        let replay = Proof { expires_at: 400, ..current };
        assert!(model.submit_proof("eth0", replay, 40).is_empty());
        assert_eq!(model.expire("eth0", 100), Some(Change { link: "eth0" }));
        assert!(model.submit_proof("eth0", replay, 101).is_empty());
        assert_eq!(model.snapshot("eth0", 101), (Some(false), None));
    }

    #[test]
    fn source_loss_revokes_trust_and_replacement_rejects_old_evidence() {
        let mut model = trusted(1, "eth0", "NetworkManager", "wlan0", 100, 10);
        let old = model.source.unwrap();
        let delayed = independent(&mut model, "eth0", 200);
        assert_eq!(model.lose_source(old), vec![Change { link: "eth0" }]);
        assert!(model.lose_source(old).is_empty());
        assert!(model.submit_proof("eth0", delayed, 20).is_empty());
        assert_eq!(model.snapshot("eth0", 20), (Some(false), None));

        model.attach_source();
        let fresh = independent(&mut model, "eth0", 150);
        assert!(model.submit_proof("eth0", delayed, 30).is_empty());
        let stale_source = Proof { evidence: delayed.evidence, ..fresh };
        assert!(model.submit_proof("eth0", stale_source, 30).is_empty());
        assert_eq!(model.snapshot("eth0", 30), (Some(false), None));
        assert_eq!(model.submit_proof("eth0", fresh, 40), vec![Change { link: "eth0" }]);
        assert!(model.lose_source(old).is_empty());
        assert!(model.submit_proof("eth0", delayed, 50).is_empty());
        assert_eq!(model.snapshot("eth0", 149), (Some(true), None));
        assert_eq!(model.expire("eth0", 150), Some(Change { link: "eth0" }));
    }

    #[test]
    fn snapshot_expires_once_and_distinguishes_unavailable_from_untrusted() {
        let mut model = trusted(1, "eth0", "NetworkManager", "wlan0", 100, 10);
        assert_eq!(model.snapshot("eth1", 99), (None, None));
        assert_eq!(model.snapshot("eth0", 99), (Some(true), None));
        assert_eq!(
            model.snapshot("eth0", 100),
            (Some(false), Some(Change { link: "eth0" }))
        );
        assert_eq!(model.expire("eth0", 101), None);
        assert_eq!(model.snapshot("eth0", 102), (Some(false), None));
        assert_eq!(model.disconnect("eth0"), None);
        assert_eq!(model.snapshot("eth0", 103), (None, None));
        assert_eq!(model.connect("eth0", "NetworkManager", "wlan0"), None);
        assert_eq!(model.snapshot("eth0", 104), (Some(false), None));
    }

    #[test]
    fn renewal_ignores_stale_expiry_and_expiry_loses_once() {
        let mut model = trusted(
            1,
            "eth0",
            "NetworkManager",
            "wlan0",
            100,
            10,
        );
        let renewed = independent(&mut model, "eth0", 200);
        assert_eq!(model.submit_proof("eth0", renewed, 50), Vec::new());
        assert!(model.is_trusted("eth0"));
        let duplicate = independent(&mut model, "eth0", 200);
        assert_eq!(model.submit_proof("eth0", duplicate, 60), Vec::new());

        assert_eq!(model.expire("eth0", 100), None);
        assert!(model.is_trusted("eth0"));
        assert_eq!(model.expire("eth0", 199), None);
        assert_eq!(
            model.expire("eth0", 200),
            Some(Change { link: "eth0" })
        );
        assert!(!model.is_trusted("eth0"));
        assert_eq!(model.expire("eth0", 200), None);
        assert_eq!(model.expire("eth0", 300), None);
    }

    #[test]
    fn proof_at_expiry_emits_loss_then_grant_without_resubmission() {
        let mut model = trusted(
            1,
            "eth0",
            "NetworkManager",
            "wlan0",
            100,
            10,
        );
        let fresh = independent(&mut model, "eth0", 200);
        assert_eq!(
            model.submit_proof("eth0", fresh, 100),
            vec![Change { link: "eth0" }, Change { link: "eth0" }]
        );
        assert!(model.is_trusted("eth0"));
        assert_eq!(model.submit_proof("eth0", fresh, 100), Vec::new());
        assert!(model.is_trusted("eth0"));
    }

    #[test]
    fn stale_or_invalid_proof_at_expiry_emits_only_loss() {
        let mut model = trusted(
            1,
            "eth0",
            "NetworkManager",
            "wlan0",
            100,
            10,
        );
        let stale = independent(&mut model, "eth0", 100);
        assert_eq!(
            model.submit_proof("eth0", stale, 100),
            vec![Change { link: "eth0" }]
        );
        assert!(!model.is_trusted("eth0"));
        assert_eq!(model.submit_proof("eth0", stale, 100), Vec::new());

        let mut model = trusted(
            1,
            "eth0",
            "NetworkManager",
            "wlan0",
            100,
            10,
        );
        let mut client = independent(&mut model, "eth0", 200);
        client.evidence = Evidence::ClientDecision(true);
        assert_eq!(
            model.submit_proof("eth0", client, 100),
            vec![Change { link: "eth0" }]
        );
        assert!(!model.is_trusted("eth0"));

        let mut model = trusted(
            1,
            "eth0",
            "NetworkManager",
            "wlan0",
            100,
            10,
        );
        let current = independent(&mut model, "eth0", 200);
        let wrong_binding = Proof {
            binding: Binding {
                connection: Connection {
                    provider_instance: "other",
                    ..current.binding.connection
                },
                admin: current.binding.admin,
            },
            ..current
        };
        assert_eq!(
            model.submit_proof("eth0", wrong_binding, 100),
            vec![Change { link: "eth0" }]
        );
        assert!(!model.is_trusted("eth0"));
    }
}