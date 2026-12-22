#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Snapshot {
    split_tunnel: bool,
    split_dns: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Parameter {
    SplitTunnel,
    SplitDns,
}

impl Parameter {
    const ORDER: [Self; 2] = [Self::SplitTunnel, Self::SplitDns];

    fn get(self, snapshot: Snapshot) -> bool {
        match self {
            Self::SplitTunnel => snapshot.split_tunnel,
            Self::SplitDns => snapshot.split_dns,
        }
    }

    fn set(self, snapshot: &mut Snapshot, value: bool) {
        match self {
            Self::SplitTunnel => snapshot.split_tunnel = value,
            Self::SplitDns => snapshot.split_dns = value,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct AdapterError;

trait Adapter {
    fn read(&mut self) -> Result<Snapshot, AdapterError>;
    fn write(&mut self, parameter: Parameter, value: bool) -> Result<(), AdapterError>;
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Applied,
    Unchanged,
    RolledBack,
    Unverified,
}

struct EnterpriseModel<A> {
    adapter: A,
    changes: Vec<Snapshot>,
}

impl<A: Adapter> EnterpriseModel<A> {
    fn new(adapter: A) -> Self {
        Self {
            adapter,
            changes: Vec::new(),
        }
    }

    fn apply(&mut self, desired: Snapshot) -> Outcome {
        let initial = match self.adapter.read() {
            Ok(snapshot) => snapshot,
            Err(_) => return Outcome::Unverified,
        };
        let pending: Vec<Parameter> = Parameter::ORDER
            .into_iter()
            .filter(|parameter| parameter.get(initial) != parameter.get(desired))
            .collect();
        if pending.is_empty() {
            return Outcome::Unchanged;
        }
        let mut attempted = Vec::new();
        for parameter in pending {
            attempted.push(parameter);
            if self.adapter.write(parameter, parameter.get(desired)).is_err() {
                return self.rollback(initial, &attempted);
            }
        }
        match self.adapter.read() {
            Ok(actual) if actual == desired => {
                self.changes.push(actual);
                Outcome::Applied
            }
            _ => self.rollback(initial, &attempted),
        }
    }

    fn rollback(&mut self, initial: Snapshot, attempted: &[Parameter]) -> Outcome {
        for parameter in attempted.iter().rev().copied() {
            let _ = self.adapter.write(parameter, parameter.get(initial));
        }
        match self.adapter.read() {
            Ok(actual) if actual == initial => Outcome::RolledBack,
            _ => Outcome::Unverified,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;

    const BASELINE: Snapshot = Snapshot {
        split_tunnel: false,
        split_dns: false,
    };
    const DESIRED: Snapshot = Snapshot {
        split_tunnel: true,
        split_dns: true,
    };

    #[derive(Clone, Copy)]
    enum WriteBehavior {
        Ok,
        MutateThenFail,
        OkWithoutEffect,
    }

    struct Fixture {
        state: Snapshot,
        writes: Vec<(Parameter, bool)>,
        plan: VecDeque<WriteBehavior>,
    }

    impl Fixture {
        fn new(state: Snapshot) -> Self {
            Self {
                state,
                writes: Vec::new(),
                plan: VecDeque::new(),
            }
        }

        fn with_plan(mut self, plan: &[WriteBehavior]) -> Self {
            self.plan = plan.iter().copied().collect();
            self
        }
    }

    impl Adapter for Fixture {
        fn read(&mut self) -> Result<Snapshot, AdapterError> {
            Ok(self.state)
        }

        fn write(&mut self, parameter: Parameter, value: bool) -> Result<(), AdapterError> {
            self.writes.push((parameter, value));
            match self.plan.pop_front().unwrap_or(WriteBehavior::Ok) {
                WriteBehavior::Ok => {
                    parameter.set(&mut self.state, value);
                    Ok(())
                }
                WriteBehavior::MutateThenFail => {
                    parameter.set(&mut self.state, value);
                    Err(AdapterError)
                }
                WriteBehavior::OkWithoutEffect => Ok(()),
            }
        }
    }

    #[test]
    fn apply_writes_both_flags_in_order_and_verifies_snapshot() {
        let fixture = Fixture::new(BASELINE);
        let initial = fixture.state;
        let mut model = EnterpriseModel::new(fixture);

        assert_eq!(initial, BASELINE);
        assert_eq!(model.apply(DESIRED), Outcome::Applied);
        assert_eq!(model.adapter.state, DESIRED);
        assert_eq!(
            model.adapter.writes,
            vec![
                (Parameter::SplitTunnel, true),
                (Parameter::SplitDns, true),
            ]
        );
        assert_eq!(model.changes, vec![DESIRED]);
    }

    #[test]
    fn exact_replay_writes_nothing_and_emits_no_event() {
        let mut model = EnterpriseModel::new(Fixture::new(BASELINE));
        assert_eq!(model.apply(DESIRED), Outcome::Applied);
        assert_eq!(model.adapter.writes.len(), 2);
        assert_eq!(model.changes.len(), 1);

        assert_eq!(model.apply(DESIRED), Outcome::Unchanged);
        assert_eq!(model.adapter.writes.len(), 2);
        assert_eq!(model.changes.len(), 1);
        assert_eq!(model.adapter.state, DESIRED);
    }

    #[test]
    fn first_write_mutation_failure_restores_only_attempted_parameter() {
        let fixture = Fixture::new(BASELINE).with_plan(&[WriteBehavior::MutateThenFail]);
        let mut model = EnterpriseModel::new(fixture);

        assert_eq!(model.apply(DESIRED), Outcome::RolledBack);
        assert_eq!(model.adapter.state, BASELINE);
        assert_eq!(
            model.adapter.writes,
            vec![
                (Parameter::SplitTunnel, true),
                (Parameter::SplitTunnel, false),
            ]
        );
        assert!(model.changes.is_empty());
    }

    #[test]
    fn failed_second_write_restores_both_flags_without_success_event() {
        let fixture = Fixture::new(BASELINE)
            .with_plan(&[WriteBehavior::Ok, WriteBehavior::MutateThenFail]);
        let mut model = EnterpriseModel::new(fixture);

        assert_eq!(model.apply(DESIRED), Outcome::RolledBack);
        assert_eq!(model.adapter.state, BASELINE);
        assert_eq!(
            model.adapter.writes,
            vec![
                (Parameter::SplitTunnel, true),
                (Parameter::SplitDns, true),
                (Parameter::SplitDns, false),
                (Parameter::SplitTunnel, false),
            ]
        );
        assert!(model.changes.is_empty());
    }

    #[test]
    fn false_success_is_detected_by_readback_and_rolled_back() {
        let fixture = Fixture::new(BASELINE)
            .with_plan(&[WriteBehavior::Ok, WriteBehavior::OkWithoutEffect]);
        let mut model = EnterpriseModel::new(fixture);

        assert_eq!(model.apply(DESIRED), Outcome::RolledBack);
        assert_eq!(model.adapter.state, BASELINE);
        assert!(model.changes.is_empty());
    }

    #[test]
    fn unconfirmed_restoration_has_distinct_unverified_outcome() {
        let fixture = Fixture::new(BASELINE).with_plan(&[
            WriteBehavior::Ok,
            WriteBehavior::MutateThenFail,
            WriteBehavior::OkWithoutEffect,
        ]);
        let mut model = EnterpriseModel::new(fixture);

        assert_eq!(model.apply(DESIRED), Outcome::Unverified);
        assert_eq!(
            model.adapter.state,
            Snapshot {
                split_tunnel: false,
                split_dns: true,
            }
        );
        assert_eq!(model.adapter.writes.len(), 4);
        assert!(model.changes.is_empty());
    }
}