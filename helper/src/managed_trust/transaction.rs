use crate::{cert, errors::Error, paths, trust::decode_anchor_pem};

use super::validate_signing_ca;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub operation_id: String,
    pub credential_id: String,
    pub trusted: bool,
}

impl Change {
    fn validate(&self) -> Result<(), Error> {
        paths::check_cert_id(&self.credential_id)?;
        if self.operation_id.is_empty()
            || self.credential_id.bytes().any(|byte| byte.is_ascii_uppercase())
        {
            return Err(Error::InvalidArg);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pending {
    pub change: Change,
    pub previous_anchor: Option<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Applied,
    Unchanged,
    NotApplied,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finished {
    pub change: Change,
    pub outcome: Result<Outcome, Error>,
}

/// The executor holds the sole writer lock across each call into the engine.
/// Mutations operate only on independently identified managed anchors.
pub trait Backend {
    fn pending(&mut self) -> Result<Option<Pending>, Error>;
    fn finished(&mut self, operation_id: &str) -> Result<Option<Finished>, Error>;
    fn anchor(&mut self, credential_id: &str) -> Result<Option<Vec<u8>>, Error>;
    fn source(&mut self, credential_id: &str) -> Result<Option<Vec<u8>>, Error>;
    /// Must persist the rollback state before returning success.
    fn prepare(&mut self, pending: &Pending) -> Result<(), Error>;
    fn prepare_change(&mut self, pending: &Pending, _next: Option<&[u8]>) -> Result<(), Error> {
        self.prepare(pending)
    }
    fn replace_anchor(&mut self, credential_id: &str, pem: Option<&[u8]>) -> Result<(), Error>;
    /// Success confirms the replacement in the provider's managed trust state.
    fn refresh_trust(&mut self) -> Result<(), Error>;
    /// Atomically persists the terminal result and clears its pending record.
    fn finish(&mut self, finished: &Finished) -> Result<(), Error>;
}

pub fn set_trust(backend: &mut impl Backend, change: &Change) -> Result<Outcome, Error> {
    change.validate()?;
    if let Some(finished) = available(backend.finished(&change.operation_id))? {
        return if finished.change == *change {
            match finished.outcome {
                Ok(Outcome::NotApplied) => Err(Error::Failed),
                other => other,
            }
        } else {
            Err(Error::Conflict)
        };
    }
    if let Some(pending) = available(backend.pending())? {
        let retry = pending.change.operation_id == change.operation_id;
        if retry && pending.change != *change {
            return Err(Error::Conflict);
        }
        restore(backend, &pending)?;
        if retry {
            return Err(Error::Failed);
        }
    }

    let id = &change.credential_id;
    let previous_anchor = available(backend.anchor(id))?;
    if let Some(pem) = &previous_anchor {
        available(signing_ca_der(id, pem))?;
        if change.trusted {
            return finish(backend, change, Ok(Outcome::Unchanged));
        }
    }
    let next_anchor = if previous_anchor.is_some() {
        None
    } else {
        let Some(der) = available(backend.source(id))?
            .and_then(|pem| signing_ca_der(id, &pem).ok())
        else {
            return finish(backend, change, Err(Error::NotFound));
        };
        if !change.trusted {
            return finish(backend, change, Ok(Outcome::Unchanged));
        }
        Some(cert::certificate_pem(&der))
    };

    let pending = Pending {
        change: change.clone(),
        previous_anchor,
    };
    let next = next_anchor.as_deref().map(str::as_bytes);
    available(backend.prepare_change(&pending, next))?;
    let applied = backend
        .replace_anchor(id, next)
        .and_then(|()| backend.refresh_trust());
    if applied.is_err() {
        restore(backend, &pending)?;
        return Err(Error::Failed);
    }
    commit_applied(backend, &pending)
}

pub fn recover(backend: &mut impl Backend) -> Result<(), Error> {
    if let Some(pending) = available(backend.pending())? {
        restore(backend, &pending)?;
    }
    Ok(())
}

/// Resolve under the sole-writer lock. Compensation records `Failed`; only
/// an absent request can be fenced as `NotApplied` against late dispatch.
pub fn resolve(backend: &mut impl Backend, change: &Change) -> Result<Finished, Error> {
    change.validate()?;

    if let Some(finished) = available(backend.finished(&change.operation_id))? {
        if finished.change != *change {
            return Err(Error::Conflict);
        }
        return Ok(finished);
    }

    if let Some(pending) = available(backend.pending())? {
        if pending.change != *change {
            return Err(Error::Conflict);
        }
        restore(backend, &pending)?;
        return available(backend.finished(&change.operation_id))?.ok_or(Error::ServiceUnavailable);
    }

    let finished = Finished {
        change: change.clone(),
        outcome: Ok(Outcome::NotApplied),
    };
    available(backend.finish(&finished))?;
    Ok(finished)
}

fn restore(backend: &mut impl Backend, pending: &Pending) -> Result<(), Error> {
    available(pending.change.validate())?;
    if pending.change.trusted == pending.previous_anchor.is_some() {
        return Err(Error::ServiceUnavailable);
    }
    let id = &pending.change.credential_id;
    if let Some(previous) = &pending.previous_anchor {
        available(signing_ca_der(id, previous))?;
    }
    available(backend.replace_anchor(id, pending.previous_anchor.as_deref()))?;
    available(backend.refresh_trust())?;
    record(backend, &pending.change, Err(Error::Failed))
}

fn commit_applied(backend: &mut impl Backend, pending: &Pending) -> Result<Outcome, Error> {
    let applied = Ok(Outcome::Applied);
    let change = &pending.change;
    if record(backend, change, applied).is_ok() {
        return applied;
    }
    if let Some(finished) = available(backend.finished(&change.operation_id))? {
        return if finished.change == *change && finished.outcome == applied {
            applied
        } else {
            Err(Error::ServiceUnavailable)
        };
    }
    if available(backend.pending())?.as_ref() != Some(pending) {
        return Err(Error::ServiceUnavailable);
    }
    restore(backend, pending)?;
    Err(Error::Failed)
}

fn signing_ca_der(id: &str, pem: &[u8]) -> Result<Vec<u8>, Error> {
    let der = decode_anchor_pem(pem)?;
    validate_signing_ca(id, &der)?;
    Ok(der)
}

fn available<T>(result: Result<T, Error>) -> Result<T, Error> {
    result.map_err(|_| Error::ServiceUnavailable)
}

fn record(
    backend: &mut impl Backend,
    change: &Change,
    outcome: Result<Outcome, Error>,
) -> Result<(), Error> {
    available(backend.finish(&Finished {
        change: change.clone(),
        outcome,
    }))
}

fn finish(
    backend: &mut impl Backend,
    change: &Change,
    outcome: Result<Outcome, Error>,
) -> Result<Outcome, Error> {
    record(backend, change, outcome)?;
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};

    const CA: &[u8] = include_bytes!("../../tests/fixtures/ca.pem");
    const ID: &str = "sha256:1fdc8ae486e5de0d35de46ef47d4c3490b4b593c2bc44907fc9d03afb248870a";

    #[derive(Clone, Default)]
    struct Store {
        source: Option<Vec<u8>>,
        anchor: Option<Vec<u8>>,
        effective: Option<Vec<u8>>,
        pending: Option<Pending>,
        finished: BTreeMap<String, Finished>,
        failures: VecDeque<bool>,
        reject_finish: bool,
        lose_finish_reply: bool,
        refreshes: usize,
    }

    impl Backend for Store {
        fn pending(&mut self) -> Result<Option<Pending>, Error> {
            Ok(self.pending.clone())
        }

        fn finished(&mut self, id: &str) -> Result<Option<Finished>, Error> {
            Ok(self.finished.get(id).cloned())
        }

        fn anchor(&mut self, _: &str) -> Result<Option<Vec<u8>>, Error> {
            Ok(self.anchor.clone())
        }

        fn source(&mut self, _: &str) -> Result<Option<Vec<u8>>, Error> {
            Ok(self.source.clone())
        }

        fn prepare(&mut self, pending: &Pending) -> Result<(), Error> {
            assert!(self.pending.is_none());
            self.pending = Some(pending.clone());
            Ok(())
        }

        fn replace_anchor(&mut self, _: &str, pem: Option<&[u8]>) -> Result<(), Error> {
            assert!(self.pending.is_some());
            self.anchor = pem.map(<[u8]>::to_vec);
            Ok(())
        }

        fn refresh_trust(&mut self) -> Result<(), Error> {
            self.refreshes += 1;
            self.effective = self.anchor.clone();
            if self.failures.pop_front() == Some(true) {
                return Err(Error::Failed);
            }
            Ok(())
        }

        fn finish(&mut self, finished: &Finished) -> Result<(), Error> {
            if std::mem::take(&mut self.reject_finish) {
                return Err(Error::Failed);
            }
            self.finished
                .insert(finished.change.operation_id.clone(), finished.clone());
            self.pending = None;
            if std::mem::take(&mut self.lose_finish_reply) {
                return Err(Error::Failed);
            }
            Ok(())
        }
    }

    fn change(operation_id: &str, trusted: bool) -> Change {
        Change {
            operation_id: operation_id.into(),
            credential_id: ID.into(),
            trusted,
        }
    }

    #[test]
    fn committed_retry_never_reapplies_anchor() {
        let mut store = Store {
            source: Some(CA.to_vec()),
            lose_finish_reply: true,
            ..Store::default()
        };
        let add = change("add", true);
        assert_eq!(set_trust(&mut store, &add), Ok(Outcome::Applied));
        assert_eq!(set_trust(&mut store, &add), Ok(Outcome::Applied));
        assert_eq!(set_trust(&mut store, &change("add", false)), Err(Error::Conflict));
        assert_eq!(store.effective.as_deref(), Some(CA));
        assert_eq!(store.refreshes, 1);
    }

    #[test]
    fn orphan_anchor_can_be_removed_but_not_recreated() {
        let mut store = Store {
            anchor: Some(CA.to_vec()),
            effective: Some(CA.to_vec()),
            ..Store::default()
        };
        assert_eq!(set_trust(&mut store, &change("already-trusted", true)), Ok(Outcome::Unchanged));
        assert_eq!(store.refreshes, 0);
        assert_eq!(set_trust(&mut store, &change("remove", false)), Ok(Outcome::Applied));
        assert_eq!(set_trust(&mut store, &change("add", true)), Err(Error::NotFound));
        assert!(store.effective.is_none());
    }

    #[test]
    fn failed_refresh_restores_exact_previous_anchor() {
        let previous = [CA, b"\n"].concat();
        let mut store = Store {
            anchor: Some(previous.clone()),
            effective: Some(previous.clone()),
            failures: [true].into(),
            ..Store::default()
        };
        let remove = change("remove", false);
        assert_eq!(set_trust(&mut store, &remove), Err(Error::Failed));
        assert_eq!(set_trust(&mut store, &remove), Err(Error::Failed));
        assert_eq!(store.anchor, Some(previous.clone()));
        assert_eq!(store.effective, Some(previous));
        assert_eq!(store.refreshes, 2);
    }

    #[test]
    fn unresolved_rollback_blocks_writes_until_recovery() {
        let mut store = Store {
            source: Some(CA.to_vec()),
            failures: [true, true, true].into(),
            ..Store::default()
        };
        let add = change("add", true);
        let next = change("next", true);
        assert_eq!(set_trust(&mut store, &add), Err(Error::ServiceUnavailable));
        let mut restarted = store.clone();
        assert_eq!(set_trust(&mut restarted, &next), Err(Error::ServiceUnavailable));
        assert!(restarted.anchor.is_none());
        recover(&mut restarted).unwrap();
        assert!(restarted.effective.is_none());
        assert_eq!(set_trust(&mut restarted, &add), Err(Error::Failed));
        assert_eq!(set_trust(&mut restarted, &next), Ok(Outcome::Applied));
        assert_eq!(restarted.effective.as_deref(), Some(CA));
    }

    #[test]
    fn journal_rejection_after_refresh_restores_effective_state() {
        let mut store = Store {
            source: Some(CA.to_vec()),
            reject_finish: true,
            ..Store::default()
        };
        let add = change("add", true);
        assert_eq!(set_trust(&mut store, &add), Err(Error::Failed));
        assert!(store.anchor.is_none() && store.effective.is_none());
        assert_eq!(set_trust(&mut store, &add), Err(Error::Failed));
    }

    #[test]
    fn recovery_of_corrupt_removal_never_deletes_anchor() {
        let mut store = Store {
            anchor: Some(CA.to_vec()),
            effective: Some(CA.to_vec()),
            pending: Some(Pending {
                change: change("remove", false),
                previous_anchor: None,
            }),
            ..Store::default()
        };
        assert_eq!(recover(&mut store), Err(Error::ServiceUnavailable));
        assert_eq!(store.anchor.as_deref(), Some(CA));
        assert_eq!(store.effective.as_deref(), Some(CA));
        assert_eq!(
            set_trust(&mut store, &change("next", true)),
            Err(Error::ServiceUnavailable)
        );
    }

    #[test]
    fn resolve_finished_conflict_on_mismatch() {
        let mut store = Store {
            source: Some(CA.to_vec()),
            ..Store::default()
        };
        let add = change("op1", true);
        assert_eq!(set_trust(&mut store, &add), Ok(Outcome::Applied));
        let other = Change {
            credential_id: "sha256:65bbd9869b08ea0b4d8002e161f1586b986976721045e81a91d98fbcb01ae9e8".into(),
            ..add.clone()
        };
        assert_eq!(resolve(&mut store, &change("op1", false)), Err(Error::Conflict));
        assert_eq!(resolve(&mut store, &other), Err(Error::Conflict));
        assert_eq!(resolve(&mut store, &add).unwrap().outcome, Ok(Outcome::Applied));
    }

    #[test]
    fn resolve_pending_recover_returns_saved_failed_receipt() {
        let remove = change("op1", false);
        let mut store = Store {
            pending: Some(Pending {
                change: remove.clone(),
                previous_anchor: Some(CA.to_vec()),
            }),
            ..Store::default()
        };
        let result = resolve(&mut store, &remove).unwrap();
        assert_eq!(result.outcome, Err(Error::Failed));
        assert_eq!(store.anchor.as_deref(), Some(CA));
        assert_eq!(store.effective.as_deref(), Some(CA));
        assert_eq!(resolve(&mut store, &remove), Ok(result));
        assert_eq!(set_trust(&mut store, &remove), Err(Error::Failed));
        assert_eq!(store.refreshes, 1);
    }

    #[test]
    fn resolve_no_record_fence_not_applied() {
        let mut store = Store::default();
        let result = resolve(&mut store, &change("op1", true)).unwrap();
        assert_eq!(result.outcome, Ok(Outcome::NotApplied));
        assert_eq!(set_trust(&mut store, &change("op1", true)), Err(Error::Failed));
    }

    #[test]
    fn resolve_conflict_other_pending_and_reject_finish() {
        let mut store = Store {
            pending: Some(Pending {
                change: change("other", true),
                previous_anchor: None,
            }),
            ..Store::default()
        };
        assert_eq!(resolve(&mut store, &change("op1", true)), Err(Error::Conflict));

        let mut store2 = Store {
            reject_finish: true,
            ..Store::default()
        };
        assert_eq!(resolve(&mut store2, &change("op1", true)), Err(Error::ServiceUnavailable));
    }
}
