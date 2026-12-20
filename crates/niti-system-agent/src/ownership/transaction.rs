use super::journal::Journal;
use async_trait::async_trait;
use niti_core::ApiError;
use serde::{de::DeserializeOwned, Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Position {
    Source,
    Free,
    Target,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Phase {
    Prepared,
    Releasing,
    Released,
    Acquiring,
    Acquired,
    UndoTarget,
    UndoSource,
    CancelSelector,
    RestoreSelector,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Status<S> {
    Pending { before: S, phase: Phase },
    Settled { committed: bool },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record<S> {
    version: u8,
    serial: u64,
    token: String,
    status: Status<S>,
}

#[async_trait]
pub(super) trait Platform: Sync {
    type Snapshot: Eq + Send + Sync + Serialize + DeserializeOwned;

    async fn position(&self, before: &Self::Snapshot) -> Result<Position, ApiError>;
    async fn selector_lag(
        &self,
        _before: &Self::Snapshot,
        _acquiring: bool,
    ) -> Result<bool, ApiError> {
        Ok(false)
    }
    async fn restore_selector(
        &self,
        _before: &Self::Snapshot,
        _selected: bool,
        reversing: bool,
    ) -> Result<(), ApiError> {
        if reversing { Err(ApiError::Conflict) } else { Ok(()) }
    }
    async fn change(
        &self,
        before: &Self::Snapshot,
        from: Position,
        to: Position,
    ) -> Result<(), ApiError>;
}

pub(super) struct OwnershipManager<'a, P> {
    pub(super) journal: &'a Journal,
    pub(super) platform: P,
}

impl<P: Platform> OwnershipManager<'_, P> {
    fn load(&self) -> Result<Option<Record<P::Snapshot>>, ApiError> {
        let record = self.journal.load::<Record<P::Snapshot>>()?;
        if let Some(row) = &record {
            if row.version != 1 || row.serial == 0 || !valid_token(&row.token) {
                return Err(ApiError::Failed);
            }
        }
        Ok(record)
    }

    pub(super) fn idle(&self) -> Result<(), ApiError> {
        self.idle_matching(|_| true)
    }

    pub(super) fn idle_for(
        &self,
        affected: impl FnOnce(&P::Snapshot) -> bool,
    ) -> Result<(), ApiError> {
        self.idle_matching(affected)
    }

    fn idle_matching(
        &self,
        affected: impl FnOnce(&P::Snapshot) -> bool,
    ) -> Result<(), ApiError> {
        if let Some(Record {
            status: Status::Pending { before, .. },
            ..
        }) = self.load()?
        {
            if affected(&before) {
                return Err(ApiError::Conflict);
            }
        }
        Ok(())
    }

    async fn change(
        &self,
        serial: u64,
        token: &str,
        before: &P::Snapshot,
        phase: Phase,
        from: Position,
        to: Position,
    ) -> Result<(), ApiError> {
        if self.platform.position(before).await? != from {
            return Err(ApiError::Conflict);
        }
        self.pending(serial, token, before, phase)?;
        if let Err(error) = self.platform.change(before, from, to).await {
            if error != ApiError::ServiceUnavailable {
                let unchanged = match phase {
                    Phase::Releasing => Phase::Prepared,
                    Phase::Acquiring | Phase::UndoSource => Phase::Released,
                    Phase::UndoTarget => Phase::Acquired,
                    _ => return Err(ApiError::Failed),
                };
                self.pending(serial, token, before, unchanged)?;
            }
            return Err(error);
        }
        if self.platform.position(before).await? != to {
            return Err(ApiError::Conflict);
        }
        Ok(())
    }

    fn pending(
        &self,
        serial: u64,
        token: &str,
        before: &P::Snapshot,
        phase: Phase,
    ) -> Result<(), ApiError> {
        self.journal.store(&Record {
            version: 1,
            serial,
            token: token.to_owned(),
            status: Status::Pending { before, phase },
        })
    }

    pub(super) async fn stage(
        &self,
        serial: u64,
        token: &str,
        before: &P::Snapshot,
    ) -> Result<(), ApiError> {
        use Position::*;
        if serial == 0 || !valid_token(token) {
            return Err(ApiError::InvalidArg);
        }
        if let Some(row) = self.load()? {
            if serial <= row.serial || matches!(row.status, Status::Pending { .. }) {
                return Err(ApiError::Conflict);
            }
        }
        self.change(serial, token, before, Phase::Releasing, Source, Free)
            .await?;
        self.pending(serial, token, before, Phase::Released)?;
        self.change(serial, token, before, Phase::Acquiring, Free, Target)
            .await?;
        self.pending(serial, token, before, Phase::Acquired)
    }

    async fn rollback(
        &self,
        serial: u64,
        token: &str,
        before: &P::Snapshot,
        phase: Phase,
    ) -> Result<(), ApiError> {
        use Phase::*;
        use Position::*;
        let phase = match phase {
            Acquiring | Releasing if self.platform.selector_lag(before, phase == Acquiring).await? => {
                let undo = if phase == Acquiring { CancelSelector } else { RestoreSelector };
                self.pending(serial, token, before, undo)?;
                undo
            }
            other => other,
        };
        match phase {
            CancelSelector | UndoTarget | RestoreSelector | UndoSource => {
                self.platform.restore_selector(
                    before,
                    matches!(phase, RestoreSelector | UndoSource),
                    matches!(phase, CancelSelector | RestoreSelector),
                ).await?;
            }
            _ => {}
        }
        match (phase, self.platform.position(before).await?) {
            (Acquiring | Acquired, Target) => {
                self.change(serial, token, before, UndoTarget, Target, Free)
                    .await?;
            }
            (Releasing | Released | UndoTarget | CancelSelector, Free) => {}
            (Prepared | UndoSource | RestoreSelector, Source) => return Ok(()),
            // A lost reply can precede a delayed acquisition. Never enable its peer.
            _ => return Err(ApiError::Conflict),
        }
        self.change(serial, token, before, UndoSource, Free, Source)
            .await
    }

    pub(super) async fn finish(
        &self,
        serial: u64,
        token: &str,
        committed: bool,
    ) -> Result<(), ApiError> {
        if serial == 0 || !valid_token(token) {
            return Err(ApiError::InvalidArg);
        }
        match self.load()? {
            Some(row) if row.serial == serial && row.token == token => match row.status {
                Status::Settled { committed: previous } if previous == committed => return Ok(()),
                Status::Pending { before, phase } if !committed => {
                    self.rollback(serial, token, &before, phase).await?;
                }
                Status::Pending { phase: Phase::Acquired, .. } if committed => {}
                _ => return Err(ApiError::Conflict),
            },
            Some(row) if !committed && serial > row.serial
                && matches!(row.status, Status::Settled { .. }) => {}
            None if !committed => {}
            _ => return Err(ApiError::Conflict),
        }
        // Keep the last decision even if Stage never arrived: it may still be in flight.
        self.journal.store(&Record::<P::Snapshot> {
            version: 1,
            serial,
            token: token.to_owned(),
            status: Status::Settled { committed },
        })
    }
}

fn valid_token(value: &str) -> bool {
    value.len() == 36 && value.bytes().enumerate().all(|(i, byte)| {
        if matches!(i, 8 | 13 | 18 | 23) {
            byte == b'-'
        } else {
            byte.is_ascii_hexdigit()
        }
    })
}

#[cfg(test)]
mod scope_tests {
    use super::*;
    use serde_json::json;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    const TOKEN_A: &str = "00000000-0000-0000-0000-000000000001";
    const TOKEN_B: &str = "00000000-0000-0000-0000-000000000002";

    #[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    struct FixtureSnapshot {
        interface: String,
    }

    struct NoopPlatform;

    #[async_trait::async_trait]
    impl Platform for NoopPlatform {
        type Snapshot = FixtureSnapshot;

        async fn position(&self, _before: &FixtureSnapshot) -> Result<Position, ApiError> {
            Err(ApiError::Failed)
        }

        async fn change(
            &self,
            _before: &FixtureSnapshot,
            _from: Position,
            _to: Position,
        ) -> Result<(), ApiError> {
            Err(ApiError::Failed)
        }
    }

    fn open_journal(path: &std::path::Path) -> Journal {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        Journal::fixture(path).unwrap()
    }

    fn record(journal: &Journal) -> serde_json::Value {
        journal.load::<serde_json::Value>().unwrap().unwrap()
    }

    fn manager<'a>(journal: &'a Journal) -> OwnershipManager<'a, NoopPlatform> {
        OwnershipManager {
            journal,
            platform: NoopPlatform,
        }
    }

    fn pending(journal: &Journal, interface: &str, phase: Phase) {
        journal
            .store(&Record {
                version: 1,
                serial: 1,
                token: TOKEN_A.to_owned(),
                status: Status::Pending {
                    before: FixtureSnapshot {
                        interface: interface.to_owned(),
                    },
                    phase,
                },
            })
            .unwrap();
    }

    #[tokio::test]
    async fn scoped_idle_blocks_affected_link_but_not_unrelated_after_reopen() {
        for phase in [
            Phase::Prepared,
            Phase::Releasing,
            Phase::Released,
            Phase::Acquiring,
            Phase::Acquired,
            Phase::UndoTarget,
            Phase::UndoSource,
            Phase::CancelSelector,
            Phase::RestoreSelector,
        ] {
            let dir = tempfile::tempdir().unwrap();
            {
                let journal = open_journal(dir.path());
                pending(&journal, "eth0", phase);
                let manager = manager(&journal);
                assert_eq!(manager.idle(), Err(ApiError::Conflict));
                assert_eq!(
                    manager.idle_for(|before| before.interface == "eth0"),
                    Err(ApiError::Conflict)
                );
                assert_eq!(
                    manager.idle_for(|before| before.interface == "eth1"),
                    Ok(())
                );
                let unrelated = FixtureSnapshot {
                    interface: "eth1".to_owned(),
                };
                assert_eq!(
                    manager.stage(2, TOKEN_B, &unrelated).await,
                    Err(ApiError::Conflict)
                );
                assert_eq!(
                    manager.finish(2, TOKEN_B, false).await,
                    Err(ApiError::Conflict)
                );
            }
            let journal = open_journal(dir.path());
            let manager = manager(&journal);
            assert_eq!(
                manager.idle_for(|before| before.interface == "eth0"),
                Err(ApiError::Conflict)
            );
            assert_eq!(
                manager.idle_for(|before| before.interface == "eth1"),
                Ok(())
            );
            assert!(record(&journal)["status"].get("Pending").is_some());
        }
    }

    #[tokio::test]
    async fn corrupt_journal_blocks_every_scoped_idle() {
        for payload in [
            json!({
                "version": 2,
                "serial": 1,
                "token": TOKEN_A,
                "status": {"Settled": {"committed": false}}
            }),
            json!({
                "version": 1,
                "serial": 1,
                "token": "not-a-token",
                "status": {"Settled": {"committed": false}}
            }),
            json!({
                "version": 1,
                "serial": 1,
                "token": TOKEN_A,
                "status": {"Pending": {"before": {}, "phase": "Broken"}}
            }),
            json!({"unexpected": true}),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let journal = open_journal(dir.path());
            journal.store(&payload).unwrap();
            let manager = manager(&journal);
            assert_eq!(manager.idle(), Err(ApiError::Failed));
            assert_eq!(
                manager.idle_for(|before| before.interface == "eth0"),
                Err(ApiError::Failed)
            );
            assert_eq!(
                manager.idle_for(|before| before.interface == "eth1"),
                Err(ApiError::Failed)
            );
        }
    }
}
