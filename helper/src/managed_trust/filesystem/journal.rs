use std::collections::BTreeMap;
use std::fmt;
use std::marker::PhantomData;

use serde::de::{self, value::MapAccessDeserializer};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};

use crate::{errors::Error, paths, trust::decode_anchor_pem};

use super::super::{
    directory::Directory,
    transaction::{Change, Finished, Outcome, Pending},
    validate_signing_ca,
};

const VERSION: u64 = 1;
const IMAGE: &str = "journal.json";

#[derive(Default)]
struct State {
    exchange: Option<[u8; 32]>,
    pending: Option<Pending>,
    finished: BTreeMap<String, Finished>,
}

pub(super) struct Journal {
    dir: Directory,
}

impl Journal {
    fn persist(dir: &Directory, image: &[u8]) -> Result<(), Error> {
        let stat = rustix::fs::fstat(dir).map_err(|_| Error::Failed)?;
        let mode = if stat.st_mode & 0o7777 == 0o2750 { 0o640 } else { 0o600 };
        dir.replace_file(IMAGE, image, Some(mode))
    }

    pub(super) fn read_receipt(mut dir: Directory, change: &Change) -> Result<Option<Finished>, Error> {
        validate_change(change)?;
        dir.lock_exclusive()?;
        let mut state = Self::read_state(&dir)?;
        if state.pending.is_some_and(|pending| pending.change != *change) {
            return Err(Error::ServiceUnavailable);
        }
        match state.finished.remove(&change.operation_id) {
            Some(record) if record.change != *change => Err(Error::ServiceUnavailable),
            record => Ok(record),
        }
    }

    /// Writes the image only when it is genuinely absent: an existing image is
    /// validated and reused, never repaired or overwritten.
    pub(super) fn initialize(mut dir: Directory) -> Result<Self, Error> {
        dir.lock_exclusive()?;
        dir.sync()?;
        match dir.read(IMAGE)? {
            Some(image) => {
                decode(&image)?;
            }
            None => {
                let image = encode(&State::default())?;
                Self::persist(&dir, &image)?;
            }
        }
        Ok(Self { dir })
    }

    /// A missing or unparsable image leaves the backend unusable instead of
    /// silently starting a fresh journal over unknown rollback state.
    pub(super) fn open(mut dir: Directory) -> Result<Self, Error> {
        dir.lock_exclusive()?;
        Self::read_state(&dir)?;
        Ok(Self { dir })
    }

    pub(super) fn pending(&self) -> Result<Option<Pending>, Error> {
        Ok(self.state()?.pending)
    }

    pub(super) fn finished(&self, operation_id: &str) -> Result<Option<Finished>, Error> {
        if operation_id.is_empty() {
            return Err(Error::InvalidArg);
        }
        Ok(self.state()?.finished.get(operation_id).cloned())
    }

    pub(super) fn check_exchange(&self, exchange: Option<[u8; 32]>) -> Result<(), Error> {
        let state = self.state()?;
        if state.pending.is_some() && state.exchange != exchange {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    #[cfg(test)]
    fn prepare(&self, pending: &Pending) -> Result<(), Error> {
        self.prepare_bound(pending, None)
    }

    pub(super) fn prepare_bound(&self, pending: &Pending, exchange: Option<[u8; 32]>) -> Result<(), Error> {
        validate_pending(pending)?;
        let mut state = self.state()?;
        if state.finished.contains_key(&pending.change.operation_id) {
            return Err(Error::Conflict);
        }
        if let Some(existing) = &state.pending {
            return if existing == pending && state.exchange == exchange {
                Ok(())
            } else {
                Err(Error::Conflict)
            };
        }
        state.pending = Some(pending.clone());
        state.exchange = exchange;
        let image = encode(&state)?;
        Self::persist(&self.dir, &image)
    }

    pub(super) fn finish(&self, finished: &Finished) -> Result<(), Error> {
        validate_change(&finished.change)?;
        outcome_code(&finished.outcome)?;
        let mut state = self.state()?;
        if let Some(existing) = state.finished.get(&finished.change.operation_id) {
            return if same_terminal(existing, finished) {
                Ok(())
            } else {
                Err(Error::Conflict)
            };
        }
        let recordable = match &state.pending {
            Some(pending) => {
                pending.change == finished.change
                    && matches!(finished.outcome, Ok(Outcome::Applied) | Err(Error::Failed))
            }
            None => matches!(
                &finished.outcome,
                Ok(Outcome::Unchanged) | Ok(Outcome::NotApplied) | Err(Error::NotFound)
            ),
        };
        if !recordable {
            return Err(Error::Conflict);
        }
        state.pending = None;
        state.exchange = None;
        state
            .finished
            .insert(finished.change.operation_id.clone(), finished.clone());
        let image = encode(&state)?;
        Self::persist(&self.dir, &image)
    }

    fn state(&self) -> Result<State, Error> {
        Self::read_state(&self.dir)
    }

    fn read_state(dir: &Directory) -> Result<State, Error> {
        // A previous rename may have succeeded without its directory sync.
        dir.sync()?;
        let image = dir.read(IMAGE)?.ok_or(Error::ServiceUnavailable)?;
        decode(&image)
    }
}

fn same_terminal(existing: &Finished, finished: &Finished) -> bool {
    existing.change == finished.change && existing.outcome == finished.outcome
}

fn validate_change(change: &Change) -> Result<(), Error> {
    paths::check_cert_id(&change.credential_id)?;
    if change.operation_id.is_empty()
        || change
            .credential_id
            .bytes()
            .any(|byte| byte.is_ascii_uppercase())
    {
        return Err(Error::InvalidArg);
    }
    Ok(())
}

/// Rollback data holds only the public CA it restores, never key material, and
/// a pending record must describe exactly one possible direction of change.
fn validate_pending(pending: &Pending) -> Result<(), Error> {
    validate_change(&pending.change)?;
    if pending.change.trusted == pending.previous_anchor.is_some() {
        return Err(Error::InvalidArg);
    }
    if let Some(previous) = &pending.previous_anchor {
        let der = decode_anchor_pem(previous)?;
        validate_signing_ca(&pending.change.credential_id, &der)?;
    }
    Ok(())
}

fn outcome_code(outcome: &Result<Outcome, Error>) -> Result<&'static str, Error> {
    match outcome {
        Ok(Outcome::Applied) => Ok("applied"),
        Ok(Outcome::Unchanged) => Ok("unchanged"),
        Ok(Outcome::NotApplied) => Ok("not_applied"),
        Err(Error::NotFound) => Ok("not_found"),
        Err(Error::Failed) => Ok("failed"),
        Err(_) => Err(Error::InvalidArg),
    }
}

fn encode(state: &State) -> Result<Vec<u8>, Error> {
    let pending = match &state.pending {
        Some(pending) => {
            let mut row = pending_value(pending)?;
            if let Some(exchange) = state.exchange {
                row["exchange"] = json!(exchange);
            }
            row
        }
        None => Value::Null,
    };
    let finished = state
        .finished
        .values()
        .map(finished_value)
        .collect::<Result<Vec<_>, Error>>()?;
    let image = json!({
        "version": VERSION,
        "pending": pending,
        "finished": finished,
    });
    serde_json::to_vec(&image).map_err(|_| Error::Failed)
}

fn pending_value(pending: &Pending) -> Result<Value, Error> {
    let previous = match &pending.previous_anchor {
        Some(bytes) => {
            let pem = std::str::from_utf8(bytes).map_err(|_| Error::Failed)?;
            Value::String(pem.to_owned())
        }
        None => Value::Null,
    };
    Ok(json!({
        "operation_id": pending.change.operation_id,
        "credential_id": pending.change.credential_id,
        "trusted": pending.change.trusted,
        "previous_anchor": previous,
    }))
}

fn finished_value(finished: &Finished) -> Result<Value, Error> {
    let outcome = outcome_code(&finished.outcome)?;
    Ok(json!({
        "operation_id": finished.change.operation_id,
        "credential_id": finished.change.credential_id,
        "trusted": finished.change.trusted,
        "outcome": outcome,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Image {
    version: u64,
    #[serde(deserialize_with = "nullable")]
    pending: Option<Object<PendingRow>>,
    finished: Vec<Object<FinishedRow>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingRow {
    exchange: Option<[u8; 32]>,
    operation_id: String,
    credential_id: String,
    trusted: bool,
    #[serde(deserialize_with = "nullable")]
    previous_anchor: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FinishedRow {
    operation_id: String,
    credential_id: String,
    trusted: bool,
    outcome: String,
}

fn nullable<'de, T: Deserialize<'de>, D: Deserializer<'de>>(input: D) -> Result<Option<T>, D::Error> {
    Option::deserialize(input)
}

struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> de::Visitor<'de> for ObjectVisitor<T> {
            type Value = Object<T>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a journal object")
            }

            fn visit_map<M: de::MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }

        input.deserialize_map(ObjectVisitor(PhantomData))
    }
}

fn decode(image: &[u8]) -> Result<State, Error> {
    let Object(image): Object<Image> =
        serde_json::from_slice(image).map_err(|_| Error::ServiceUnavailable)?;
    if image.version != VERSION {
        return Err(Error::ServiceUnavailable);
    }
    let exchange = image.pending.as_ref().and_then(|Object(row)| row.exchange);
    let pending = image.pending.map(|Object(row)| Pending {
        change: Change {
            operation_id: row.operation_id,
            credential_id: row.credential_id,
            trusted: row.trusted,
        },
        previous_anchor: row.previous_anchor.map(String::into_bytes),
    });
    let mut finished = BTreeMap::new();
    for Object(row) in image.finished {
        let change = Change {
            operation_id: row.operation_id,
            credential_id: row.credential_id,
            trusted: row.trusted,
        };
        validate_change(&change).map_err(|_| Error::ServiceUnavailable)?;
        let outcome = match row.outcome.as_str() {
            "applied" => Ok(Outcome::Applied),
            "unchanged" => Ok(Outcome::Unchanged),
            "not_applied" => Ok(Outcome::NotApplied),
            "not_found" => Err(Error::NotFound),
            "failed" => Err(Error::Failed),
            _ => return Err(Error::ServiceUnavailable),
        };
        if finished
            .insert(change.operation_id.clone(), Finished { change, outcome })
            .is_some()
        {
            return Err(Error::ServiceUnavailable);
        }
    }
    if let Some(row) = &pending {
        validate_pending(row).map_err(|_| Error::ServiceUnavailable)?;
        if finished.contains_key(&row.change.operation_id) {
            return Err(Error::ServiceUnavailable);
        }
    }
    Ok(State { exchange, pending, finished })
}

#[cfg(test)]
mod tests {
    use crate::managed_trust::fixture_fs;
    use std::fs::{self, File};

    use super::*;

    const ID: &str = "sha256:1fdc8ae486e5de0d35de46ef47d4c3490b4b593c2bc44907fc9d03afb248870a";
    const OTHER_ID: &str =
        "sha256:65bbd9869b08ea0b4d8002e161f1586b986976721045e81a91d98fbcb01ae9e8";
    const CA: &[u8] = include_bytes!("../../../tests/fixtures/ca.pem");

    fn fixture() -> (tempfile::TempDir, File) {
        let dir = fixture_fs::root();
        fixture_fs::create_dir(dir.path().join("state")).unwrap();
        let root = File::open(dir.path()).unwrap();
        (dir, root)
    }

    fn state_directory(root: &File) -> Directory {
        Directory::open(root, "state").unwrap()
    }

    fn image_path(dir: &tempfile::TempDir) -> std::path::PathBuf {
        dir.path().join("state").join(IMAGE)
    }

    fn write_image(dir: &tempfile::TempDir, image: &Value) {
        fixture_fs::write(image_path(dir), serde_json::to_vec(image).unwrap()).unwrap();
    }

    fn write_raw(dir: &tempfile::TempDir, image: &[u8]) {
        fixture_fs::write(image_path(dir), image).unwrap();
    }

    fn image_of(pending: Value, finished: Value) -> Value {
        json!({ "version": 1, "pending": pending, "finished": finished })
    }

    fn pending_json(operation_id: &str, id: &str, trusted: bool, previous: Value) -> Value {
        json!({
            "operation_id": operation_id,
            "credential_id": id,
            "trusted": trusted,
            "previous_anchor": previous,
        })
    }

    fn terminal_json(operation_id: &str, id: &str, trusted: bool, outcome: &str) -> Value {
        json!({
            "operation_id": operation_id,
            "credential_id": id,
            "trusted": trusted,
            "outcome": outcome,
        })
    }

    fn change(operation_id: &str, trusted: bool) -> Change {
        Change {
            operation_id: operation_id.to_owned(),
            credential_id: ID.to_owned(),
            trusted,
        }
    }

    fn finished(change: &Change, outcome: Result<Outcome, Error>) -> Finished {
        Finished {
            change: change.clone(),
            outcome,
        }
    }

    #[test]
    fn initialize_creates_the_image_only_when_it_is_absent() {
        let (dir, root) = fixture();
        {
            let journal = Journal::initialize(state_directory(&root)).unwrap();
            assert_eq!(journal.pending().unwrap(), None);
            assert!(journal.finished("add").unwrap().is_none());
        }
        let created: Value = serde_json::from_slice(&fs::read(image_path(&dir)).unwrap()).unwrap();
        assert_eq!(created, image_of(Value::Null, json!([])));

        let kept = Pending {
            change: change("kept", true),
            previous_anchor: None,
        };
        let planted = image_of(pending_json("kept", ID, true, Value::Null), json!([]));
        write_image(&dir, &planted);
        let reopened = Journal::initialize(state_directory(&root)).unwrap();
        assert_eq!(reopened.pending().unwrap(), Some(kept));
        let untouched: Value =
            serde_json::from_slice(&fs::read(image_path(&dir)).unwrap()).unwrap();
        assert_eq!(untouched, planted);
    }

    #[test]
    fn open_neither_creates_nor_repairs_the_image() {
        let (dir, root) = fixture();
        assert_eq!(
            Journal::open(state_directory(&root)).err(),
            Some(Error::ServiceUnavailable)
        );
        assert!(!image_path(&dir).exists());

        let broken = image_of(json!({}), json!([]));
        write_image(&dir, &broken);
        assert_eq!(
            Journal::open(state_directory(&root)).err(),
            Some(Error::ServiceUnavailable)
        );
        assert_eq!(
            Journal::initialize(state_directory(&root)).err(),
            Some(Error::ServiceUnavailable)
        );
        let kept: Value = serde_json::from_slice(&fs::read(image_path(&dir)).unwrap()).unwrap();
        assert_eq!(kept, broken);

        write_raw(&dir, b"{\"version\":1,\"pending\":null,");
        assert_eq!(
            Journal::open(state_directory(&root)).err(),
            Some(Error::ServiceUnavailable)
        );
        assert_eq!(
            fs::read(image_path(&dir)).unwrap(),
            b"{\"version\":1,\"pending\":null,".to_vec()
        );
    }

    #[test]
    fn pending_record_survives_reopen_with_exact_rollback_bytes() {
        let (dir, root) = fixture();
        let previous = [CA, b"\n"].concat();
        let removal = Pending {
            change: change("remove", false),
            previous_anchor: Some(previous.clone()),
        };
        {
            let journal = Journal::initialize(state_directory(&root)).unwrap();
            journal.prepare(&removal).unwrap();
        }
        let reopened = Journal::open(state_directory(&root)).unwrap();
        assert_eq!(reopened.pending().unwrap(), Some(removal));
        assert!(reopened.finished("remove").unwrap().is_none());
        drop(reopened);

        let stored: Value = serde_json::from_slice(&fs::read(image_path(&dir)).unwrap()).unwrap();
        assert_eq!(
            stored,
            image_of(
                pending_json(
                    "remove",
                    ID,
                    false,
                    json!(std::str::from_utf8(&previous).unwrap())
                ),
                json!([]),
            )
        );
        let raw = fs::read_to_string(image_path(&dir)).unwrap();
        assert!(raw.contains("BEGIN CERTIFICATE"));
        assert!(!raw.contains("PRIVATE KEY"));
    }

    #[test]
    fn prepare_rejects_impossible_or_noncanonical_pending_without_writing() {
        let (dir, root) = fixture();
        let journal = Journal::initialize(state_directory(&root)).unwrap();
        let before = fs::read(image_path(&dir)).unwrap();
        let uppercase = format!("sha256:{}", ID.trim_start_matches("sha256:").to_uppercase());
        let cases = [
            Pending {
                change: change("add", true),
                previous_anchor: Some(CA.to_vec()),
            },
            Pending {
                change: change("remove", false),
                previous_anchor: None,
            },
            Pending {
                change: Change {
                    operation_id: "add".to_owned(),
                    credential_id: uppercase,
                    trusted: true,
                },
                previous_anchor: None,
            },
            Pending {
                change: Change {
                    operation_id: "add".to_owned(),
                    credential_id: OTHER_ID.to_owned(),
                    trusted: false,
                },
                previous_anchor: Some(CA.to_vec()),
            },
            Pending {
                change: Change {
                    operation_id: String::new(),
                    ..change("add", true)
                },
                previous_anchor: None,
            },
            Pending {
                change: change("remove", false),
                previous_anchor: Some(b"-----BEGIN PRIVATE KEY-----\nMIIB\n".to_vec()),
            },
        ];
        for case in cases {
            assert_eq!(journal.prepare(&case), Err(Error::InvalidArg));
        }
        assert_eq!(fs::read(image_path(&dir)).unwrap(), before);
        assert!(journal.pending().unwrap().is_none());
    }

    #[test]
    fn finish_requires_the_exact_pending_change_and_indexes_the_result() {
        let (dir, root) = fixture();
        let add = change("add", true);
        let pending = Pending {
            change: add.clone(),
            previous_anchor: None,
        };
        let journal = Journal::initialize(state_directory(&root)).unwrap();
        assert_eq!(
            journal.finish(&finished(&add, Ok(Outcome::Applied))),
            Err(Error::Conflict)
        );
        assert_eq!(journal.prepare(&pending), Ok(()));
        assert_eq!(journal.prepare(&pending), Ok(()));
        assert_eq!(
            journal.prepare(&Pending {
                change: change("add", false),
                previous_anchor: Some(CA.to_vec()),
            }),
            Err(Error::Conflict)
        );
        assert_eq!(journal.pending().unwrap(), Some(pending.clone()));
        assert_eq!(
            journal.finish(&finished(&add, Ok(Outcome::Unchanged))),
            Err(Error::Conflict)
        );

        let other = change("other", true);
        assert_eq!(
            journal.finish(&finished(&other, Err(Error::Failed))),
            Err(Error::Conflict)
        );
        assert_eq!(journal.pending().unwrap(), Some(pending));
        assert!(journal.finished("other").unwrap().is_none());

        assert_eq!(
            journal.finish(&finished(&add, Ok(Outcome::Applied))),
            Ok(())
        );
        assert!(journal.pending().unwrap().is_none());
        assert_eq!(
            journal.finish(&finished(&add, Ok(Outcome::Applied))),
            Ok(())
        );
        assert_eq!(
            journal.finish(&finished(&add, Ok(Outcome::Unchanged))),
            Err(Error::Conflict)
        );
        drop(journal);

        let reopened = Journal::open(state_directory(&root)).unwrap();
        let terminal = reopened.finished("add").unwrap().unwrap();
        assert_eq!(terminal.change, add);
        assert_eq!(terminal.outcome, Ok(Outcome::Applied));
        let stored: Value = serde_json::from_slice(&fs::read(image_path(&dir)).unwrap()).unwrap();
        assert_eq!(
            stored,
            image_of(
                Value::Null,
                json!([terminal_json("add", ID, true, "applied")])
            )
        );
    }

    #[test]
    fn finish_accepts_only_permissible_results_without_a_pending_record() {
        let (_dir, root) = fixture();
        let journal = Journal::initialize(state_directory(&root)).unwrap();
        let unchanged = change("unchanged", true);
        let missing = change("missing", true);
        assert_eq!(
            journal.finish(&finished(&unchanged, Ok(Outcome::Unchanged))),
            Ok(())
        );
        assert_eq!(
            journal.finish(&finished(&missing, Err(Error::NotFound))),
            Ok(())
        );
        for rejected in [
            (change("applied", false), Ok(Outcome::Applied)),
            (change("failed", false), Err(Error::Failed)),
        ] {
            assert_eq!(
                journal.finish(&finished(&rejected.0, rejected.1)),
                Err(Error::Conflict)
            );
        }
        let unavailable = change("unavailable", false);
        assert_eq!(
            journal.finish(&finished(&unavailable, Err(Error::ServiceUnavailable))),
            Err(Error::InvalidArg)
        );
        let committed = change("committed", true);
        assert_eq!(
            journal.finish(&finished(&committed, Ok(Outcome::Unchanged))),
            Ok(())
        );
        assert_eq!(
            journal.prepare(&Pending {
                change: committed,
                previous_anchor: None
            }),
            Err(Error::Conflict)
        );
        drop(journal);

        let reopened = Journal::open(state_directory(&root)).unwrap();
        assert!(reopened.pending().unwrap().is_none());
        let outcome = |id: &str| reopened.finished(id).unwrap().map(|row| row.outcome);
        assert_eq!(outcome("unchanged"), Some(Ok(Outcome::Unchanged)));
        assert_eq!(outcome("missing"), Some(Err(Error::NotFound)));
        assert_eq!(outcome("applied"), None);
        assert_eq!(outcome("failed"), None);
        assert_eq!(outcome("unavailable"), None);
    }

    #[test]
    fn operation_ids_never_reach_the_state_directory_layout() {
        let (dir, root) = fixture();
        let escape = "../../escape";
        let removal = Pending {
            change: change(escape, false),
            previous_anchor: Some(CA.to_vec()),
        };
        let journal = Journal::initialize(state_directory(&root)).unwrap();
        journal.prepare(&removal).unwrap();
        drop(journal);

        let reopened = Journal::open(state_directory(&root)).unwrap();
        assert_eq!(reopened.pending().unwrap(), Some(removal.clone()));
        assert_eq!(
            reopened.finish(&finished(&removal.change, Err(Error::Failed))),
            Ok(())
        );
        drop(reopened);

        let entries: Vec<_> = fs::read_dir(dir.path().join("state"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(entries.iter().any(|name| name.as_str() == IMAGE));
        assert!(entries.iter().all(|name| !name.contains("escape")));
        assert!(!dir.path().join("escape").exists());

        let reopened = Journal::open(state_directory(&root)).unwrap();
        assert_eq!(
            reopened.finished(escape).unwrap().unwrap().outcome,
            Err(Error::Failed)
        );
    }

    #[test]
    fn strict_image_is_never_repaired_or_accepted_lossily() {
        let (dir, root) = fixture();
        let pem = json!(std::str::from_utf8(CA).unwrap());
        let uppercase = format!("sha256:{}", ID.trim_start_matches("sha256:").to_uppercase());
        let accepted = image_of(
            Value::Null,
            json!([terminal_json("done", ID, true, "applied")]),
        );
        let rejected = [
            json!([1, null, []]),
            image_of(json!(["op", ID, true, null]), json!([])),
            image_of(Value::Null, json!([["done", ID, true, "applied"]])),
            image_of(json!({}), json!([])),
            json!({"version": 2, "pending": null, "finished": []}),
            json!({"version": 1, "pending": null, "finished": [], "extra": 0}),
            json!({"version": 1, "finished": []}),
            image_of(
                json!({
                    "operation_id": "op",
                    "credential_id": ID,
                    "trusted": true,
                    "previous_anchor": null,
                    "extra": 0,
                }),
                json!([]),
            ),
            image_of(pending_json("op", ID, true, pem.clone()), json!([])),
            image_of(pending_json("op", OTHER_ID, false, pem.clone()), json!([])),
            image_of(
                pending_json("op", ID, true, Value::Null),
                json!([terminal_json("op", ID, true, "applied")]),
            ),
            image_of(
                Value::Null,
                json!([
                    terminal_json("done", ID, true, "applied"),
                    terminal_json("done", ID, true, "failed"),
                ]),
            ),
            image_of(
                Value::Null,
                json!([terminal_json("x", ID, true, "conflict")]),
            ),
            image_of(
                Value::Null,
                json!([{
                    "operation_id": "x",
                    "credential_id": ID,
                    "trusted": true,
                    "outcome": {"not_applied": null},
                }]),
            ),
            image_of(
                Value::Null,
                json!([terminal_json("x", &uppercase, true, "applied")]),
            ),
            image_of(
                Value::Null,
                json!([{"operation_id": "x", "credential_id": ID, "outcome": "applied"}]),
            ),
        ];
        for rejected in rejected {
            let bytes = serde_json::to_vec(&rejected).unwrap();
            write_raw(&dir, &bytes);
            assert_eq!(
                Journal::open(state_directory(&root)).err(),
                Some(Error::ServiceUnavailable)
            );
            assert_eq!(fs::read(image_path(&dir)).unwrap(), bytes);
        }

        let duplicate = br#"{"version":1,"version":1,"pending":null,"finished":[]}"#;
        write_raw(&dir, duplicate);
        assert_eq!(
            Journal::open(state_directory(&root)).err(),
            Some(Error::ServiceUnavailable)
        );
        assert_eq!(fs::read(image_path(&dir)).unwrap(), duplicate);

        let accepted_states = [
            image_of(pending_json("op", ID, true, Value::Null), json!([])),
            accepted,
            image_of(Value::Null, json!([terminal_json("done", ID, true, "not_applied")])),
        ];
        for state in accepted_states {
            write_image(&dir, &state);
            assert!(Journal::open(state_directory(&root)).is_ok());
        }
        write_image(
            &dir,
            &image_of(pending_json("op", ID, false, pem), json!([])),
        );
        let journal = Journal::open(state_directory(&root)).unwrap();
        assert_eq!(
            journal
                .pending()
                .unwrap()
                .unwrap()
                .previous_anchor
                .as_deref(),
            Some(CA)
        );
        assert!(journal.finished("done").unwrap().is_none());
    }

    #[test]
    fn not_applied_is_rejected_when_a_pending_record_exists() {
        let (dir, root) = fixture();
        let journal = Journal::initialize(state_directory(&root)).unwrap();
        let pending = Pending {
            change: change("not-applied", true),
            previous_anchor: None,
        };
        journal.prepare(&pending).unwrap();
        let before = fs::read(image_path(&dir)).unwrap();
        assert_eq!(
            journal.finish(&finished(&pending.change, Ok(Outcome::NotApplied))),
            Err(Error::Conflict)
        );
        assert_eq!(journal.pending().unwrap(), Some(pending));
        assert!(journal.finished("not-applied").unwrap().is_none());
        assert_eq!(fs::read(image_path(&dir)).unwrap(), before);
    }

    #[test]
    fn not_applied_is_recorded_only_without_pending_and_is_exactly_idempotent() {
        let (_dir, root) = fixture();
        let journal = Journal::initialize(state_directory(&root)).unwrap();
        let recorded_change = change("not-applied", true);
        let terminal = finished(&recorded_change, Ok(Outcome::NotApplied));
        assert_eq!(journal.finish(&terminal), Ok(()));
        assert!(journal.pending().unwrap().is_none());
        assert_eq!(journal.finish(&terminal), Ok(()));
        assert_eq!(
            journal.finish(&finished(&change("not-applied", false), Ok(Outcome::NotApplied))),
            Err(Error::Conflict)
        );
        let stored = journal.finished("not-applied").unwrap().unwrap();
        assert_eq!(stored.change, recorded_change);
        assert_eq!(stored.outcome, Ok(Outcome::NotApplied));
    }

    #[test]
    fn not_applied_survives_reopen_and_blocks_later_prepare_under_that_token() {
        let (dir, root) = fixture();
        {
            let journal = Journal::initialize(state_directory(&root)).unwrap();
            assert_eq!(
                journal.finish(&finished(&change("not-applied", true), Ok(Outcome::NotApplied))),
                Ok(())
            );
        }
        let reopened = Journal::open(state_directory(&root)).unwrap();
        assert!(reopened.pending().unwrap().is_none());
        let terminal = reopened.finished("not-applied").unwrap().unwrap();
        assert_eq!(terminal.change, change("not-applied", true));
        assert_eq!(terminal.outcome, Ok(Outcome::NotApplied));
        assert!(fs::read_to_string(image_path(&dir)).unwrap().contains("not_applied"));
        assert_eq!(
            reopened.prepare(&Pending {
                change: change("not-applied", true),
                previous_anchor: None,
            }),
            Err(Error::Conflict)
        );
        let later = Pending {
            change: change("later", true),
            previous_anchor: None,
        };
        assert_eq!(reopened.prepare(&later), Ok(()));
        assert_eq!(reopened.pending().unwrap(), Some(later));
    }
}
