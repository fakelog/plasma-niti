use std::fs::{self, Permissions};
use std::future::Future;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::net::UnixListener as Listener;
use std::path::Path;
use std::time::Duration;

use niti_core::{ApiError, VpnObservation};
use serde_json::json;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

use super::Observer;

const VERSION: &[u8] = b"\x01\x03\x06daemon\x00\x06charon\x03\x07version\x00\x056.0.5\
    \x03\x07sysname\x00\x05Linux\x03\x07release\x00\x036.1\x03\x07machine\x00\x06x86_64";
const CONFIG: &[u8] = b"\x07\x09list-conn\x01\x04gate\x03\x07version\x00\x05IKEv2\
    \x04\x0blocal_addrs\x05\x00\x04%any\x06\
    \x01\x08children\x01\x04lane\x03\x04mode\x00\x06TUNNEL\
    \x04\x08local-ts\x05\x00\x0b10.0.0.0/24\x06\
    \x04\x09remote-ts\x05\x00\x0b10.0.1.0/24\x06\x02\x02\x02";
const SA: &[u8] = b"\x07\x07list-sa\x01\x04gate\x03\x08uniqueid\x00\x017\
    \x03\x07version\x00\x012\x03\x05state\x00\x0bESTABLISHED\
    \x01\x09child-sas\x01\x06lane-9\x03\x04name\x00\x04lane\x03\x08uniqueid\x00\x019\
    \x03\x05state\x00\x09INSTALLED\x03\x04mode\x00\x06TUNNEL\
    \x04\x08local-ts\x05\x00\x0b10.0.0.0/24\x06\
    \x04\x09remote-ts\x05\x00\x0b10.0.1.0/24\x06\x02\x02\x02";

struct Fixture {
    dir: TempDir,
    uid: u32,
    listener: Listener,
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

impl Fixture {
    fn new() -> Self {
        let dir = crate::test_bus::isolated_temp_dir().unwrap();
        chmod(dir.path(), 0o700);
        for path in ["etc", "etc/niti", "run"] {
            let path = dir.path().join(path);
            fs::create_dir(&path).unwrap();
            chmod(&path, 0o700);
        }
        let uid = nix::unistd::Uid::effective().as_raw();
        let socket = dir.path().join("run/charon.vici");
        let listener = Listener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        chmod(&socket, 0o600);
        let fixture = Self { dir, uid, listener };
        fixture.policy(json!([fixture.record()]));
        fixture
    }

    fn record(&self) -> serde_json::Value {
        json!({"id":"profile-7", "observer_uid":self.uid, "ike":"gate", "child":"lane"})
    }

    fn policy(&self, value: serde_json::Value) {
        let path = self.dir.path().join("etc/niti/vpn-observe.json");
        fs::write(&path, value.to_string()).unwrap();
        chmod(&path, 0o600);
    }

    fn observer(&self) -> Observer {
        Observer {
            root: self.dir.path().to_owned(),
            owner: self.uid,
        }
    }

    async fn observe(&self) -> niti_core::Result<VpnObservation> {
        self.observer().observe("profile-7", self.uid).await
    }

    fn untouched(&self) {
        assert_eq!(
            self.listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    async fn accept(&self) -> UnixStream {
        let listener = UnixListener::from_std(self.listener.try_clone().unwrap()).unwrap();
        let (mut stream, _) = listener.accept().await.unwrap();
        expect(&mut stream, b"\x00\x07version").await;
        stream
    }

    async fn configured_with(&self, packet: &[u8]) -> UnixStream {
        let mut stream = self.accept().await;
        reply(&mut stream, VERSION).await;
        config(&mut stream, packet).await;
        stream
    }

    async fn configured(&self) -> UnixStream {
        self.configured_with(CONFIG).await
    }

    async fn serve_configs(&self, initial: &[u8], sa: Option<&[u8]>, final_config: &[u8]) {
        let mut stream = self.configured_with(initial).await;
        associations(&mut stream, sa).await;
        config_if_requested(&mut stream, final_config).await;
        assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
    }

    async fn serve(&self, sa: Option<&[u8]>, final_config: &[u8]) {
        self.serve_configs(CONFIG, sa, final_config).await;
    }
}

async fn exchange<T>(client: impl Future<Output = T>, server: impl Future<Output = ()>) -> T {
    tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(client, server)
    })
    .await
    .expect("fixture exchange completed")
    .0
}

async fn expect(stream: &mut UnixStream, expected: &[u8]) {
    assert_eq!(stream.read_u32().await.unwrap() as usize, expected.len());
    let mut packet = vec![0; expected.len()];
    stream.read_exact(&mut packet).await.unwrap();
    assert_eq!(packet, expected);
}

async fn reply(stream: &mut UnixStream, data: &[u8]) {
    stream.write_u32(data.len() as u32).await.unwrap();
    stream.write_all(data).await.unwrap();
}

async fn config(stream: &mut UnixStream, packet: &[u8]) {
    expect(stream, b"\x03\x09list-conn").await;
    reply(stream, b"\x05").await;
    expect(stream, b"\x00\x0alist-conns\x03\x03ike\x00\x04gate").await;
    reply(stream, packet).await;
    reply(stream, b"\x01").await;
    expect(stream, b"\x04\x09list-conn").await;
    reply(stream, b"\x05").await;
}

async fn config_if_requested(stream: &mut UnixStream, packet: &[u8]) {
    let mut len = [0; 4];
    if stream.read_exact(&mut len).await.is_err() {
        return;
    }
    let len = u32::from_be_bytes(len) as usize;
    let mut request = vec![0; len];
    stream.read_exact(&mut request).await.unwrap();
    assert_eq!(request, b"\x03\x09list-conn");
    reply(stream, b"\x05").await;
    expect(stream, b"\x00\x0alist-conns\x03\x03ike\x00\x04gate").await;
    reply(stream, packet).await;
    reply(stream, b"\x01").await;
    expect(stream, b"\x04\x09list-conn").await;
    reply(stream, b"\x05").await;
}

async fn start_associations(stream: &mut UnixStream) {
    expect(stream, b"\x03\x07list-sa").await;
    reply(stream, b"\x05").await;
    expect(
        stream,
        b"\x00\x08list-sas\x03\x03ike\x00\x04gate\x03\x05child\x00\x04lane",
    )
    .await;
}

async fn associations(stream: &mut UnixStream, sa: Option<&[u8]>) {
    start_associations(stream).await;
    if let Some(sa) = sa {
        reply(stream, sa).await;
    }
    reply(stream, b"\x01").await;
    expect(stream, b"\x04\x07list-sa").await;
    reply(stream, b"\x05").await;
}

fn changed(packet: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let index = packet
        .windows(from.len())
        .position(|part| part == from)
        .unwrap();
    [&packet[..index], to, &packet[index + from.len()..]].concat()
}

fn removed(packet: &[u8], from: &[u8]) -> Vec<u8> {
    let index = packet
        .windows(from.len())
        .position(|part| part == from)
        .unwrap();
    [&packet[..index], &packet[index + from.len()..]].concat()
}

#[tokio::test]
async fn policy_rejects_aliases_unknown_fields_and_unauthorized_observers_before_connect() {
    let fixture = Fixture::new();
    assert_eq!(
        fixture.observer().observe("../x", fixture.uid).await,
        Err(ApiError::InvalidArg)
    );
    assert_eq!(
        fixture.observer().observe("gate", fixture.uid).await,
        Err(ApiError::AuthRequired)
    );
    assert_eq!(
        fixture
            .observer()
            .observe("profile-7", fixture.uid ^ 1)
            .await,
        Err(ApiError::AuthRequired)
    );
    for (field, value) in [("id", "alias"), ("ike", "other"), ("command", "other")] {
        let mut record = fixture.record();
        record[field] = json!(value);
        if field == "command" {
            fixture.policy(json!([record]));
        } else {
            fixture.policy(json!([record, fixture.record()]));
        }
        assert_eq!(fixture.observe().await, Err(ApiError::Failed));
    }
    fixture.untouched();
}

#[tokio::test]
async fn policy_file_requires_exact_0600_and_object_records() {
    let fixture = Fixture::new();
    let path = fixture.dir.path().join("etc/niti/vpn-observe.json");
    for mode in [0o400, 0o640, 0o700] {
        fixture.policy(json!([fixture.record()]));
        chmod(&path, mode);
        assert_eq!(
            fixture.observe().await,
            Err(ApiError::ServiceUnavailable),
            "{mode:o}"
        );
        chmod(&path, 0o600);
    }
    fs::write(
        &path,
        format!("[[\"profile-7\",{},\"gate\",\"lane\"]]", fixture.uid),
    )
    .unwrap();
    chmod(&path, 0o600);
    assert_eq!(fixture.observe().await, Err(ApiError::Failed));
    fixture.untouched();
}

#[tokio::test]
async fn socket_policy_and_directories_must_be_protected_and_not_symlinks() {
    for name in [
        "run",
        "run/charon.vici",
        "etc",
        "etc/niti",
        "etc/niti/vpn-observe.json",
    ] {
        let fixture = Fixture::new();
        let path = fixture.dir.path().join(name);
        chmod(&path, 0o777);
        assert_eq!(
            fixture.observe().await,
            Err(ApiError::ServiceUnavailable),
            "{name}"
        );
        chmod(&path, 0o700);
        let other = fixture.dir.path().join("other");
        fs::rename(&path, &other).unwrap();
        symlink(&other, &path).unwrap();
        assert_eq!(
            fixture.observe().await,
            Err(ApiError::ServiceUnavailable),
            "{name}"
        );
        fixture.untouched();
    }
}

#[tokio::test]
async fn socket_peer_must_have_the_trusted_uid() {
    let fixture = Fixture::new();
    let (stream, _peer) = UnixStream::pair().unwrap();
    let mut observer = fixture.observer();
    observer.owner ^= 1;
    assert_eq!(
        observer.authenticate(&stream),
        Err(ApiError::ServiceUnavailable)
    );
}

#[tokio::test]
async fn only_a_complete_empty_stream_is_absent() {
    let fixture = Fixture::new();
    assert_eq!(
        exchange(fixture.observe(), fixture.serve(None, CONFIG)).await,
        Ok(VpnObservation::Absent)
    );
    let lost = async {
        let mut stream = fixture.configured().await;
        start_associations(&mut stream).await;
        reply(&mut stream, SA).await;
    };
    assert_eq!(
        exchange(fixture.observe(), lost).await,
        Err(ApiError::ServiceUnavailable)
    );
}

#[tokio::test]
async fn rejects_incompatible_version_rejected_subscriptions_and_oversized_frames() {
    let fixture = Fixture::new();
    let wrong_version = async {
        let mut stream = fixture.accept().await;
        reply(&mut stream, &changed(VERSION, b"6.0.5", b"6.0.4")).await;
    };
    assert_eq!(
        exchange(fixture.observe(), wrong_version).await,
        Err(ApiError::Failed)
    );
    let refused = async {
        let mut stream = fixture.accept().await;
        reply(&mut stream, VERSION).await;
        expect(&mut stream, b"\x03\x09list-conn").await;
        reply(&mut stream, b"\x06").await;
    };
    assert_eq!(
        exchange(fixture.observe(), refused).await,
        Err(ApiError::Failed)
    );
    let oversized = async {
        fixture.accept().await.write_u32(524_289).await.unwrap();
    };
    assert_eq!(
        exchange(fixture.observe(), oversized).await,
        Err(ApiError::Failed)
    );
}

#[tokio::test]
async fn malformed_or_mismatched_configuration_stops_before_associations() {
    let fixture = Fixture::new();
    for config_reply in [
        changed(CONFIG, b"lane", b"fake"),
        changed(CONFIG, b"gate", b"fake"),
        changed(CONFIG, b"IKEv2", b"IKEv1"),
        changed(CONFIG, b"%any\x06", b"%any\x02"),
        changed(CONFIG, b"\x08children", b"\x08children\x02\x01\x08children"),
        changed(CONFIG, b"\x04\x08local-ts", b"\x03\x08local-ts"),
        removed(CONFIG, b"\x04\x08local-ts\x05\x00\x0b10.0.0.0/24\x06"),
        changed(CONFIG, b"\x04\x09remote-ts", b"\x03\x09remote-ts"),
        removed(CONFIG, b"\x04\x09remote-ts\x05\x00\x0b10.0.1.0/24\x06"),
        changed(
            CONFIG,
            b"local-ts\x05\x00\x0b10.0.0.0/24\x06",
            b"local-ts\x06",
        ),
        changed(CONFIG, b"\x00\x0b10.0.0.0/24", b"\x00\x07dynamic"),
        changed(CONFIG, b"\x00\x0b10.0.1.0/24", b"\x00\x07dynamic"),
        CONFIG[..CONFIG.len() - 1].to_owned(),
    ] {
        let invalid = async {
            let mut stream = fixture.accept().await;
            reply(&mut stream, VERSION).await;
            config(&mut stream, &config_reply).await;
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        };
        assert_eq!(
            exchange(fixture.observe(), invalid).await,
            Err(ApiError::Failed)
        );
    }
}

#[tokio::test]
async fn an_installed_child_requires_an_exact_unambiguous_established_pair() {
    let fixture = Fixture::new();
    assert_eq!(
        exchange(fixture.observe(), fixture.serve(Some(SA), CONFIG)).await,
        Ok(VpnObservation::Installed)
    );
    for packet in [
        changed(SA, b"gate", b"fake"),
        changed(SA, b"lane-9", b"lane-8"),
        changed(SA, b"name\x00\x04lane", b"name\x00\x04fake"),
        changed(SA, b"\x0bESTABLISHED", b"\x08REKEYING"),
        changed(SA, b"\x09INSTALLED", b"\x0aINSTALLING"),
        changed(SA, b"\x017\x03", b"\x010\x03"),
        changed(SA, b"\x019\x03", b"\x019\x03\x08uniqueid\x00\x018\x03"),
        changed(SA, b"child-sas", b"child-sas\x01\x06lane-8\x02"),
        changed(SA, b"\x00\x06TUNNEL", b"\xff\xffTUNNEL"),
    ] {
        let invalid = async {
            let mut stream = fixture.configured().await;
            associations(&mut stream, Some(&packet)).await;
        };
        assert_eq!(
            exchange(fixture.observe(), invalid).await,
            Err(ApiError::Failed)
        );
    }
    let narrowed = changed(SA, b"10.0.1.0/24", b"10.0.1.0/25");
    assert_eq!(
        exchange(fixture.observe(), fixture.serve(Some(&narrowed), CONFIG)).await,
        Err(ApiError::Failed)
    );
    let new_local = changed(CONFIG, b"10.0.0.0/24", b"10.0.2.0/24");
    let new_config = changed(&new_local, b"10.0.1.0/24", b"10.0.3.0/24");
    let stale = fixture.serve_configs(&new_config, Some(SA), &new_config);
    assert_eq!(
        exchange(fixture.observe(), stale).await,
        Err(ApiError::Failed)
    );
    let replacement = fixture.serve(Some(SA), &new_local);
    assert_eq!(
        exchange(fixture.observe(), replacement).await,
        Err(ApiError::Failed)
    );
    let multi_config = changed(
        CONFIG,
        b"\x04\x08local-ts\x05\x00\x0b10.0.0.0/24\x06",
        b"\x04\x08local-ts\x05\x00\x0b10.0.0.0/24\x05\x00\x0b10.0.2.0/24\x06",
    );
    let multi_config = changed(
        &multi_config,
        b"\x04\x09remote-ts\x05\x00\x0b10.0.1.0/24\x06",
        b"\x04\x09remote-ts\x05\x00\x0b10.0.1.0/24\x05\x00\x0b10.0.3.0/24\x06",
    );
    let multi_sa = changed(
        SA,
        b"\x04\x08local-ts\x05\x00\x0b10.0.0.0/24\x06",
        b"\x04\x08local-ts\x05\x00\x0b10.0.2.0/24\x05\x00\x0b10.0.0.0/24\x06",
    );
    let multi_sa = changed(
        &multi_sa,
        b"\x04\x09remote-ts\x05\x00\x0b10.0.1.0/24\x06",
        b"\x04\x09remote-ts\x05\x00\x0b10.0.3.0/24\x05\x00\x0b10.0.1.0/24\x06",
    );
    let multi = fixture.serve_configs(&multi_config, Some(&multi_sa), &multi_config);
    assert_eq!(
        exchange(fixture.observe(), multi).await,
        Ok(VpnObservation::Installed)
    );
    let dynamic_sa = changed(SA, b"\x00\x0b10.0.0.0/24", b"\x00\x07dynamic");
    let dynamic_sa = changed(&dynamic_sa, b"\x00\x0b10.0.1.0/24", b"\x00\x07dynamic");
    let dynamic = fixture.serve(Some(&dynamic_sa), CONFIG);
    assert_eq!(
        exchange(fixture.observe(), dynamic).await,
        Err(ApiError::Failed)
    );
    let duplicate = changed(
        SA,
        b"\x04\x08local-ts\x05\x00\x0b10.0.0.0/24\x06",
        b"\x04\x08local-ts\x05\x00\x0b10.0.0.0/24\x05\x00\x0b10.0.0.0/24\x06",
    );
    let duplicate = fixture.serve(Some(&duplicate), CONFIG);
    assert_eq!(
        exchange(fixture.observe(), duplicate).await,
        Err(ApiError::Failed)
    );
    for packet in [
        removed(SA, b"\x04\x08local-ts\x05\x00\x0b10.0.0.0/24\x06"),
        removed(SA, b"\x04\x09remote-ts\x05\x00\x0b10.0.1.0/24\x06"),
        changed(SA, b"\x04\x08local-ts", b"\x05\x08local-ts"),
        changed(SA, b"\x04\x08local-ts", b"\x06\x08local-ts"),
        changed(SA, b"10.0.0.0/24", b"10.0.3.0/24"),
        changed(SA, b"local-ts\x05\x00\x0b10.0.0.0/24\x06", b"local-ts\x06"),
    ] {
        let invalid = async {
            let mut stream = fixture.configured().await;
            associations(&mut stream, Some(&packet)).await;
        };
        assert_eq!(
            exchange(fixture.observe(), invalid).await,
            Err(ApiError::Failed)
        );
    }
}

#[tokio::test]
async fn reauthentication_foreign_events_and_nonempty_completion_are_not_success() {
    let fixture = Fixture::new();
    for extra in [SA, CONFIG, b"\x01\x03\x07success\x00\x02no"] {
        let invalid = async {
            let mut stream = fixture.configured().await;
            start_associations(&mut stream).await;
            reply(&mut stream, SA).await;
            reply(&mut stream, extra).await;
        };
        assert_eq!(
            exchange(fixture.observe(), invalid).await,
            Err(ApiError::Failed)
        );
    }
}

#[tokio::test]
async fn replacing_configuration_or_revoking_the_mapping_invalidates_the_snapshot() {
    let fixture = Fixture::new();
    let new_config = changed(CONFIG, b"%any", b"host");
    let changed = fixture.serve(Some(SA), &new_config);
    assert_eq!(
        exchange(fixture.observe(), changed).await,
        Err(ApiError::Failed)
    );
    let revoked = async {
        let mut stream = fixture.configured().await;
        associations(&mut stream, Some(SA)).await;
        fixture.policy(json!([]));
        config_if_requested(&mut stream, CONFIG).await;
    };
    assert_eq!(
        exchange(fixture.observe(), revoked).await,
        Err(ApiError::AuthRequired)
    );
}

mod bus;
