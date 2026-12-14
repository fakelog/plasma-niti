use niti_core::CredentialId;
use niti_daemon::sfera::{sign, Scheme};
use std::{env, os::unix::fs::FileTypeExt, path::PathBuf};
use zbus::connection::Builder;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let root = PathBuf::from(env::var_os("SFERA_MACHINE_TEST_DIR").unwrap());
    assert!(root.starts_with("/tmp") && root.canonicalize().unwrap() == root);
    let socket = root.join("bus");
    assert!(socket.symlink_metadata().unwrap().file_type().is_socket());
    let address = format!("unix:path={}", socket.display());
    assert_eq!(env::var("DBUS_SYSTEM_BUS_ADDRESS").unwrap(), address);
    let conn = Builder::address(address.as_str()).name(niti_daemon::WELL_KNOWN_NAME)
        .build().await.unwrap();
    let id = CredentialId::new(env::args().nth(1).unwrap()).unwrap();
    let scheme = match env::args().nth(2).as_deref() {
        Some("rsa") => Scheme::RsaPkcs1Sha256,
        Some("ec") => Scheme::EcdsaSha256,
        _ => panic!("expected rsa or ec"),
    };
    sign(&conn, &id, scheme, b"joint machine authentication fixture")
        .await.expect("verified machine signature");
}
