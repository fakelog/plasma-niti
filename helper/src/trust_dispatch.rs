use niti_helper::{
    errors::Error,
    managed_trust::{dispatch::{execute, read_helper_input}, open_system_writer},
};
use nix::unistd::{geteuid, getuid, User};

pub(super) fn initialize() -> Result<(), Error> {
    if std::env::args_os().len() != 2 || std::env::var_os("PKEXEC_UID").is_some()
        || !getuid().is_root() || !geteuid().is_root()
    {
        return Err(Error::Failed);
    }
    niti_helper::managed_trust::initialize_system_journal()
}

fn initiator(raw: &str) -> Result<u32, Error> {
    let uid = raw.parse::<u32>().map_err(|_| Error::Failed)?;
    if uid == 0 || uid == u32::MAX || uid.to_string() != raw {
        return Err(Error::Failed);
    }
    Ok(uid)
}

pub(super) fn run(raw: &str) -> Result<(), Error> {
    let launch = read_helper_input(raw.as_bytes())?;
    if !geteuid().is_root() || !getuid().is_root() {
        return Err(Error::Failed);
    }
    let uid = initiator(&std::env::var("PKEXEC_UID").map_err(|_| Error::Failed)?)?;
    let daemon = User::from_name("niti")
        .map_err(|_| Error::ServiceUnavailable)?
        .filter(|user| !user.uid.is_root())
        .ok_or(Error::ServiceUnavailable)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all().build().map_err(|_| Error::ServiceUnavailable)?;
    runtime.block_on(async {
        let connection = zbus::connection::Builder::address("unix:path=/run/dbus/system_bus_socket")
            .build().await.map_err(|_| Error::ServiceUnavailable)?;
        execute(&connection, daemon.uid.as_raw(), uid, &launch, open_system_writer).await
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elevation_requires_a_canonical_non_root_initiator() {
        assert_eq!(initiator("1000"), Ok(1000));
        for value in ["", "0", "+1000", "01000", "1000\n", "-1", "4294967295", "4294967296"] {
            assert_eq!(initiator(value), Err(Error::Failed));
        }
    }
}
