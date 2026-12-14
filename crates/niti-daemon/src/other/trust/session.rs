use futures::{FutureExt, StreamExt};
use rustix::event::{poll, PollFd, PollFlags, Timespec};
use zbus::{fdo::DBusProxy, names::{BusName, UniqueName}, Connection, OwnedObjectPath, Proxy};

const LOGIN: &str = "org.freedesktop.login1";

pub(super) fn live(process: &impl std::os::fd::AsFd) -> Result<(), ()> {
    let mut fds = [PollFd::new(process, PollFlags::IN)];
    match poll(&mut fds, Some(&Timespec::default())) {
        Ok(0) => Ok(()),
        _ => Err(()),
    }
}

pub(super) async fn launcher(
    connection: &Connection,
    sender: &str,
    uid: u32,
) -> Option<Proxy<'static>> {
    let bus = DBusProxy::new(connection).await.ok()?;
    let name = format!("org.niti.TrustLauncher1.u{uid}");
    let mut changes = bus.receive_name_owner_changed_with_args(&[(0, name.as_str())]).await.ok()?;
    let service = BusName::try_from(name.as_str()).ok()?;
    let owner = bus.get_name_owner(service.clone()).await.ok()?;
    if bus.get_connection_unix_user(owner.clone().into()).await.ok()? != uid {
        return None;
    }
    let proxy = Proxy::new_owned(connection.clone(), owner.clone(), "/org/niti/TrustLauncher1",
        "org.niti.TrustLauncher1").await.ok()?;
    if !proxy.call::<_, _, bool>("Ready", &()).await.ok()? {
        return None;
    }
    verify(connection, sender, owner.as_str(), uid, None).await.ok()?;
    if bus.get_name_owner(service).await.ok()? != owner || changes.next().now_or_never().is_some() {
        return None;
    }
    Some(proxy)
}

pub(super) async fn verify(
    connection: &Connection,
    sender: &str,
    executor: &str,
    initiator_uid: u32,
    launch_pid: Option<u32>,
) -> Result<(), ()> {
    let bus = DBusProxy::new(connection).await.map_err(|_| ())?;
    let mut changes = bus.receive_name_owner_changed_with_args(&[(0, LOGIN)]).await.map_err(|_| ())?;
    let login = BusName::try_from(LOGIN).map_err(|_| ())?;
    let owner = bus.get_name_owner(login.clone()).await.map_err(|_| ())?;
    let manager = Proxy::new(connection, owner.as_str(), "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager").await.map_err(|_| ())?;
    let mut credentials = Vec::new();
    let mut session = None;
    for name in [sender, executor] {
        let unique = UniqueName::try_from(name).map_err(|_| ())?;
        let creds = bus.get_connection_credentials(unique.into()).await.map_err(|_| ())?;
        if (name == sender || launch_pid.is_none()) && creds.unix_user_id() != Some(initiator_uid) {
            return Err(());
        }
        let pid = creds.process_id().filter(|pid| *pid != 0).ok_or(())?;
        if name == executor && launch_pid.is_some_and(|expected| pid != expected) {
            return Err(());
        }
        let path: OwnedObjectPath = manager.call("GetSessionByPID", &(pid,)).await.map_err(|_| ())?;
        if session.as_ref().is_some_and(|expected| expected != &path) {
            return Err(());
        }
        session = Some(path);
        credentials.push(creds);
    }
    let properties = Proxy::new(connection, owner.as_str(), session.ok_or(())?,
        "org.freedesktop.DBus.Properties").await.map_err(|_| ())?;
    let mut snapshot: crate::api::Dictionary = properties
        .call("GetAll", &("org.freedesktop.login1.Session",)).await.map_err(|_| ())?;
    let (uid, _): (u32, OwnedObjectPath) = snapshot.remove("User").ok_or(())?.try_into().map_err(|_| ())?;
    if uid != initiator_uid || bool::try_from(snapshot.remove("Remote").ok_or(())?).map_err(|_| ())?
        || !bool::try_from(snapshot.remove("Active").ok_or(())?).map_err(|_| ())?
        || bus.get_name_owner(login).await.map_err(|_| ())? != owner
    {
        return Err(());
    }
    // One bus snapshot for both unique names also orders prior login1 ownership signals.
    let names = bus.list_names().await.map_err(|_| ())?;
    if ![sender, executor].iter().all(|name| names.iter().any(|live| live.as_str() == *name))
        || changes.next().now_or_never().is_some()
    {
        return Err(());
    }
    // A dead pidfd invalidates the numeric PID used by login1, even after PID reuse.
    for creds in credentials {
        live(creds.process_fd().ok_or(())?)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::process::{pidfd_open, Pid, PidfdFlags};
    use std::process::{Command, Stdio};

    #[test]
    fn terminated_process_cannot_authorize_its_numeric_pid() {
        let mut child = Command::new("/usr/bin/cat").env_clear().stdin(Stdio::piped()).spawn().unwrap();
        let fd = pidfd_open(Pid::from_raw(child.id() as i32).unwrap(), PidfdFlags::empty()).unwrap();
        assert_eq!(live(&fd), Ok(()));
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
        assert_eq!(live(&fd), Err(()));
    }
}
