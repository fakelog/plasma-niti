//! Daemon-side client for the per-user session Wi-Fi broker (MED-127/130).
//!
//! The system daemon (UID `niti`, owner of `org.niti.v1`) reaches the per-user
//! process that owns the well-known name `org.niti.UserSecret1.u<uid>` on the
//! same bus. The client resolves that name to its unique owner, verifies the
//! owner's UID and the daemon's own sender identity, targets the resolved
//! unique name only (never the spoofable well-known name) and watches for
//! owner loss. It exposes the `org.niti.UserWifi1` `Prepare`/`AwaitInput`/`Run`/`Save`,
//! `Discard`/`RevokeInput`/`Cancel` methods and the `org.niti.UserSecret1.Open` call, returning the write end
//! of the channel together with the operation deadline for the daemon's
//! `Secret.AuthorizeSecret` path. The daemon never reads the returned
//! descriptor; it forwards it to the initiator.

use crate::Failure;
use futures::{FutureExt, Stream, StreamExt};
use std::fmt;
use std::pin::Pin;
use std::sync::Mutex;
use std::time::Instant;
use zbus::{fdo::DBusProxy, names::OwnedUniqueName, Connection, OwnedFd, OwnedObjectPath, Proxy};

/// Well-known name prefix of the per-user session broker.
pub const WELL_KNOWN_PREFIX: &str = "org.niti.UserSecret1";
/// The daemon's own well-known name.
pub const DAEMON: &str = "org.niti.v1";

/// `org.niti.UserWifi1` object path and interface.
pub const WIFI_PATH: &str = "/org/niti/UserWifi1";
pub const WIFI_INTERFACE: &str = "org.niti.UserWifi1";

/// `org.niti.UserSecret1` object path and interface.
pub const SECRET_PATH: &str = "/org/niti/UserSecret1";
pub const SECRET_INTERFACE: &str = "org.niti.UserSecret1";

/// The write end of the user secret channel forwarded to the initiator.
///
/// The daemon writes the secret and forwards the descriptor without reading
/// it. The descriptor is valid only until `deadline`; after that the broker
/// rejects the channel and the write end breaks.
#[derive(Debug, PartialEq)]
pub struct SecretFd {
    /// The write end of the broker's channel. Never read by the daemon.
    pub fd: OwnedFd,
    /// Operation deadline: `Instant::now()` + the `ttl_ms` passed to `prepare`.
    /// The daemon's `Secret.AuthorizeSecret` path must forward the descriptor
    /// before this instant.
    pub deadline: Instant,
}

impl SecretFd {
    pub fn deadline(&self) -> Instant {
        self.deadline
    }
}

pub fn well_known(uid: u32) -> String {
    format!("{WELL_KNOWN_PREFIX}.u{uid}")
}

/// Absolute CLOCK_MONOTONIC milliseconds carried as the wire `Prepare` deadline.
pub fn monotonic_ms() -> Result<u64, Failure> {
    let ts = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    let secs = u64::try_from(ts.tv_sec).map_err(|_| Failure::ServiceUnavailable)?;
    let nanos = u64::try_from(ts.tv_nsec).map_err(|_| Failure::ServiceUnavailable)?;
    Ok(secs * 1000 + nanos / 1_000_000)
}

/// Absolute CLOCK_MONOTONIC as a `Duration`, for broker-side deadline math.
pub fn monotonic() -> Result<std::time::Duration, Failure> {
    let ts = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    let secs = u64::try_from(ts.tv_sec).map_err(|_| Failure::ServiceUnavailable)?;
    let nanos = u64::try_from(ts.tv_nsec).map_err(|_| Failure::ServiceUnavailable)?;
    Ok(std::time::Duration::from_secs(secs) + std::time::Duration::from_nanos(nanos))
}

fn unavailable(_: zbus::Error) -> Failure {
    Failure::ServiceUnavailable
}

fn fdo_failure(err: zbus::fdo::Error) -> Failure {
    match err {
        zbus::fdo::Error::NameHasNoOwner(_)
        | zbus::fdo::Error::AccessDenied(_)
        | zbus::fdo::Error::AuthFailed(_) => Failure::AuthRequired,
        _ => Failure::ServiceUnavailable,
    }
}

type Watch = std::sync::Mutex<Pin<Box<dyn Stream<Item = ()> + Send>>>;

/// Latch the first ownership change, including release and reacquisition
/// by the same unique connection. An ended watch also fails closed.
fn check_generation(changes: &Watch) -> Result<(), Failure> {
    let mut changes = changes.lock().unwrap_or_else(|e| e.into_inner());
    if changes.next().now_or_never().is_some() {
        *changes = Box::pin(futures::stream::empty());
        return Err(Failure::AuthRequired);
    }
    Ok(())
}

/// Maps the broker's typed D-Bus errors onto the crate's `Failure` space.
pub fn map_error(err: zbus::Error) -> Failure {
    match err {
        zbus::Error::MethodError(name, _, _)
            if name.as_str() == "org.niti.UserWifi1.Error.Denied"
                || name.as_str() == "org.niti.UserSecret1.Error.Denied" =>
        {
            Failure::AuthRequired
        }
        zbus::Error::MethodError(name, _, _)
            if name.as_str() == "org.niti.UserWifi1.Error.Busy" =>
        {
            Failure::ServiceUnavailable
        }
        zbus::Error::MethodError(name, _, _)
            if name.as_str() == "org.niti.UserWifi1.Error.Cancelled" =>
        {
            Failure::Cancelled
        }
        zbus::Error::MethodError(name, _, _)
            if name.as_str() == "org.niti.UserWifi1.Error.InvalidArg" =>
        {
            Failure::InvalidArg
        }
        zbus::Error::MethodError(name, _, _)
            if name.as_str() == "org.niti.UserWifi1.Error.Unavailable"
                || name.as_str() == "org.niti.UserSecret1.Error.Unavailable" =>
        {
            Failure::ServiceUnavailable
        }
        zbus::Error::MethodError(_, _, _) | _ => Failure::ServiceUnavailable,
    }
}

/// A bound session broker client.
///
/// Constructed by [`SessionBroker::bind`], which resolves the well-known name
/// `org.niti.UserSecret1.u<uid>` to its unique owner and verifies the owner's
/// UID and the daemon's sender identity. All methods target the resolved
/// unique name and refuse to call after the owner is lost.
pub struct SessionBroker {
    bus: Connection,
    uid: u32,
    owner: OwnedUniqueName,
    changes: Watch,
    deadline: Mutex<Option<Instant>>,
}

impl fmt::Debug for SessionBroker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionBroker")
            .field("uid", &self.uid)
            .field("owner", &self.owner)
            .field(
                "deadline",
                &self.deadline.lock().unwrap_or_else(|e| e.into_inner()),
            )
            .finish_non_exhaustive()
    }
}

impl PartialEq for SessionBroker {
    fn eq(&self, other: &Self) -> bool {
        self.uid == other.uid && self.owner == other.owner
    }
}

impl SessionBroker {
    /// Resolve `org.niti.UserSecret1.u<uid>` on `bus` and verify its owner.
    ///
    /// `bus` must be the daemon's connection: it has to own `org.niti.v1` and
    /// run with `daemon_uid`. The resolved name owner must run with `uid`.
    /// Returns a client bound to the owner's unique name; the binding fails
    /// with [`Failure::AuthRequired`] when the name has no owner, the owner's
    /// UID does not match, the daemon does not own `org.niti.v1` or runs as a
    /// different UID.
    pub async fn bind(bus: &Connection, daemon_uid: u32, uid: u32) -> Result<Self, Failure> {
        let bus = bus.clone();
        let unique = bus.unique_name().ok_or(Failure::AuthRequired)?;
        let dbus = DBusProxy::new(&bus).await.map_err(unavailable)?;
        let name = well_known(uid);
        let broker_changes = dbus.receive_name_owner_changed_with_args(&[(0, name.as_str())])
            .await.map_err(unavailable)?;
        let daemon_changes = dbus.receive_name_owner_changed_with_args(&[(0, DAEMON)])
            .await.map_err(unavailable)?;
        let changes: Watch = Mutex::new(Box::pin(futures::stream::select(
            broker_changes.map(|_| ()), daemon_changes.map(|_| ()),
        )));
        let daemon_owner: OwnedUniqueName = dbus
            .get_name_owner(DAEMON.try_into().unwrap())
            .await
            .map_err(fdo_failure)?;
        if daemon_owner.as_str() != unique.as_str() {
            return Err(Failure::AuthRequired);
        }
        let self_uid: u32 = dbus
            .get_connection_unix_user(unique.clone().into())
            .await
            .map_err(fdo_failure)?;
        if self_uid != daemon_uid {
            return Err(Failure::AuthRequired);
        }
        let owner: OwnedUniqueName = dbus
            .get_name_owner(name.as_str().try_into().unwrap())
            .await
            .map_err(fdo_failure)?;
        let owner_uid: u32 = dbus
            .get_connection_unix_user(owner.clone().into())
            .await
            .map_err(fdo_failure)?;
        if owner_uid != uid {
            return Err(Failure::AuthRequired);
        }
        check_generation(&changes)?;
        Ok(Self {
            bus,
            uid,
            owner,
            changes,
            deadline: Mutex::new(None),
        })
    }

    /// The resolved unique owner name targeted by every call.
    pub fn owner(&self) -> &str {
        self.owner.as_str()
    }

    /// Watch both well-known names while the daemon queues the Connected commit.
    pub async fn invalidated(&self) {
        std::future::poll_fn(|cx| {
            let mut stream = self.changes.lock().unwrap_or_else(|e| e.into_inner());
            stream.as_mut().poll_next(cx).map(|_| {
                *stream = Box::pin(futures::stream::empty());
            })
        }).await
    }

    /// Fail the call when the well-known name's owner was lost or replaced.
    pub async fn check_owner(&self) -> Result<(), Failure> {
        check_generation(&self.changes)?;
        let dbus = DBusProxy::new(&self.bus).await.map_err(unavailable)?;
        let current: OwnedUniqueName = dbus
            .get_name_owner(well_known(self.uid).as_str().try_into().unwrap())
            .await
            .map_err(fdo_failure)?;
        if current.as_str() != self.owner.as_str() {
            return Err(Failure::AuthRequired);
        }
        check_generation(&self.changes)
    }

    async fn wifi(&self) -> zbus::Result<Proxy<'_>> {
        Proxy::new(&self.bus, self.owner.as_str(), WIFI_PATH, WIFI_INTERFACE).await
    }

    async fn secret(&self) -> zbus::Result<Proxy<'_>> {
        Proxy::new(
            &self.bus,
            self.owner.as_str(),
            SECRET_PATH,
            SECRET_INTERFACE,
        )
        .await
    }

    /// `org.niti.UserWifi1.Prepare`: publish the daemon's policy decision for
    /// an existing profile. The returned slot and the client-side deadline
    /// (the caller's own `deadline`, never extended) feed the later
    /// `await_input`/`open`/`run` calls. Only one operation is admitted at a time; a second
    /// concurrent `prepare` reports [`Failure::ServiceUnavailable`].
    ///
    /// `deadline` is the daemon-sided monotonic deadline. The wire carries
    /// CLOCK_MONOTONIC milliseconds sampled once from the destination clock so
    /// scheduling delay can only shorten the lease; the broker treats the
    /// value as its own monotonic expiry. The client-side deadline kept for
    /// `open` is the caller's `deadline` itself: no second clock sample and no
    /// transport delay can extend it past what the daemon requested.
    pub async fn prepare(
        &self,
        operation_id: &str,
        initiator: &str,
        uuid: &str,
        ssid: &str,
        device: OwnedObjectPath,
        nm_owner: &str,
        profile: OwnedObjectPath,
        interface: &str,
        deadline: tokio::time::Instant,
    ) -> Result<u64, Failure> {
        if operation_id.is_empty()
            || initiator.is_empty()
            || uuid.is_empty()
            || ssid.is_empty()
            || ssid.len() > 32
            || ssid.contains('\0')
            || device.as_str() == "/"
            || zbus::names::UniqueName::try_from(nm_owner).is_err()
            || profile.as_str() == "/"
            || !super::network_manager::valid_interface(interface)
        {
            return Err(Failure::InvalidArg);
        }
        // The initiator must be a live unique name owned by the session UID.
        // A well-known name is rejected here, before any broker call: the
        // contract admits only a unique name (§6.1).
        let unique =
            zbus::names::UniqueName::try_from(initiator).map_err(|_| Failure::InvalidArg)?;
        self.check_owner().await?;
        let dbus = DBusProxy::new(&self.bus).await.map_err(unavailable)?;
        let initiator_uid: u32 = dbus
            .get_connection_unix_user(unique.into())
            .await
            .map_err(fdo_failure)?;
        if initiator_uid != self.uid {
            return Err(Failure::AuthRequired);
        }
        // Sample the destination clock once (single CLOCK_MONOTONIC read) so
        // scheduling delay can only shorten the wire lease.
        let clock_ms = monotonic_ms()?;
        let remaining = deadline.checked_duration_since(tokio::time::Instant::now())
            .filter(|d| !d.is_zero()).ok_or(Failure::ServiceUnavailable)?;
        let remaining_ms = u64::try_from(remaining.as_millis()).ok().ok_or(Failure::InvalidArg)?;
        let deadline_ms = clock_ms.checked_add(remaining_ms).ok_or(Failure::InvalidArg)?;
        let slot: u64 = self
            .wifi()
            .await
            .map_err(map_error)?
            .call(
                "Prepare",
                &(operation_id, initiator, uuid, ssid, device, nm_owner, profile, interface, deadline_ms),
            )
            .await
            .map_err(map_error)?;
        // Keep the daemon's own deadline for `open`: a second sample or the
        // broker round trip could only move it later than the expiry the
        // broker actually honors, so the caller's bound is stored verbatim.
        *self.deadline.lock().unwrap_or_else(|e| e.into_inner()) = Some(deadline.into_std());
        Ok(slot)
    }

    /// `org.niti.UserWifi1.AwaitInput`: MED-130 two-phase barrier.
    ///
    /// The authenticated daemon starts the broker's input wait without allowing
    /// activation and blocks until the broker confirms the post-EOF validation
    /// and one-shot agent registration (no value transfer). Early validation
    /// errors are propagated accurately. Revocation, the original deadline and
    /// the owner checks apply to the barrier; the worker's own selects enforce
    /// them. `run` after `await_input` only releases the prepared activation —
    /// no premature or repeated run. A repeated `await_input` (or one after
    /// `run`) is refused.
    pub async fn await_input(&self, slot: u64, operation_id: &str) -> Result<(), Failure> {
        self.check_owner().await?;
        let wifi = self.wifi().await.map_err(map_error)?;
        wifi.call("AwaitInput", &(slot, operation_id)).await.map_err(map_error)
    }

    /// `org.niti.UserWifi1.Run`: start waiting for `Open` and apply the
    /// operation once. Ordering of `open` and `run` is free in the one-phase
    /// path (the broker's deadline covers both); after `await_input` this only
    /// releases the resume barrier. The returned receipt is the broker's `Run`
    /// reply: an active-connection object path on success, or a `Failure`
    /// mapped through `map_error`.
    pub async fn run(&self, slot: u64, operation_id: &str) -> Result<zbus::OwnedObjectPath, Failure> {
        self.prepare_run(slot, operation_id).await?.await
    }

    /// Complete local preflight; polling the returned future may send `Run`.
    pub async fn prepare_run<'a>(
        &'a self,
        slot: u64,
        operation_id: &'a str,
    ) -> Result<impl std::future::Future<Output = Result<zbus::OwnedObjectPath, Failure>> + 'a, Failure> {
        self.check_owner().await?;
        let wifi = self.wifi().await.map_err(map_error)?;
        Ok(async move {
            let receipt: zbus::OwnedObjectPath = wifi
                .call("Run", &(slot, operation_id))
                .await
                .map_err(map_error)?;
            if receipt.as_str() == "/" {
                return Err(Failure::ServiceUnavailable);
            }
            Ok(receipt)
        })
    }

    /// `org.niti.UserWifi1.Cancel`: revoke an unfinished admission. A later
    /// call with the same slot and operation id is denied.
    pub async fn cancel(&self, slot: u64, operation_id: &str) -> Result<(), Failure> {
        self.check_owner().await?;
        let wifi = self.wifi().await.map_err(map_error)?;
        wifi.call("Cancel", &(slot, operation_id))
            .await
            .map_err(map_error)
    }

    /// `org.niti.UserWifi1.RevokeInput`: physically close outstanding secret
    /// input for `slot`/`operation_id`, independently of the provider drain.
    /// Same unique-owner/identity semantics as [`Self::cancel`]; a separate
    /// `Cancel` remains necessary and unchanged.
    pub async fn revoke_input(&self, slot: u64, operation_id: &str) -> Result<(), Failure> {
        self.check_owner().await?;
        let wifi = self.wifi().await.map_err(map_error)?;
        wifi.call("RevokeInput", &(slot, operation_id))
            .await
            .map_err(map_error)
    }

    /// Release the stage after Connected without authorizing persistence.
    pub async fn discard(&self, slot: u64, id: &str, receipt: &OwnedObjectPath) -> Result<(), Failure> {
        self.check_owner().await?;
        self.wifi().await.map_err(map_error)?
            .call("Discard", &(slot, id, receipt)).await.map_err(map_error)
    }

    /// Only the daemon that committed Connected may consume this exact receipt.
    pub async fn save(&self, slot: u64, operation_id: &str, receipt: &OwnedObjectPath) -> Result<(), Failure> {
        self.check_owner().await?;
        let wifi = self.wifi().await.map_err(map_error)?;
        // Even after expiry the broker must consume the terminal decision for this receipt.
        wifi.call::<_, _, ()>("Save", &(slot, operation_id, receipt)).await.map_err(map_error)
    }


    /// `org.niti.UserSecret1.Open`: take the write end of the channel for
    /// `slot`/`operation_id`. The daemon writes the secret and forwards the
    /// descriptor to the initiator; it never reads it. The returned deadline is
    /// the `prepare` ttl; the broker stops honoring the channel after it.
    pub async fn open(&self, slot: u64, operation_id: &str) -> Result<SecretFd, Failure> {
        self.check_owner().await?;
        let deadline = *self.deadline.lock().unwrap_or_else(|e| e.into_inner());
        let deadline = deadline.ok_or(Failure::AuthRequired)?;
        let fd: OwnedFd = self
            .secret()
            .await
            .map_err(map_error)?
            .call("Open", &(slot, operation_id))
            .await
            .map_err(map_error)?;
        Ok(SecretFd { fd, deadline })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn well_known_names_the_session_broker_for_the_uid() {
        assert_eq!(well_known(1000), "org.niti.UserSecret1.u1000");
    }
}
