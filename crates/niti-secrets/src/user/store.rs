//! Blocking libsecret adapter for the per-user worker, not the system daemon.
use crate::{Buffer, Failure, LIMIT};
use futures::{FutureExt, StreamExt};
use std::ffi::{c_char, c_int, c_void, CString};
use tokio::sync::oneshot;

unsafe extern "C" {
    fn niti_wifi_secret(
        profile: *const c_char,
        input: *const c_char,
        length: usize,
        output: *mut c_char,
        capacity: usize,
        authorize: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
        context: *mut c_void,
    ) -> c_int;
}

#[derive(Clone)]
pub struct WifiPsk(CString);

pub(super) struct Stage {
    store: WifiPsk,
    buffer: Box<Buffer>,
    size: usize,
    channel: super::UserChannel,
    verified: Option<super::network_manager::activation::Verified>,
}

impl Stage {
    pub(super) async fn invalidated(&mut self) {
        tokio::select! {
            _ = self.channel.changes.next() => (),
            _ = async {
                if let Some(verified) = &mut self.verified {
                    verified.invalidated().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => (),
        }
    }

    pub(super) fn live(&mut self) -> Result<(), Failure> {
        self.channel.pending.check_live()?;
        if self.invalidated().now_or_never().is_some() {
            return Err(Failure::AuthRequired);
        }
        Ok(())
    }

    pub(super) async fn verify(&mut self) -> Result<(), Failure> {
        self.live()?;
        let channel = &mut self.channel;
        super::UserChannel::revalidate(&channel.connection, &channel.sender, channel.uid, &channel.session).await?;
        if let Some(receipt) = &mut self.verified {
            receipt.recheck().await?;
        }
        self.live()
    }

    pub(super) async fn persist(mut self, deadline_ms: Option<u64>) -> Result<(), Failure> {
        self.live()?;
        let handle = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || {
            let Stage { store, buffer, size, mut channel, mut verified } = self;
            let mut check = || {
                channel.pending.check_live()?;
                handle.block_on(async {
                    tokio::select! {
                        biased;
                        _ = &mut channel.pending.cancelled => Err(Failure::Cancelled),
                        _ = channel.changes.next() => Err(Failure::AuthRequired),
                        _ = channel.pending.authorization.changed() => Err(Failure::AuthRequired),
                        _ = tokio::time::sleep_until(channel.pending.deadline) => Err(Failure::ServiceUnavailable),
                        result = async {
                            super::UserChannel::revalidate(&channel.connection, &channel.sender,
                                channel.uid, &channel.session).await?;
                            if let Some(receipt) = &mut verified {
                                receipt.recheck().await?;
                            }
                            Ok(())
                        } => result,
                    }
                })?;
                if channel.changes.next().now_or_never().is_some() {
                    return Err(Failure::AuthRequired);
                }
                if let Some(deadline) = deadline_ms {
                    if super::client::monotonic()? >= std::time::Duration::from_millis(deadline) {
                        return Err(Failure::ServiceUnavailable);
                    }
                }
                channel.pending.check_live()
            };
            check()?;
            store.save(&buffer.0[..size], check)?;
            if channel.changes.next().now_or_never().is_some()
                || verified.as_mut().is_some_and(|v| v.invalidated().now_or_never().is_some()) {
                return Err(Failure::ServiceUnavailable);
            }
            channel.pending.check_live()
        }).await.map_err(|_| Failure::ServiceUnavailable)?
    }
}

pub(super) fn checked_text(value: &[u8]) -> Result<&str, Failure> {
    if !(1..=LIMIT).contains(&value.len())
        || value.iter().any(|byte| matches!(byte, b'\0' | b'\r' | b'\n'))
    {
        return Err(Failure::InvalidArg);
    }
    std::str::from_utf8(value).map_err(|_| Failure::InvalidArg)
}

pub(super) fn checked_psk(value: &[u8]) -> Result<&str, Failure> {
    let psk = checked_text(value)?;
    if psk.chars().any(char::is_control)
        || (!(8..=63).contains(&value.len())
            && !(value.len() == 64 && psk.bytes().all(|b| b.is_ascii_hexdigit())))
    {
        return Err(Failure::InvalidArg);
    }
    Ok(psk)
}

/// Exactly one NUL byte requests the saved PSK; empty input is never a lookup.
pub(super) fn saved_request(value: &[u8]) -> bool {
    value == [0]
}

impl WifiPsk {
    pub fn new(ssid: &str) -> Result<Self, Failure> {
        if ssid.is_empty() {
            return Err(Failure::InvalidArg);
        }
        CString::new(format!("wifi:{ssid}")).map(Self).map_err(|_| Failure::InvalidArg)
    }

    /// The provider reports confirmed connectivity, not merely association or launch.
    pub async fn connect(
        self,
        channel: super::UserChannel,
        start: impl FnOnce(&[u8]) -> Result<oneshot::Receiver<Result<(), Failure>>, Failure>,
    ) -> Result<(), Failure> {
        self.stage_checked(channel, None, |value| {
            let result = start(value.as_bytes())?;
            Ok(async move {
                result.await.map_err(|_| Failure::ServiceUnavailable)??;
                Ok(None)
            })
        }).await?.persist(None).await
    }

    pub(super) async fn stage_checked<F>(
        self,
        mut channel: super::UserChannel,
        prepared: Option<(Box<Buffer>, usize)>,
        start: impl FnOnce(&str) -> Result<F, Failure>,
    ) -> Result<Stage, Failure>
    where
        F: std::future::Future<Output = Result<Option<super::network_manager::activation::Verified>, Failure>>,
    {
        let (buffer, size) = match prepared {
            Some(value) => {
                tokio::select! {
                    biased;
                    _ = &mut channel.pending.cancelled => return Err(Failure::Cancelled),
                    _ = channel.changes.next() => return Err(Failure::AuthRequired),
                    _ = channel.pending.authorization.changed() => return Err(Failure::AuthRequired),
                    _ = tokio::time::sleep_until(channel.pending.deadline) => return Err(Failure::ServiceUnavailable),
                    result = super::UserChannel::revalidate(
                        &channel.connection, &channel.sender, channel.uid, &channel.session,
                    ) => result?,
                }
                channel.pending.check_live()?;
                if channel.changes.next().now_or_never().is_some() {
                    return Err(Failure::AuthRequired);
                }
                value
            }
            None => channel.read().await?,
        };
        let confirmation = start(checked_text(&buffer.0[..size])?)?;
        let verified = tokio::select! {
            biased;
            _ = &mut channel.pending.cancelled => return Err(Failure::Cancelled),
            _ = channel.changes.next() => return Err(Failure::AuthRequired),
            _ = channel.pending.authorization.changed() => return Err(Failure::AuthRequired),
            _ = tokio::time::sleep_until(channel.pending.deadline) => return Err(Failure::ServiceUnavailable),
            result = confirmation => result?,
        };
        let mut stage = Stage { store: self, buffer, size, channel, verified };
        stage.live()?;
        Ok(stage)
    }

    fn save(&self, value: &[u8], mut check: impl FnMut() -> Result<(), Failure>) -> Result<(), Failure> {
        unsafe extern "C" fn authorize(context: *mut c_void) -> c_int {
            // libsecret setup and search can block. Authorize at the actual replace boundary.
            let callback = unsafe { &mut *context.cast::<&mut dyn FnMut() -> bool>() };
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(callback)).unwrap_or(false) as c_int
        }
        let mut failure = None;
        let mut gate: &mut dyn FnMut() -> bool = &mut || {
            failure = check().err();
            failure.is_none()
        };
        let result = unsafe {
            niti_wifi_secret(self.0.as_ptr(), value.as_ptr().cast(), value.len(), std::ptr::null_mut(), 0,
                Some(authorize), std::ptr::from_mut(&mut gate).cast())
        };
        if result != 0 {
            return Err(failure.unwrap_or(Failure::ServiceUnavailable));
        }
        Ok(())
    }

    pub(super) fn load(&self) -> Result<(Box<Buffer>, usize), Failure> {
        let mut buffer = Box::new(Buffer([0; LIMIT + 1]));
        // A null input selects read; the adapter checks capacity before copying.
        let size = unsafe {
            niti_wifi_secret(self.0.as_ptr(), std::ptr::null(), 0, buffer.0.as_mut_ptr().cast(), LIMIT,
                None, std::ptr::null_mut())
        };
        if size <= 0 || (size as usize) > LIMIT || checked_psk(&buffer.0[..size as usize]).is_err() {
            return Err(Failure::ServiceUnavailable);
        }
        Ok((buffer, size as usize))
    }

    pub(super) async fn load_saved<I>(
        &self,
        channel: &mut super::UserChannel,
        changes: &mut I,
    ) -> Result<(Box<Buffer>, usize), Failure>
    where
        I: futures::Stream<Item = ()> + Unpin,
    {
        super::UserChannel::revalidate(
            &channel.connection, &channel.sender, channel.uid, &channel.session,
        ).await?;
        channel.pending.check_live()?;
        if changes.next().now_or_never().is_some()
            || channel.changes.next().now_or_never().is_some()
        {
            return Err(Failure::AuthRequired);
        }
        let task = self.clone();
        let loaded = tokio::select! {
            biased;
            _ = &mut channel.pending.cancelled => return Err(Failure::Cancelled),
            _ = channel.changes.next() => return Err(Failure::AuthRequired),
            _ = channel.pending.authorization.changed() => return Err(Failure::AuthRequired),
            _ = changes.next() => return Err(Failure::AuthRequired),
            _ = tokio::time::sleep_until(channel.pending.deadline) => return Err(Failure::ServiceUnavailable),
            result = tokio::task::spawn_blocking(move || task.load()) => {
                result.map_err(|_| Failure::ServiceUnavailable)?
            },
        };
        let (buffer, size) = loaded?;
        checked_psk(&buffer.0[..size])?;
        super::UserChannel::revalidate(
            &channel.connection, &channel.sender, channel.uid, &channel.session,
        ).await?;
        channel.pending.check_live()?;
        if changes.next().now_or_never().is_some()
            || channel.changes.next().now_or_never().is_some()
        {
            return Err(Failure::AuthRequired);
        }
        Ok((buffer, size))
    }

    pub fn apply(&self, provider: impl FnOnce(&[u8]) -> Result<(), Failure>) -> Result<(), Failure> {
        let (buffer, size) = self.load()?;
        provider(&buffer.0[..size])
    }
}

#[cfg(test)]
mod tests {
    use super::{checked_psk, saved_request};
    use crate::Failure;

    #[test]
    fn saved_request_is_exactly_one_nul_and_empty_is_never_a_lookup() {
        assert!(saved_request(b"\0"));
        assert!(!saved_request(b""));
        assert!(!saved_request(b"\0\0"));
        assert!(!saved_request(b"x\0"));
        assert!(!saved_request(b"synthetic-psk"));
        assert_eq!(checked_psk(b""), Err(Failure::InvalidArg));
        assert_eq!(checked_psk(b"\n"), Err(Failure::InvalidArg));
        assert_eq!(checked_psk(b"\0"), Err(Failure::InvalidArg));
        assert_eq!(checked_psk(b"short"), Err(Failure::InvalidArg));
        assert_eq!(checked_psk(b"synthetic-psk"), Ok("synthetic-psk"));
    }
}
