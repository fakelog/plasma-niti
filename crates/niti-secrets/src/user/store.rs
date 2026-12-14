//! Blocking libsecret adapter for the per-user worker, not the system daemon.
use crate::{Buffer, Failure, LIMIT};
use futures::{FutureExt, StreamExt};
use std::ffi::{c_char, c_int, CString};
use tokio::sync::oneshot;

unsafe extern "C" {
    fn niti_wifi_secret(
        profile: *const c_char,
        input: *const c_char,
        length: usize,
        output: *mut c_char,
        capacity: usize,
    ) -> c_int;
}

pub struct WifiPsk(CString);

fn valid(value: &[u8]) -> bool {
    (1..=LIMIT).contains(&value.len())
        && std::str::from_utf8(value).is_ok()
        && !value.iter().any(|byte| matches!(byte, b'\0' | b'\r' | b'\n'))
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
        self.connect_checked(channel, |value| {
            let result = start(value)?;
            Ok(async move {
                result.await.map_err(|_| Failure::ServiceUnavailable)??;
                Ok(None)
            })
        }).await
    }

    pub(super) async fn connect_checked<F>(
        self,
        mut channel: super::UserChannel,
        start: impl FnOnce(&[u8]) -> Result<F, Failure>,
    ) -> Result<(), Failure>
    where
        F: std::future::Future<Output = Result<Option<super::network_manager::activation::Verified>, Failure>>,
    {
        let (buffer, size) = channel.read().await?;
        if !valid(&buffer.0[..size]) {
            return Err(Failure::InvalidArg);
        }
        let confirmation = start(&buffer.0[..size])?;
        let worker = tokio::runtime::Handle::current();
        let (ready, waiting) = oneshot::channel();
        let (send, receive) = oneshot::channel::<(super::UserChannel, futures::stream::BoxStream<'static, ()>)>();
        let save = async {
            let verified = confirmation.await?;
            // Reserve a worker before the final authorization check, not after it.
            let task = worker.spawn_blocking(move || {
                ready.send(()).map_err(|_| Failure::Cancelled)?;
                let (mut channel, mut changes) = receive.blocking_recv().map_err(|_| Failure::Cancelled)?;
                channel.pending.check_live()?;
                if channel.changes.next().now_or_never().is_some()
                    || changes.next().now_or_never().is_some()
                {
                    return Err(Failure::AuthRequired);
                }
                self.save(&buffer.0[..size])
            });
            waiting.await.map_err(|_| Failure::ServiceUnavailable)?;
            super::UserChannel::revalidate(
                &channel.connection, &channel.sender, channel.uid, &channel.session,
            ).await?;
            let changes = match verified {
                Some(activation) => activation.recheck().await?,
                None => futures::stream::pending().boxed(),
            };
            Ok::<_, Failure>((task, changes))
        };
        let (task, provider_changes) = tokio::select! {
            biased;
            _ = &mut channel.pending.cancelled => return Err(Failure::Cancelled),
            _ = channel.changes.next() => return Err(Failure::AuthRequired),
            _ = channel.pending.authorization.changed() => return Err(Failure::AuthRequired),
            _ = tokio::time::sleep_until(channel.pending.deadline) => return Err(Failure::ServiceUnavailable),
            result = save => result?,
        };
        send.send((channel, provider_changes)).map_err(|_| Failure::ServiceUnavailable)?;
        task.await.map_err(|_| Failure::ServiceUnavailable)?
    }

    fn save(&self, value: &[u8]) -> Result<(), Failure> {
        if !valid(value) {
            return Err(Failure::InvalidArg);
        }
        // The synchronous write borrows the input for exactly its byte length.
        let result = unsafe {
            niti_wifi_secret(self.0.as_ptr(), value.as_ptr().cast(), value.len(), std::ptr::null_mut(), 0)
        };
        if result != 0 {
            return Err(Failure::ServiceUnavailable);
        }
        Ok(())
    }

    pub fn apply(&self, provider: impl FnOnce(&[u8]) -> Result<(), Failure>) -> Result<(), Failure> {
        let mut buffer = Box::new(Buffer([0; LIMIT + 1]));
        // A null input selects read; the adapter checks capacity before copying.
        let size = unsafe {
            niti_wifi_secret(self.0.as_ptr(), std::ptr::null(), 0, buffer.0.as_mut_ptr().cast(), LIMIT)
        };
        if size <= 0 || !valid(&buffer.0[..size as usize]) {
            return Err(Failure::ServiceUnavailable);
        }
        provider(&buffer.0[..size as usize])
    }
}
