//! Broker-side receiver for PUBLIC_API §9.2. The daemon only forwards the writer.

pub mod machine;
mod operation;
pub mod session;
pub mod user;

use std::{os::fd::OwnedFd, time::Duration};
use tokio::{
    io::AsyncReadExt,
    net::unix::pipe,
    sync::{oneshot, watch},
    time::{sleep_until, Instant},
};

const LIMIT: usize = 4096;

#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    InvalidArg,
    ServiceUnavailable,
    Cancelled,
    AuthRequired,
}

struct Buffer([u8; LIMIT + 1]);

impl Drop for Buffer {
    fn drop(&mut self) {
        // Volatile stores keep the wipe observable even on a cancelled future.
        for byte in &mut self.0 {
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
    }
}

#[must_use = "dropping the lease revokes the pending channel"]
pub struct Lease(Option<oneshot::Sender<()>>);

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(sender) = self.0.take() {
            let _ = sender.send(());
        }
    }
}

pub struct Pending {
    reader: pipe::Receiver,
    cancelled: oneshot::Receiver<()>,
    authorization: watch::Receiver<()>,
    deadline: Instant,
}

/// Owned by the broker for one verified session or machine authorization.
/// Dropping the owner invalidates all pending channels, even if the same UID logs in again.
pub struct Authorization(watch::Sender<()>);

impl Authorization {
    pub fn granted() -> Self {
        Self(watch::channel(()).0)
    }
}

pub fn channel(authorization: &Authorization, ttl_ms: u64) -> Result<(OwnedFd, Lease, Pending), Failure> {
    let deadline = Instant::now()
        .checked_add(Duration::from_millis(ttl_ms))
        .filter(|_| ttl_ms != 0)
        .ok_or(Failure::InvalidArg)?;
    let (writer, reader) = pipe::pipe().map_err(|_| Failure::ServiceUnavailable)?;
    let fd = writer.into_blocking_fd().map_err(|_| Failure::ServiceUnavailable)?;
    let (sender, cancelled) = oneshot::channel();
    let authorization = authorization.0.subscribe();
    Ok((fd, Lease(Some(sender)), Pending { reader, cancelled, authorization, deadline }))
}

impl Pending {
    /// The provider runs only if both the operation lease and authorization are live at EOF.
    pub async fn receive(
        mut self,
        commit: impl FnOnce(&[u8]) -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        let (buffer, size) = self.receive_checked(std::future::pending(), std::future::ready(Ok(()))).await?;
        commit(&buffer.0[..size])
    }

    async fn receive_checked(
        &mut self,
        invalidated: impl std::future::Future<Output = ()>,
        check: impl std::future::Future<Output = Result<(), Failure>>,
    ) -> Result<(Box<Buffer>, usize), Failure> {
        let mut buffer = Box::new(Buffer([0; LIMIT + 1]));
        let mut used = 0;
        let expiry = sleep_until(self.deadline);
        tokio::pin!(expiry);
        tokio::pin!(invalidated);
        loop {
            let count = tokio::select! {
                biased;
                _ = &mut self.cancelled => return Err(Failure::Cancelled),
                _ = &mut invalidated => return Err(Failure::AuthRequired),
                _ = self.authorization.changed() => return Err(Failure::AuthRequired),
                _ = &mut expiry => return Err(Failure::ServiceUnavailable),
                read = self.reader.read(&mut buffer.0[used..]) => {
                    read.map_err(|_| Failure::ServiceUnavailable)?
                }
            };
            if count == 0 {
                tokio::select! {
                    biased;
                    _ = &mut self.cancelled => return Err(Failure::Cancelled),
                    _ = &mut invalidated => return Err(Failure::AuthRequired),
                    _ = self.authorization.changed() => return Err(Failure::AuthRequired),
                    _ = &mut expiry => return Err(Failure::ServiceUnavailable),
                    result = check => result?,
                }
                self.check_live()?;
                if futures::poll!(&mut invalidated).is_ready() {
                    return Err(Failure::AuthRequired);
                }
                return Ok((buffer, used));
            }
            used += count;
            if used > LIMIT {
                return Err(Failure::InvalidArg);
            }
        }
    }

    fn check_live(&mut self) -> Result<(), Failure> {
        if !matches!(self.cancelled.try_recv(), Err(oneshot::error::TryRecvError::Empty)) {
            return Err(Failure::Cancelled);
        }
        if Instant::now() >= self.deadline {
            return Err(Failure::ServiceUnavailable);
        }
        if self.authorization.has_changed().is_err() {
            return Err(Failure::AuthRequired);
        }
        Ok(())
    }
}
