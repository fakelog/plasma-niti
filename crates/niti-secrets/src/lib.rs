//! Broker-side receiver for PUBLIC_API §9.2. The daemon only forwards the writer.

use std::{os::fd::OwnedFd, time::Duration};
use tokio::{
    io::AsyncReadExt,
    net::unix::pipe,
    sync::oneshot,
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
    deadline: Instant,
}

pub fn channel(ttl_ms: u64) -> Result<(OwnedFd, Lease, Pending), Failure> {
    let deadline = Instant::now()
        .checked_add(Duration::from_millis(ttl_ms))
        .filter(|_| ttl_ms != 0)
        .ok_or(Failure::InvalidArg)?;
    let (writer, reader) = pipe::pipe().map_err(|_| Failure::ServiceUnavailable)?;
    let fd = writer.into_blocking_fd().map_err(|_| Failure::ServiceUnavailable)?;
    let (sender, cancelled) = oneshot::channel();
    Ok((fd, Lease(Some(sender)), Pending { reader, cancelled, deadline }))
}

impl Pending {
    /// The authorized provider must revalidate its session and operation at commit.
    pub async fn receive(
        mut self,
        commit: impl FnOnce(&[u8]) -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        let mut buffer = Box::new(Buffer([0; LIMIT + 1]));
        let mut used = 0;
        let expiry = sleep_until(self.deadline);
        tokio::pin!(expiry);
        loop {
            let count = tokio::select! {
                biased;
                _ = &mut self.cancelled => return Err(Failure::Cancelled),
                _ = &mut expiry => return Err(Failure::ServiceUnavailable),
                read = self.reader.read(&mut buffer.0[used..]) => {
                    read.map_err(|_| Failure::ServiceUnavailable)?
                }
            };
            if count == 0 {
                // Close is the commit boundary. A revocation sent before it still wins.
                self.cancelled.close();
                if self.cancelled.try_recv().is_ok() {
                    return Err(Failure::Cancelled);
                }
                if Instant::now() >= self.deadline {
                    return Err(Failure::ServiceUnavailable);
                }
                return commit(&buffer.0[..used]);
            }
            used += count;
            if used > LIMIT {
                return Err(Failure::InvalidArg);
            }
        }
    }
}
