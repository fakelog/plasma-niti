//! Broker-side receiver for PUBLIC_API §9.2. The daemon only forwards the writer.

pub mod machine;
mod operation;
pub mod session;
pub mod user;

use std::{
    io,
    os::fd::OwnedFd,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::{io::{AsyncRead, ReadBuf}, net::unix::pipe, sync::{oneshot, watch}, time::{sleep_until, Instant}};
use futures::future::poll_fn;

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

/// Shared handle to the single reader end of an input channel.
///
/// Every holder — the broker table entry while `Open` is outstanding, the
/// hand-off on its way to the worker, and the worker's `Pending` — shares the
/// same slot, so a revocation takes the sole reader out of the slot and drops
/// it, which physically closes the descriptor no matter where the channel is
/// queued. The close is permanent: there is no put-back, so it cannot be
/// resurrected after an acknowledgement. A blocked reader is woken by the
/// revocation so its select observes the closed slot instead of waiting on EOF.
pub(crate) struct Reader(Arc<Mutex<Slot>>);

impl Clone for Reader {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

struct Slot {
    reader: Option<pipe::Receiver>,
    waker: Option<Waker>,
}

impl Reader {
    pub(crate) fn new(reader: pipe::Receiver) -> Self {
        Self(Arc::new(Mutex::new(Slot { reader: Some(reader), waker: None })))
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.0.lock().unwrap().reader.is_none()
    }

    /// Physically close the reader. Idempotent and permanent: a closed reader
    /// is a no-op, and no holder can reopen it. Wakes any blocked reader so
    /// its select observes the closed slot.
    pub(crate) fn close(&self) {
        let waker = {
            let mut guard = self.0.lock().unwrap();
            let waker = guard.waker.take();
            guard.reader = None;
            waker
        };
        if let Some(waker) = waker { waker.wake(); }
    }

    /// One non-blocking poll of the reader, taken under the slot lock for the
    /// duration of the poll only (never across an await). A closed slot
    /// resolves the poll with a broken-pipe error so a revoked reader fails
    /// instead of blocking on EOF; a blocked poll registers its waker so a
    /// later revocation wakes it.
    pub(crate) fn poll_read(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut guard = self.0.lock().unwrap();
        let reader = match guard.reader.as_mut() {
            Some(reader) => reader,
            None => return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "reader revoked"))),
        };
        let mut read_buf = ReadBuf::new(buf);
        let poll = Pin::new(reader).poll_read(cx, &mut read_buf);
        match poll {
            Poll::Pending => {
                guard.waker = Some(cx.waker().clone());
                Poll::Pending
            }
            Poll::Ready(Ok(())) => Poll::Ready(Ok(read_buf.filled().len())),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        }
    }
}

pub struct Pending {
    reader: Reader,
    cancelled: oneshot::Receiver<()>,
    authorization: watch::Receiver<()>,
    deadline: Instant,
}

impl Drop for Pending {
    fn drop(&mut self) {
        // The worker is done with the channel: close the reader physically,
        // even while a revoker handle survives, and wake any blocked reader.
        self.reader.close();
    }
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
    Ok((fd, Lease(Some(sender)), Pending { reader: Reader::new(reader), cancelled, authorization, deadline }))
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

    pub(crate) fn reader(&self) -> Reader {
        self.reader.clone()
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
                result = poll_fn(|cx| self.reader.poll_read(cx, &mut buffer.0[used..])) => {
                    result.map_err(|_| Failure::ServiceUnavailable)?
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

    pub(crate) fn check_live(&mut self) -> Result<(), Failure> {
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
