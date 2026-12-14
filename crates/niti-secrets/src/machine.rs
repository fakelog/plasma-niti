//! Read-only systemd credentials. The supervisor supplies the directory, not the client.

use super::{Buffer, Failure, LIMIT};
use rustix::fs::{openat, Mode, OFlags};
use std::{fs::File, io::Read, os::unix::fs::MetadataExt};
use tokio::sync::oneshot;

use crate::operation::Operation;
mod service;
pub use service::{Broker, Registration, INTERFACE, PATH};

#[derive(Clone, Copy)]
pub enum Purpose {
    WifiPsk,
    WifiEap,
    VpnEap,
}

pub struct Store(File);

pub struct Permit {
    name: String,
    revoked: oneshot::Receiver<()>,
}

struct Prepared {
    permit: Permit,
    buffer: Box<Buffer>,
    size: usize,
}

impl Permit {
    fn check(&mut self) -> Result<(), Failure> {
        match self.revoked.try_recv() {
            Err(oneshot::error::TryRecvError::Empty) => Ok(()),
            _ => Err(Failure::AuthRequired),
        }
    }
}

impl Prepared {
    fn dispatch(mut self, provider: impl FnOnce(&[u8]) -> Result<(), Failure>) -> Result<(), Failure> {
        self.permit.check()?;
        provider(&self.buffer.0[..self.size])
    }
}

#[must_use = "dropping the grant revokes the operation before dispatch"]
pub struct Grant(oneshot::Sender<()>);

impl Grant {
    /// Only the broker's machine policy may issue this pair, after authorizing
    /// the operation and resolving its provisioned reference.
    pub fn issue(purpose: Purpose, reference: [u8; 32]) -> (Self, Permit) {
        let prefix = match purpose {
            Purpose::WifiPsk => "wifi-psk",
            Purpose::WifiEap => "wifi-eap",
            Purpose::VpnEap => "vpn-eap",
        };
        let mut name = format!("niti.{prefix}.");
        for byte in reference {
            use std::fmt::Write;
            write!(name, "{byte:02x}").unwrap();
        }
        let (sender, revoked) = oneshot::channel();
        (Self(sender), Permit { name, revoked })
    }

    pub fn revoke(self) {
        let _ = self.0.send(());
    }
}

fn private(metadata: &std::fs::Metadata) -> bool {
    (metadata.uid() == 0 || metadata.uid() == rustix::process::geteuid().as_raw())
        && metadata.mode() & 0o077 == 0
}

impl Store {
    pub fn new(directory: File) -> Result<Self, Failure> {
        let metadata = directory.metadata().map_err(|_| Failure::ServiceUnavailable)?;
        if !metadata.is_dir() || !private(&metadata) {
            return Err(Failure::ServiceUnavailable);
        }
        Ok(Self(directory))
    }

    /// Synchronous: run on the broker's blocking worker, never in the daemon.
    pub fn apply(
        &self,
        permit: Permit,
        provider: impl FnOnce(&[u8]) -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        self.prepare(permit)?.dispatch(provider)
    }

    fn prepare(&self, mut permit: Permit) -> Result<Prepared, Failure> {
        permit.check()?;
        let fd = openat(
            &self.0,
            permit.name.as_str(),
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY,
            Mode::empty(),
        ).map_err(|_| Failure::ServiceUnavailable)?;
        let mut file = File::from(fd);
        let meta = file.metadata().map_err(|_| Failure::ServiceUnavailable)?;
        if !meta.is_file() || !private(&meta) || meta.nlink() != 1
            || meta.mode() & 0o7777 != 0o400 || !(1..=LIMIT as u64).contains(&meta.len())
        {
            return Err(Failure::ServiceUnavailable);
        }
        let mut buffer = Box::new(Buffer([0; LIMIT + 1]));
        let size = meta.len() as usize;
        file.read_exact(&mut buffer.0[..size]).map_err(|_| Failure::ServiceUnavailable)?;
        if file.read(&mut buffer.0[size..=size]).map_err(|_| Failure::ServiceUnavailable)? != 0 {
            return Err(Failure::ServiceUnavailable);
        }
        Ok(Prepared { permit, buffer, size })
    }
}

impl Operation {
    async fn apply(
        mut self,
        store: std::sync::Arc<Store>,
        permit: Permit,
        provider: impl FnOnce(&[u8]) -> Result<(), Failure> + Send,
    ) -> Result<(), Failure> {
        let prepared = tokio::task::spawn_blocking(move || store.prepare(permit)).await
            .map_err(|_| Failure::ServiceUnavailable)?;
        self.verify().await?;
        prepared?.dispatch(provider)
    }
}
