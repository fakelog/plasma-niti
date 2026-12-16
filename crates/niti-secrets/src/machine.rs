//! Read-only systemd credentials. The supervisor supplies the directory, not the client.

use super::{Buffer, Failure, LIMIT};
use rustix::fs::{openat, Mode, OFlags};
use std::{fs::File, io::Read, os::unix::fs::MetadataExt};
use tokio::{sync::watch, time::Instant};

use crate::operation::Operation;
mod bindings;
mod service;
mod wifi;
pub use bindings::Bindings;
pub use service::{Broker, Registration, INTERFACE, PATH};
pub use wifi::{Recipient, WifiTarget, WIFI_INTERFACE, WIFI_PATH};

#[derive(Clone, Copy)]
pub enum Purpose {
    WifiPsk,
    WifiEap,
    VpnEap,
}

pub struct Store(File);

pub struct Permit {
    name: String,
    revoked: watch::Receiver<()>,
    deadline: Option<Instant>,
}

struct Prepared {
    permit: Permit,
    buffer: Box<Buffer>,
    size: usize,
}

impl Permit {
    fn check(&self) -> Result<(), Failure> {
        if self.revoked.has_changed().is_err() || self.deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(Failure::AuthRequired);
        }
        Ok(())
    }
}

impl Prepared {
    fn dispatch(self, provider: impl FnOnce(&[u8]) -> Result<(), Failure>) -> Result<(), Failure> {
        self.permit.check()?;
        provider(&self.buffer.0[..self.size])
    }

    /// Disclosure-time guard for the async recipient path: revocation and the
    /// original `Prepare` deadline are checked again before the prepared value
    /// is handed to the recipient future.
    fn check(&self) -> Result<(), Failure> {
        self.permit.check()
    }

    /// The prepared value, owned by the disclosure future until the recipient
    /// future resolves; wiped together with `Prepared` on drop.
    fn value(&self) -> &[u8] {
        &self.buffer.0[..self.size]
    }
}

#[must_use = "dropping the grant revokes the operation before dispatch"]
pub struct Grant(watch::Sender<()>);

impl Grant {
    /// Only the broker's machine policy may issue this pair, after authorizing
    /// the operation and resolving its provisioned reference.
    pub fn issue(purpose: Purpose, reference: [u8; 32]) -> (Self, Permit) {
        let name = Self::name(purpose, reference);
        let (sender, revoked) = watch::channel(());
        (Self(sender), Permit { name, revoked, deadline: None })
    }

    fn name(purpose: Purpose, reference: [u8; 32]) -> String {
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
        name
    }

    pub fn revoke(self) {
        drop(self);
    }
}

fn private(metadata: &std::fs::Metadata) -> bool {
    (metadata.uid() == 0 || metadata.uid() == rustix::process::geteuid().as_raw())
        && metadata.mode() & 0o077 == 0
}

impl Store {
    pub fn new(directory: File) -> Result<Self, Failure> {
        let store = Self(directory);
        store.check_directory()?;
        Ok(store)
    }

    fn check_directory(&self) -> Result<(), Failure> {
        let metadata = self.0.metadata().map_err(|_| Failure::ServiceUnavailable)?;
        if !metadata.is_dir() || !private(&metadata) {
            return Err(Failure::ServiceUnavailable);
        }
        Ok(())
    }

    /// Synchronous: run on the broker's blocking worker, never in the daemon.
    pub fn apply(
        &self,
        permit: Permit,
        provider: impl FnOnce(&[u8]) -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        self.prepare(permit)?.dispatch(provider)
    }

    fn credential(&self, name: &str, access: OFlags) -> Result<(File, usize), Failure> {
        self.check_directory()?;
        let fd = openat(&self.0, name, access | OFlags::CLOEXEC | OFlags::NOFOLLOW, Mode::empty())
            .map_err(|_| Failure::ServiceUnavailable)?;
        let file = File::from(fd);
        let meta = file.metadata().map_err(|_| Failure::ServiceUnavailable)?;
        if !meta.is_file() || !private(&meta) || meta.nlink() != 1
            || meta.mode() & 0o7777 != 0o400 || !(1..=LIMIT as u64).contains(&meta.len())
        {
            return Err(Failure::ServiceUnavailable);
        }
        Ok((file, meta.len() as usize))
    }

    fn prepare(&self, permit: Permit) -> Result<Prepared, Failure> {
        permit.check()?;
        let (mut file, size) = self.credential(
            &permit.name,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY,
        )?;
        let mut buffer = Box::new(Buffer([0; LIMIT + 1]));
        permit.check()?;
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
        // prepare_read guards daemon ownership before the read; this path's
        // single post-read daemon recheck happens below.
        let prepared = self.prepare_read(store, permit).await?;
        self.verify().await?;
        prepared.dispatch(provider)
    }

    /// Read the provisioned credential on the broker's blocking worker and
    /// return the prepared buffer. Daemon ownership and the permit's
    /// revocation/deadline are guarded before the read; the caller runs and
    /// awaits the actual recipient future directly in its own biased select.
    async fn prepare_read(
        &mut self,
        store: std::sync::Arc<Store>,
        permit: Permit,
    ) -> Result<Prepared, Failure> {
        self.verify().await?;
        tokio::task::spawn_blocking(move || store.prepare(permit))
            .await
            .map_err(|_| Failure::ServiceUnavailable)?
    }
}
