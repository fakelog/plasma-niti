//! Read-only systemd credentials. The supervisor supplies the directory, not the client.

use super::{Buffer, Failure, LIMIT};
use rustix::fs::{openat, Mode, OFlags};
use std::{fs::File, io::Read, os::unix::fs::MetadataExt};
use tokio::sync::oneshot;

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
        mut permit: Permit,
        provider: impl FnOnce(&[u8]) -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        if !matches!(permit.revoked.try_recv(), Err(oneshot::error::TryRecvError::Empty)) {
            return Err(Failure::AuthRequired);
        }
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
        // A closed sender also revokes the grant. Sample it at the dispatch boundary.
        if !matches!(permit.revoked.try_recv(), Err(oneshot::error::TryRecvError::Empty)) {
            return Err(Failure::AuthRequired);
        }
        provider(&buffer.0[..size])
    }
}
