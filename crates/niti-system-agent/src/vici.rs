use std::collections::HashSet;
use std::fs::Metadata;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use niti_core::{ApiError, ProfileId, Result, VpnObservation};
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use tokio::fs;
use tokio::io::AsyncReadExt;
use tokio::net::UnixStream;

mod protocol;

#[cfg(test)]
mod tests;

#[derive(PartialEq)]
struct Mapping {
    id: String,
    observer_uid: u32,
    ike: String,
    child: String,
}

struct MappingVisitor;

impl<'de> Deserialize<'de> for Mapping {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_map(MappingVisitor)
    }
}

impl<'de> Visitor<'de> for MappingVisitor {
    type Value = Mapping;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("an object")
    }

    fn visit_map<A>(self, mut map: A) -> std::result::Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut id: Option<String> = None;
        let mut observer_uid: Option<u32> = None;
        let mut ike: Option<String> = None;
        let mut child: Option<String> = None;
        macro_rules! field {
            ($slot:ident) => {{
                if $slot.is_some() {
                    return Err(de::Error::duplicate_field(stringify!($slot)));
                }
                $slot = Some(map.next_value()?);
            }};
        }
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "id" => field!(id),
                "observer_uid" => field!(observer_uid),
                "ike" => field!(ike),
                "child" => field!(child),
                _ => {
                    return Err(de::Error::unknown_field(
                        &key,
                        &["id", "observer_uid", "ike", "child"],
                    ));
                }
            }
        }
        Ok(Mapping {
            id: id.ok_or_else(|| de::Error::missing_field("id"))?,
            observer_uid: observer_uid.ok_or_else(|| de::Error::missing_field("observer_uid"))?,
            ike: ike.ok_or_else(|| de::Error::missing_field("ike"))?,
            child: child.ok_or_else(|| de::Error::missing_field("child"))?,
        })
    }
}

pub(crate) struct Observer {
    root: PathBuf,
    owner: u32,
}

impl Observer {
    pub(crate) fn system() -> Self {
        Self {
            root: PathBuf::from("/"),
            owner: 0,
        }
    }

    pub(crate) async fn observe(&self, id: &str, uid: u32) -> Result<VpnObservation> {
        if !ProfileId::is_valid(id) {
            return Err(ApiError::InvalidArg);
        }
        tokio::time::timeout(Duration::from_secs(5), self.snapshot(id, uid))
            .await
            .map_err(|_| ApiError::ServiceUnavailable)?
    }

    async fn snapshot(&self, id: &str, uid: u32) -> Result<VpnObservation> {
        let mapping = self.authorize(id, uid).await?;
        let socket = self.root.join("run/charon.vici");
        let identity = self.socket_identity(&socket).await?;
        let mut stream = UnixStream::connect(&socket).await.map_err(unavailable)?;
        self.authenticate(&stream)?;
        if identity != self.socket_identity(&socket).await? {
            return Err(ApiError::ServiceUnavailable);
        }
        let state = protocol::observe(&mut stream, &mapping).await?;
        if self.authorize(id, uid).await? != mapping
            || identity != self.socket_identity(&socket).await?
        {
            return Err(ApiError::Failed);
        }
        Ok(state)
    }

    fn authenticate(&self, stream: &UnixStream) -> Result<()> {
        let peer = stream.peer_cred().map_err(unavailable)?;
        if peer.uid() != self.owner || !peer.pid().is_some_and(|pid| pid > 0) {
            return Err(ApiError::ServiceUnavailable);
        }
        Ok(())
    }

    async fn protected(&self, path: &Path) -> Result<Metadata> {
        let metadata = fs::symlink_metadata(path).await.map_err(unavailable)?;
        if metadata.uid() != self.owner || metadata.mode() & 0o022 != 0 {
            return Err(ApiError::ServiceUnavailable);
        }
        Ok(metadata)
    }

    async fn directory(&self, path: &Path) -> Result<()> {
        if !self.protected(path).await?.is_dir() {
            return Err(ApiError::ServiceUnavailable);
        }
        Ok(())
    }

    async fn socket_identity(&self, socket: &Path) -> Result<(u64, u64)> {
        self.directory(&self.root.join("run")).await?;
        let metadata = self.protected(socket).await?;
        if !metadata.file_type().is_socket() {
            return Err(ApiError::ServiceUnavailable);
        }
        Ok((metadata.dev(), metadata.ino()))
    }

    async fn authorize(&self, id: &str, uid: u32) -> Result<Mapping> {
        self.directory(&self.root).await?;
        self.directory(&self.root.join("etc")).await?;
        self.directory(&self.root.join("etc/niti")).await?;
        let path = self.root.join("etc/niti/vpn-observe.json");
        let expected = self.protected(&path).await?;
        if !expected.is_file() {
            return Err(ApiError::ServiceUnavailable);
        }
        let mut file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(path)
            .await
            .map_err(unavailable)?;
        let metadata = file.metadata().await.map_err(unavailable)?;
        if metadata.dev() != expected.dev()
            || metadata.ino() != expected.ino()
            || metadata.uid() != self.owner
            || metadata.mode() & 0o7777 != 0o600
            || metadata.nlink() != 1
        {
            return Err(ApiError::ServiceUnavailable);
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).await.map_err(unavailable)?;
        let mappings: Vec<Mapping> =
            serde_json::from_slice(&bytes).map_err(|_| ApiError::Failed)?;
        let mut ids = HashSet::new();
        let mut pairs = HashSet::new();
        for record in &mappings {
            if !ProfileId::is_valid(&record.id)
                || !ProfileId::is_valid(&record.ike)
                || !ProfileId::is_valid(&record.child)
                || !ids.insert(&record.id)
                || !pairs.insert((&record.ike, &record.child))
            {
                return Err(ApiError::Failed);
            }
        }
        mappings
            .into_iter()
            .find(|record| record.id == id && record.observer_uid == uid)
            .ok_or(ApiError::AuthRequired)
    }
}

fn unavailable(_: std::io::Error) -> ApiError {
    ApiError::ServiceUnavailable
}
