use super::Failure::{self, ServiceUnavailable};
use rustix::fs::{openat, openat2, Mode, OFlags, ResolveFlags, CWD};
use std::{
    collections::HashMap,
    fs::{File, Metadata},
    io::Read,
    os::unix::fs::MetadataExt,
    path::Path,
};

const MAX_SIZE: u64 = 64 * 1024;

#[derive(Default)]
pub struct Bindings(HashMap<(String, Vec<u8>, String), [u8; 32]>);

fn trusted(meta: &Metadata, owner: (u32, u32), mode: u32) -> bool {
    (meta.uid(), meta.gid()) == owner && meta.mode() & 0o7777 == mode
}

fn lower_hex(byte: u8) -> bool {
    matches!(byte, b'0'..=b'9' | b'a'..=b'f')
}

fn decode(hex: &str) -> Result<Vec<u8>, Failure> {
    if !hex.len().is_multiple_of(2) || !hex.bytes().all(lower_hex) {
        return Err(ServiceUnavailable);
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).map_err(|_| ServiceUnavailable))
        .collect()
}

impl Bindings {
    pub fn load(directory: &Path) -> Result<Self, Failure> {
        match openat2(
            CWD,
            directory,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        ) {
            Ok(fd) => Self::from_directory(&File::from(fd)),
            Err(rustix::io::Errno::NOENT) => Ok(Self::default()),
            Err(_) => Err(ServiceUnavailable),
        }
    }

    pub fn from_directory(directory: &File) -> Result<Self, Failure> {
        Self::read(directory, (0, 0))
    }

    fn read(directory: &File, owner: (u32, u32)) -> Result<Self, Failure> {
        let dir = directory.metadata().map_err(|_| ServiceUnavailable)?;
        if !dir.is_dir() || !trusted(&dir, owner, 0o755) {
            return Err(ServiceUnavailable);
        }
        let file = match openat(
            directory,
            "machine-wifi.conf",
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY,
            Mode::empty(),
        ) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) => return Ok(Self::default()),
            Err(_) => return Err(ServiceUnavailable),
        };
        let meta = file.metadata().map_err(|_| ServiceUnavailable)?;
        if !meta.is_file()
            || !trusted(&meta, owner, 0o644)
            || meta.nlink() != 1
            || meta.len() > MAX_SIZE
        {
            return Err(ServiceUnavailable);
        }
        let mut bytes = Vec::new();
        file.take(MAX_SIZE + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| ServiceUnavailable)?;
        if bytes.len() as u64 != meta.len() {
            return Err(ServiceUnavailable);
        }
        Self::parse(&bytes)
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, Failure> {
        if bytes.len() as u64 > MAX_SIZE || (!bytes.is_empty() && !bytes.ends_with(b"\n")) {
            return Err(ServiceUnavailable);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| ServiceUnavailable)?;
        let mut table = Self::default();
        for line in text.split_terminator('\n') {
            let mut fields = line.split('\t');
            let (Some(uuid), Some(ssid), Some(interface), Some(reference), None) = (
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
            ) else {
                return Err(ServiceUnavailable);
            };
            if uuid.len() != 36
                || !uuid.bytes().enumerate().all(|(i, byte)| match i {
                    8 | 13 | 18 | 23 => byte == b'-',
                    _ => lower_hex(byte),
                })
                || !(2..=64).contains(&ssid.len())
                || !(1..=15).contains(&interface.len())
                || matches!(interface, "." | "..")
                || interface.chars().any(|c| {
                    matches!(c, '/' | ':' | '\u{feff}') || c.is_control() || c.is_whitespace()
                })
                || reference.len() != 64
            {
                return Err(ServiceUnavailable);
            }
            let ssid = decode(ssid)?;
            if ssid.contains(&0) {
                return Err(ServiceUnavailable);
            }
            let key = (uuid.to_owned(), ssid, interface.to_owned());
            let reference = decode(reference)?
                .try_into()
                .map_err(|_| ServiceUnavailable)?;
            if table.0.insert(key, reference).is_some() {
                return Err(ServiceUnavailable);
            }
        }
        Ok(table)
    }

    pub fn resolve(&self, uuid: &str, ssid: &[u8], interface: &str) -> Option<[u8; 32]> {
        self.0
            .get(&(uuid.to_owned(), ssid.to_vec(), interface.to_owned()))
            .copied()
    }
}
