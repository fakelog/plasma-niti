use std::collections::BTreeMap;

use niti_core::{ApiError::Failed, Result, VpnObservation};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

use super::{unavailable, Mapping};

const MAX_PACKET: usize = 512 * 1024;
const REQUEST: u8 = 0;
const RESPONSE: u8 = 1;
const REGISTER: u8 = 3;
const UNREGISTER: u8 = 4;
const CONFIRM: u8 = 5;
const EVENT: u8 = 7;

pub(super) async fn observe(stream: &mut UnixStream, mapping: &Mapping) -> Result<VpnObservation> {
    send(stream, REQUEST, "version", &[]).await?;
    let version = receive(stream).await?;
    let version = Section::parse(version.strip_prefix(&[RESPONSE]).ok_or(Failed)?)?;
    if version.0.len() != 5
        || !matches!(version.value("daemon")?, "charon" | "charon-systemd")
        || version.value("version")? != "6.0.5"
        || version.value("sysname")? != "Linux"
        || version.value("release")?.is_empty()
        || version.value("machine")?.is_empty()
    {
        return Err(Failed);
    }

    let config = list(stream, List::Connections, mapping)
        .await?
        .ok_or(Failed)?;
    let config_tree = Section::parse(&config)?;
    let ike = config_tree.only_section(&mapping.ike)?;
    let child = ike.section("children")?.only_section(&mapping.child)?;
    let mode = child.value("mode")?;
    let local_ts = child.selectors("local-ts")?;
    let remote_ts = child.selectors("remote-ts")?;
    if ike.value("version")? != "IKEv2"
        || !matches!(
            mode,
            "TUNNEL" | "TRANSPORT" | "TRANSPORT_PROXY" | "BEET" | "IPTFS"
        )
    {
        return Err(Failed);
    }

    let state = match list(stream, List::Associations, mapping).await? {
        None => VpnObservation::Absent,
        Some(packet) => {
            let tree = Section::parse(&packet)?;
            let ike = tree.only_section(&mapping.ike)?;
            ike.unique_id()?;
            let (key, child) = ike.section("child-sas")?.single()?;
            if ike.value("version")? != "2"
                || ike.value("state")? != "ESTABLISHED"
                || child.value("name")? != mapping.child
                || key != format!("{}-{}", mapping.child, child.unique_id()?)
                || child.value("state")? != "INSTALLED"
                || child.value("mode")? != mode
                || child.selectors("local-ts")? != local_ts
                || child.selectors("remote-ts")? != remote_ts
            {
                return Err(Failed);
            }
            VpnObservation::Installed
        }
    };
    // The two lists are not an atomic snapshot.
    if list(stream, List::Connections, mapping).await?.as_ref() != Some(&config) {
        return Err(Failed);
    }
    Ok(state)
}

enum List {
    Connections,
    Associations,
}

async fn list(stream: &mut UnixStream, query: List, mapping: &Mapping) -> Result<Option<Vec<u8>>> {
    let mut filters = vec![("ike", mapping.ike.as_str())];
    let (command, event) = match query {
        List::Connections => ("list-conns", "list-conn"),
        List::Associations => {
            filters.push(("child", mapping.child.as_str()));
            ("list-sas", "list-sa")
        }
    };
    subscription(stream, REGISTER, event).await?;
    send(stream, REQUEST, command, &filters).await?;
    let mut result = None;
    loop {
        let packet = receive(stream).await?;
        match packet.as_slice() {
            [RESPONSE] => break,
            [EVENT, body @ ..] if result.is_none() => {
                let mut body = body;
                if name(&mut body)? != event {
                    return Err(Failed);
                }
                result = Some(body.to_vec());
            }
            _ => return Err(Failed),
        }
    }
    subscription(stream, UNREGISTER, event).await?;
    Ok(result)
}

async fn subscription(stream: &mut UnixStream, kind: u8, event: &str) -> Result<()> {
    send(stream, kind, event, &[]).await?;
    if receive(stream).await? != [CONFIRM] {
        return Err(Failed);
    }
    Ok(())
}

async fn send(
    stream: &mut UnixStream,
    kind: u8,
    command: &str,
    filters: &[(&str, &str)],
) -> Result<()> {
    let mut packet = vec![kind, command.len() as u8];
    packet.extend_from_slice(command.as_bytes());
    for (key, value) in filters {
        packet.extend_from_slice(&[3, key.len() as u8]);
        packet.extend_from_slice(key.as_bytes());
        packet.extend_from_slice(&(value.len() as u16).to_be_bytes());
        packet.extend_from_slice(value.as_bytes());
    }
    stream
        .write_u32(packet.len() as u32)
        .await
        .map_err(unavailable)?;
    stream.write_all(&packet).await.map_err(unavailable)
}

async fn receive(stream: &mut UnixStream) -> Result<Vec<u8>> {
    let len = stream.read_u32().await.map_err(unavailable)? as usize;
    if !(1..=MAX_PACKET).contains(&len) {
        return Err(Failed);
    }
    let mut packet = vec![0; len];
    stream.read_exact(&mut packet).await.map_err(unavailable)?;
    Ok(packet)
}

struct Section<'a>(BTreeMap<&'a str, Field<'a>>);

enum Field<'a> {
    Nested(Section<'a>),
    Value(&'a str),
    List(Vec<&'a str>),
}

impl<'a> Section<'a> {
    fn parse(mut bytes: &'a [u8]) -> Result<Self> {
        Self::read(&mut bytes, 0)
    }

    fn read(bytes: &mut &'a [u8], depth: usize) -> Result<Self> {
        let mut fields = BTreeMap::new();
        while !bytes.is_empty() {
            let kind = byte(bytes)?;
            if kind == 2 && depth > 0 {
                return Ok(Self(fields));
            }
            let key = name(bytes)?;
            let field = match kind {
                // Both supported events end at IKE / children / CHILD.
                1 if depth < 3 => Field::Nested(Self::read(bytes, depth + 1)?),
                3 => Field::Value(value(bytes)?),
                4 => {
                    let mut values = Vec::new();
                    loop {
                        match byte(bytes)? {
                            5 => values.push(value(bytes)?),
                            6 => break,
                            _ => return Err(Failed),
                        }
                    }
                    Field::List(values)
                }
                _ => return Err(Failed),
            };
            if fields.insert(key, field).is_some() {
                return Err(Failed);
            }
        }
        if depth != 0 {
            return Err(Failed);
        }
        Ok(Self(fields))
    }

    fn section(&self, key: &str) -> Result<&Self> {
        match self.0.get(key) {
            Some(Field::Nested(section)) => Ok(section),
            _ => Err(Failed),
        }
    }

    fn single(&self) -> Result<(&str, &Self)> {
        if self.0.len() != 1 {
            return Err(Failed);
        }
        let (key, _) = self.0.first_key_value().ok_or(Failed)?;
        Ok((key, self.section(key)?))
    }

    fn only_section(&self, expected: &str) -> Result<&Self> {
        let (key, section) = self.single()?;
        if key != expected {
            return Err(Failed);
        }
        Ok(section)
    }

    fn value(&self, key: &str) -> Result<&str> {
        match self.0.get(key) {
            Some(Field::Value(value)) => Ok(value),
            _ => Err(Failed),
        }
    }

    fn selectors(&self, key: &str) -> Result<Vec<&'a str>> {
        let mut values = match self.0.get(key) {
            Some(Field::List(values))
                if !values.is_empty()
                    && values.iter().all(|value| {
                        !value.is_empty() && value.is_ascii() && *value != "dynamic"
                    }) =>
            {
                values.to_vec()
            }
            _ => return Err(Failed),
        };
        values.sort_unstable();
        if values.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(Failed);
        }
        Ok(values)
    }

    fn unique_id(&self) -> Result<u32> {
        let value = self.value("uniqueid")?;
        let id = value.parse::<u32>().map_err(|_| Failed)?;
        if id == 0 || id.to_string() != value {
            return Err(Failed);
        }
        Ok(id)
    }
}

fn byte(bytes: &mut &[u8]) -> Result<u8> {
    let (&first, rest) = bytes.split_first().ok_or(Failed)?;
    *bytes = rest;
    Ok(first)
}

fn name<'a>(bytes: &mut &'a [u8]) -> Result<&'a str> {
    let len = byte(bytes)? as usize;
    let text = text(bytes, len)?;
    if text.is_empty() || !text.is_ascii() {
        return Err(Failed);
    }
    Ok(text)
}

fn value<'a>(bytes: &mut &'a [u8]) -> Result<&'a str> {
    let len = u16::from_be_bytes([byte(bytes)?, byte(bytes)?]);
    text(bytes, len as usize)
}

fn text<'a>(bytes: &mut &'a [u8], len: usize) -> Result<&'a str> {
    let (text, rest) = bytes.split_at_checked(len).ok_or(Failed)?;
    *bytes = rest;
    let text = std::str::from_utf8(text).map_err(|_| Failed)?;
    if text.contains('\0') {
        return Err(Failed);
    }
    Ok(text)
}
