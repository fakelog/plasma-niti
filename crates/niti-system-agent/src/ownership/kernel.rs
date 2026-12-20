use std::collections::BTreeSet;
use std::ffi::CStr;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

use niti_core::ApiError::{self, Conflict, ServiceUnavailable};
use nix::libc;
use serde::{Deserialize, Serialize};

const RTM_NEWLINKPROP: u16 = 108;
const RTM_DELLINKPROP: u16 = 109;
const IFLA_PROP_LIST: u16 = 52;
const IFLA_ALT_IFNAME: u16 = 53;
const IFLA_PERM_ADDRESS: u16 = 54;
const RTA_NH_ID: u16 = 30;
const HEADER: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Link {
    pub(super) index: u32,
    pub(super) mac: String,
    pub(super) selected: bool,
    interface: String,
    pub(super) names: BTreeSet<String>,
    mtu: u32,
    pub(super) up: bool,
}

type Result<T> = std::result::Result<T, ApiError>;

fn bytes<const N: usize>(data: &[u8], offset: usize) -> Result<[u8; N]> {
    data.get(offset..offset + N)
        .and_then(|slice| slice.try_into().ok())
        .ok_or(ServiceUnavailable)
}

fn word(data: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_ne_bytes(bytes(data, offset)?))
}

fn short(data: &[u8], offset: usize) -> Result<u16> {
    Ok(u16::from_ne_bytes(bytes(data, offset)?))
}

fn string(data: &[u8]) -> Result<&str> {
    CStr::from_bytes_with_nul(data)
        .ok()
        .and_then(|s| s.to_str().ok())
        .filter(|s| !s.is_empty())
        .ok_or(ServiceUnavailable)
}

fn split<'a>(data: &mut &'a [u8], size: usize, header: usize) -> Result<&'a [u8]> {
    if size < header || size > data.len() {
        return Err(ServiceUnavailable);
    }
    let value = &data[header..size];
    *data = data.get(size.next_multiple_of(4)..).ok_or(ServiceUnavailable)?;
    Ok(value)
}

fn attributes(mut data: &[u8], mut visit: impl FnMut(u16, &[u8]) -> Result<()>) -> Result<()> {
    while !data.is_empty() {
        let len = short(data, 0)? as usize;
        let kind = short(data, 2)? & 0x3fff;
        visit(kind, split(&mut data, len, 4)?)?;
    }
    Ok(())
}

fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
    let len = 4 + value.len();
    let mut attr = Vec::with_capacity(len.next_multiple_of(4));
    attr.extend_from_slice(&(len as u16).to_ne_bytes());
    attr.extend_from_slice(&kind.to_ne_bytes());
    attr.extend_from_slice(value);
    attr.resize(len.next_multiple_of(4), 0);
    attr
}

fn request(kind: u16, flags: u16, body: &[u8]) -> Vec<u8> {
    let mut buffer = Vec::with_capacity(HEADER + body.len());
    buffer.extend_from_slice(&((HEADER + body.len()) as u32).to_ne_bytes());
    buffer.extend_from_slice(&kind.to_ne_bytes());
    buffer.extend_from_slice(&(flags | libc::NLM_F_REQUEST as u16).to_ne_bytes());
    // Each request owns a new socket, with no multicast subscriptions.
    buffer.extend_from_slice(&1u32.to_ne_bytes());
    buffer.extend_from_slice(&0u32.to_ne_bytes());
    buffer.extend_from_slice(body);
    buffer
}

fn receive(
    mut data: &[u8],
    expected: Option<u16>,
    visit: &mut impl FnMut(&[u8]) -> Result<()>,
) -> Result<bool> {
    while !data.is_empty() {
        let size = word(data, 0)? as usize;
        let kind = short(data, 4)?;
        if word(data, 8)? != 1 || short(data, 6)? & libc::NLM_F_DUMP_INTR as u16 != 0 {
            return Err(ServiceUnavailable);
        }
        let payload = split(&mut data, size, HEADER)?;
        if kind == libc::NLMSG_ERROR as u16 || kind == libc::NLMSG_DONE as u16 {
            if (kind == libc::NLMSG_DONE as u16) != expected.is_some()
                || word(payload, 0)? != 0
                || !data.is_empty()
            {
                return Err(ServiceUnavailable);
            }
            return Ok(true);
        }
        if Some(kind) != expected {
            return Err(ServiceUnavailable);
        }
        visit(payload)?;
    }
    Ok(false)
}

fn exchange(
    request: &[u8],
    expected: Option<u16>,
    mut visit: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(ServiceUnavailable);
    }
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut addr: libc::sockaddr_nl = unsafe { zeroed() };
    addr.nl_family = libc::AF_NETLINK as _;
    let addr_size = size_of::<libc::sockaddr_nl>() as libc::socklen_t;
    let sent = unsafe {
        libc::sendto(
            socket.as_raw_fd(),
            request.as_ptr().cast(),
            request.len(),
            0,
            (&raw const addr).cast(),
            addr_size,
        )
    };
    if sent != request.len() as isize {
        return Err(ServiceUnavailable);
    }
    let mut packet = vec![0u8; 65536];
    let mut poll = libc::pollfd { fd: socket.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    // Bound an incomplete dump or missing ACK within the provider settling window.
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now()).as_millis();
        if remaining == 0
            || unsafe { libc::poll(&mut poll, 1, remaining as i32) } != 1
            || poll.revents != libc::POLLIN
        {
            return Err(ServiceUnavailable);
        }
        let mut size = addr_size;
        let n = unsafe {
            libc::recvfrom(
                socket.as_raw_fd(),
                packet.as_mut_ptr().cast(),
                packet.len(),
                libc::MSG_TRUNC,
                (&raw mut addr).cast(),
                &mut size,
            )
        };
        if n <= 0 || n as usize > packet.len() || size != addr_size
            || addr.nl_family != libc::AF_NETLINK as libc::sa_family_t
            || addr.nl_pid != 0 || addr.nl_groups != 0
        {
            return Err(ServiceUnavailable);
        }
        if receive(&packet[..n as usize], expected, &mut visit)? {
            return Ok(());
        }
    }
}

fn parse_link(data: &[u8], interface: &str) -> Result<Option<Link>> {
    let index = word(data, 4)?;
    let flags = word(data, 8)?;
    let mut name = None;
    let mut permanent = None;
    let mut current = None;
    let mut names = BTreeSet::new();
    let mut standalone = true;
    let mut mtu = None;
    attributes(data.get(16..).ok_or(ServiceUnavailable)?, |kind, value| {
        match kind {
            libc::IFLA_IFNAME => name = Some(string(value)?.to_owned()),
            libc::IFLA_ADDRESS => current = Some(value.to_vec()),
            IFLA_PERM_ADDRESS => permanent = Some(value.to_vec()),
            libc::IFLA_MTU => mtu = Some(word(value, 0)?),
            libc::IFLA_LINKINFO | libc::IFLA_MASTER => standalone = false,
            libc::IFLA_LINK if word(value, 0)? != index => standalone = false,
            IFLA_PROP_LIST => attributes(value, |kind, alt| {
                if kind == IFLA_ALT_IFNAME && !names.insert(string(alt)?.to_owned()) {
                    return Err(Conflict);
                }
                Ok(())
            })?,
            _ => {}
        }
        Ok(())
    })?;
    if name.ok_or(ServiceUnavailable)? != interface {
        return Ok(None);
    }
    if !standalone || index == 0 || index > i32::MAX as u32 || short(data, 2)? != 1
        || permanent != current || flags & (libc::IFF_SLAVE | libc::IFF_MASTER) as u32 != 0
    {
        return Err(Conflict);
    }
    let address = permanent.ok_or(Conflict)?;
    if address.len() != 6 || address[0] & 1 != 0 || address.iter().all(|b| *b == 0) {
        return Err(Conflict);
    }
    let mac: String = address.iter().map(|byte| format!("{byte:02x}")).collect();
    if !names.contains(&format!("niti-ready-{mac}")) {
        return Err(Conflict);
    }
    let selected = names.remove(&format!("niti-networkd-{mac}"));
    Ok(Some(Link {
        index, mac, selected, interface: interface.to_owned(), names,
        mtu: mtu.ok_or(Conflict)?, up: flags & libc::IFF_UP as u32 != 0,
    }))
}

fn route_clear(data: &[u8], index: u32) -> Result<()> {
    attributes(data.get(12..).ok_or(ServiceUnavailable)?, |kind, value| {
        match kind {
            libc::RTA_IIF | libc::RTA_OIF if word(value, 0)? == index => return Err(Conflict),
            RTA_NH_ID => return Err(Conflict),
            libc::RTA_MULTIPATH => {
                let mut hops = value;
                while !hops.is_empty() {
                    let len = short(hops, 0)? as usize;
                    let hop = word(hops, 4)?;
                    if hop == index || hop == 0 {
                        return Err(Conflict);
                    }
                    split(&mut hops, len, 8)?;
                }
            }
            _ => {}
        }
        Ok(())
    })
}

fn collect_dependencies(data: &[u8], dependencies: &mut BTreeSet<u32>) -> Result<()> {
    let index = word(data, 4)?;
    let mut parent = None;
    let mut remote = false;
    attributes(data.get(16..).ok_or(ServiceUnavailable)?, |kind, value| {
        match kind {
            libc::IFLA_LINK => parent = Some(word(value, 0)?),
            libc::IFLA_LINK_NETNSID => remote = true,
            libc::IFLA_MASTER => {
                dependencies.insert(word(value, 0)?);
            }
            _ => {}
        }
        Ok(())
    })?;
    if let Some(local) = parent.filter(|&id| !remote && id != index) {
        dependencies.insert(local);
    }
    Ok(())
}

fn snapshot(interface: &str) -> Result<Link> {
    let dump = libc::NLM_F_DUMP as u16;
    let mut found = None;
    let mut dependencies = BTreeSet::new();
    exchange(&request(libc::RTM_GETLINK, dump, &[0; 16]), Some(libc::RTM_NEWLINK), |data| {
        collect_dependencies(data, &mut dependencies)?;
        if let Some(link) = parse_link(data, interface)? {
            if found.replace(link).is_some() {
                return Err(Conflict);
            }
        }
        Ok(())
    })?;
    let link = found.ok_or(Conflict)?;
    if dependencies.contains(&link.index) {
        return Err(Conflict);
    }
    exchange(&request(libc::RTM_GETADDR, dump, &[0; 8]), Some(libc::RTM_NEWADDR), |data| {
        if word(data, 4)? == link.index { Err(Conflict) } else { Ok(()) }
    })?;
    for family in [libc::AF_INET, libc::AF_INET6] {
        let mut body = [0; 12];
        body[0] = family as u8;
        exchange(&request(libc::RTM_GETROUTE, dump, &body), Some(libc::RTM_NEWROUTE), |data| {
            route_clear(data, link.index)
        })?;
    }
    Ok(link)
}

pub(super) async fn inspect(interface: &str) -> Result<Link> {
    let interface = interface.to_owned();
    tokio::task::spawn_blocking(move || snapshot(&interface))
        .await
        .map_err(|_| ServiceUnavailable)?
}

fn selector_request(link: &Link, enabled: bool) -> Vec<u8> {
    let marker = format!("niti-networkd-{}\0", link.mac);
    let mut body = vec![0; 16];
    // Resolve the reserved readiness name under RTNL, never a reusable ifindex.
    let ready = format!("niti-ready-{}\0", link.mac);
    body.extend(attribute(IFLA_ALT_IFNAME, ready.as_bytes()));
    let name = attribute(IFLA_ALT_IFNAME, marker.as_bytes());
    body.extend(attribute(IFLA_PROP_LIST | libc::NLA_F_NESTED as u16, &name));
    let ack = libc::NLM_F_ACK as u16;
    if enabled {
        let create = (libc::NLM_F_EXCL | libc::NLM_F_CREATE | libc::NLM_F_APPEND) as u16;
        request(RTM_NEWLINKPROP, ack | create, &body)
    } else {
        request(RTM_DELLINKPROP, ack, &body)
    }
}

pub(super) async fn select(link: &Link, enabled: bool) -> Result<()> {
    let mut link = link.clone();
    tokio::task::spawn_blocking(move || {
        if enabled == link.selected || snapshot(&link.interface)? != link {
            return Err(Conflict);
        }
        exchange(&selector_request(&link, enabled), None, |_| Err(ServiceUnavailable))?;
        link.selected = enabled;
        if snapshot(&link.interface).map_err(|_| ServiceUnavailable)? != link {
            return Err(ServiceUnavailable);
        }
        Ok(())
    })
    .await
    .map_err(|_| ServiceUnavailable)?
}

#[cfg(test)]
mod tests;
