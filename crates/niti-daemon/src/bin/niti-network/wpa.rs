use super::*;

use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

const CONTROL_KEY: &str = "__niti_control";
const WIFI_KEY: &str = "__niti_wifi";
const CONTROL_DIR: &str = "/run/wpa_supplicant";
const IO_TIMEOUT: Duration = Duration::from_millis(2000);
const MAX_REPLY: usize = 64 * 1024;

pub(crate) struct Bss {
    pub(crate) ssid: String,
    pub(crate) security: &'static str,
    pub(crate) signal: u64,
    pub(crate) connected: bool,
}

pub(crate) fn control_node(path: String) -> Node {
    Node {
        path,
        props: Props::from([
            (CONTROL_KEY.to_string(), true.into()),
            (WIFI_KEY.to_string(), true.into()),
        ]),
    }
}

pub(crate) fn is_control(node: &Node) -> bool {
    boolean(&node.props, CONTROL_KEY) == Some(true)
}

pub(crate) fn mark_wifi(node: &mut Node) {
    node.props.insert(WIFI_KEY.to_string(), true.into());
}

pub(crate) fn verified_wifi(node: &Node) -> bool {
    boolean(&node.props, WIFI_KEY) == Some(true)
}

pub(crate) fn is_wired(node: &Node) -> bool {
    !is_control(node) && text(&node.props, "Driver").is_some_and(|driver| driver == "wired")
}

pub(crate) fn positive_wifi(node: &Node) -> bool {
    !is_wired(node)
        && (verified_wifi(node)
            || is_control(node)
            || matches!(text(&node.props, "Driver"), Some("nl80211" | "wext")))
}

fn valid_interface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
}

fn interface_sysfs(name: &str) -> bool {
    if !valid_interface_name(name) {
        return false;
    }
    #[cfg(test)]
    {
        return TEST_CONFIG
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .as_ref()
            .is_some_and(|config| config.wireless.contains(name));
    }
    #[cfg(not(test))]
    {
        let root = std::path::Path::new("/sys/class/net").join(name);
        root.join("wireless").exists() || root.join("phy80211").exists()
    }
}

/// Positive Wi-Fi evidence only: a valid interface name with sysfs wireless
/// evidence, or a documented Wi-Fi supplicant driver. `Driver=wired` (802.1X)
/// and arbitrary non-wired drivers are never Wi-Fi.
pub(crate) fn wifi_node(node: &Node, iface: Option<&str>) -> bool {
    if is_wired(node) {
        return false;
    }
    let iface = match iface {
        Some(iface) if valid_interface_name(iface) => iface,
        _ => return false,
    };
    verified_wifi(node)
        || is_control(node)
        || interface_sysfs(iface)
        || matches!(text(&node.props, "Driver"), Some("nl80211" | "wext"))
}

pub(crate) fn link_wifi_node(node: &Node, iface: &str) -> bool {
    valid_interface_name(iface) && positive_wifi(node)
}

fn control_path(iface: &str) -> Option<std::path::PathBuf> {
    if !valid_interface_name(iface) {
        return None;
    }
    #[cfg(test)]
    {
        return TEST_CONFIG
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .as_ref()
            .and_then(|config| config.dir.clone())
            .map(|root| root.join(iface));
    }
    #[cfg(not(test))]
    {
        Some(std::path::Path::new(CONTROL_DIR).join(iface))
    }
}

static SOCKET_ID: AtomicU64 = AtomicU64::new(0);

struct Control {
    socket: UnixDatagram,
}

impl Control {
    fn open(iface: &str) -> Option<Self> {
        let path = control_path(iface)?;
        let id = SOCKET_ID.fetch_add(1, Ordering::Relaxed);
        let local = format!("niti-wpa-{}-{id}", std::process::id());
        let address = SocketAddr::from_abstract_name(local.as_bytes()).ok()?;
        let socket = UnixDatagram::bind_addr(&address).ok()?;
        socket.connect(path).ok()?;
        socket.set_read_timeout(Some(IO_TIMEOUT)).ok()?;
        socket.set_write_timeout(Some(IO_TIMEOUT)).ok()?;
        Some(Self { socket })
    }

    fn send(&self, command: &str) -> Option<()> {
        self.socket.send(command.as_bytes()).ok().map(|_| ())
    }

    fn recv_with_timeout(&self, timeout: Duration) -> Option<String> {
        self.socket.set_read_timeout(Some(timeout)).ok()?;
        let mut buffer = vec![0u8; MAX_REPLY];
        let read = self.socket.recv(&mut buffer).ok()?;
        if read == 0 {
            return None;
        }
        String::from_utf8(buffer[..read].to_vec()).ok()
    }

    fn recv(&self) -> Option<String> {
        self.recv_with_timeout(IO_TIMEOUT)
    }

    fn request(&self, command: &str) -> Option<String> {
        self.send(command)?;
        self.recv()
    }

    fn drain(&self) {
        if self.socket.set_nonblocking(true).is_err() {
            return;
        }
        let mut buffer = vec![0u8; MAX_REPLY];
        while self.socket.recv(&mut buffer).is_ok() {}
        let _ = self.socket.set_nonblocking(false);
    }
}

fn request(iface: &str, command: &str) -> Option<String> {
    Control::open(iface)?.request(command)
}

fn fields(iface: &str) -> Option<HashMap<String, String>> {
    let reply = request(iface, "STATUS")?;
    let mut values = HashMap::new();
    for line in reply.lines() {
        let (key, value) = line.split_once('=')?;
        values.insert(key.to_ascii_lowercase(), value.to_string());
    }
    if !values.contains_key("wpa_state") {
        return None;
    }
    Some(values)
}

pub(crate) fn standalone(iface: &str) -> Option<String> {
    if !interface_sysfs(iface) {
        return None;
    }
    fields(iface)?;
    control_path(iface).map(|path| path.to_string_lossy().into_owned())
}

pub(crate) fn status(iface: &str) -> Option<(String, bool)> {
    let values = fields(iface)?;
    let completed = values
        .get("wpa_state")
        .is_some_and(|state| state.eq_ignore_ascii_case("completed"));
    let ssid = values.get("ssid").cloned().unwrap_or_default();
    Some((ssid, completed))
}

fn security_from_flags(flags: &str) -> &'static str {
    let flags = flags.to_ascii_lowercase();
    if flags.contains("wpa3") || flags.contains("sae") {
        "wpa3"
    } else if flags.contains("wpa2") {
        "wpa2"
    } else if flags.contains("wpa") {
        "wpa"
    } else if flags.contains("wep") {
        "wep"
    } else {
        "open"
    }
}

pub(crate) fn parse_scan_results(text: &str, current_bssid: Option<&str>) -> Vec<Bss> {
    let current = current_bssid.map(|value| value.to_ascii_lowercase());
    let mut networks = Vec::new();
    for line in text.lines() {
        if line.is_empty() || line.starts_with("bssid") {
            continue;
        }
        let mut parts = line.splitn(5, '\t');
        let (Some(bssid), Some(_frequency), Some(signal), Some(flags), Some(ssid)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            continue;
        };
        if ssid.is_empty() {
            continue;
        }
        let Ok(rssi) = signal.trim().parse::<i32>() else {
            continue;
        };
        let signal = (2 * (rssi + 100)).clamp(0, 100) as u64;
        networks.push(Bss {
            ssid: ssid.to_string(),
            security: security_from_flags(flags),
            signal,
            connected: current
                .as_deref()
                .is_some_and(|current| current == bssid.to_ascii_lowercase()),
        });
    }
    networks.sort_by(|left, right| {
        right
            .connected
            .cmp(&left.connected)
            .then_with(|| right.signal.cmp(&left.signal))
    });
    let mut seen = HashSet::new();
    networks.retain(|network| seen.insert(network.ssid.clone()));
    networks
}

pub(crate) async fn scan(iface: &str, timeout: Duration) -> Res<Vec<Bss>> {
    let control = Control::open(iface).ok_or("scan_unavailable")?;
    let attached = control.request("ATTACH").ok_or("scan_unavailable")?;
    if attached.trim() != "OK" {
        return Err("scan_unavailable");
    }
    control.drain();
    let reply = request(iface, "SCAN").ok_or("scan_unavailable")?;
    if reply.trim() != "OK" {
        return Err("scan_unavailable");
    }
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err("scan_timeout");
        }
        let message = match control.recv_with_timeout(remaining.min(IO_TIMEOUT)) {
            Some(message) => message,
            None => {
                if tokio::time::Instant::now() >= deadline {
                    return Err("scan_timeout");
                }
                continue;
            }
        };
        if message.contains("CTRL-EVENT-SCAN-RESULTS") {
            let reply = request(iface, "SCAN_RESULTS").ok_or("scan_unavailable")?;
            let current = fields(iface).and_then(|values| values.get("bssid").cloned());
            return Ok(parse_scan_results(&reply, current.as_deref()));
        }
    }
}

pub(crate) fn disconnect(iface: &str) -> Res<()> {
    match request(iface, "DISCONNECT").as_deref().map(str::trim) {
        Some("OK") => Ok(()),
        _ => Err("provider_unavailable"),
    }
}

#[cfg(test)]
struct TestConfig {
    wireless: HashSet<String>,
    dir: Option<std::path::PathBuf>,
}

#[cfg(test)]
static TEST_CONFIG: std::sync::Mutex<Option<TestConfig>> = std::sync::Mutex::new(None);
#[cfg(test)]
static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
pub(crate) struct TestEnvGuard(std::sync::MutexGuard<'static, ()>);

#[cfg(test)]
pub(crate) fn test_env(wireless: &[&str], dir: Option<std::path::PathBuf>) -> TestEnvGuard {
    let guard = TEST_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    *TEST_CONFIG
        .lock()
        .unwrap_or_else(|error| error.into_inner()) = Some(TestConfig {
        wireless: wireless.iter().map(|name| (*name).to_string()).collect(),
        dir,
    });
    TestEnvGuard(guard)
}

#[cfg(test)]
impl Drop for TestEnvGuard {
    fn drop(&mut self) {
        *TEST_CONFIG
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = None;
        let _ = &self.0;
    }
}

#[cfg(test)]
pub(crate) mod tests;
