use super::*;
use private_bus::PrivateBus;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use zbus::{connection::Builder, interface, OwnedObjectPath};

#[test]
fn stdin_is_bounded_without_truncating_utf8() {
    let input = "я".repeat(2048);
    assert!(password(input.as_bytes()).is_ok_and(|p| p == input));
    assert!(password("x".repeat(4097).as_bytes()).is_err());
    for bad in [b"\0".as_slice(), b"\r", b"\n", b"\xff"] {
        assert!(password(bad).is_err());
    }
}

pub(crate) struct Manager;
pub(crate) const DEVICE: &str = "/org/freedesktop/NetworkManager/Devices/9";

#[test]
fn supplied_input_reaches_the_authorized_writer_and_closes_it() {
    let (mut reader, writer) = std::os::unix::net::UnixStream::pair().unwrap();
    let input = "я".repeat(2048);
    send_psk(writer.into(), &input).unwrap();
    let mut received = Vec::new();
    reader.read_to_end(&mut received).unwrap();
    assert!(received == input.as_bytes());
}

#[test]
fn saved_psk_is_requested_explicitly_from_the_authorized_broker() {
    let (mut reader, writer) = std::os::unix::net::UnixStream::pair().unwrap();
    send_psk(writer.into(), "").unwrap();
    let mut received = Vec::new();
    reader.read_to_end(&mut received).unwrap();
    assert!(received == [0]);
}

#[interface(name = "org.freedesktop.NetworkManager")]
impl Manager {
    fn get_devices(&self) -> Vec<OwnedObjectPath> {
        vec![DEVICE.try_into().unwrap()]
    }
}

pub(crate) struct Device(pub(crate) Arc<AtomicUsize>);

#[interface(name = "org.freedesktop.NetworkManager.Device")]
impl Device {
    #[zbus(property)]
    fn interface(&self) -> &str {
        "wlan9"
    }

    #[zbus(property)]
    fn device_type(&self) -> u32 {
        2
    }

    #[zbus(property)]
    fn managed(&self) -> bool {
        true
    }

    #[zbus(property)]
    fn state(&self) -> u32 {
        if self.0.load(Ordering::SeqCst) == 0 {
            100
        } else {
            30
        }
    }

    fn disconnect(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

struct Networkd;
const LINK: &str = "/org/freedesktop/network1/link/_39";

#[interface(name = "org.freedesktop.network1.Manager")]
impl Networkd {
    fn list_links(&self) -> Vec<(i32, String, OwnedObjectPath)> {
        vec![(9, "wlan9".into(), LINK.try_into().unwrap())]
    }
}

struct NetworkdLink(Arc<AtomicBool>);

#[interface(name = "org.freedesktop.network1.Link")]
impl NetworkdLink {
    #[zbus(property)]
    fn administrative_state(&self) -> &str {
        if self.0.load(Ordering::SeqCst) {
            "configured"
        } else {
            "unmanaged"
        }
    }
}

#[tokio::test]
async fn dispatch_to_only_the_selected_device_and_refuse_conflict() {
    let private = PrivateBus::start();
    let address = private.address();
    let writes = Arc::new(AtomicUsize::new(0));
    let managed = Arc::new(AtomicBool::new(false));
    let nm = Builder::address(address.as_str()).build().await.unwrap();
    nm.object_server()
        .at("/org/freedesktop/NetworkManager", Manager)
        .await
        .unwrap();
    nm.object_server()
        .at(DEVICE, Device(writes.clone()))
        .await
        .unwrap();
    nm.request_name(NM).await.unwrap();
    let networkd = Builder::address(address.as_str()).build().await.unwrap();
    networkd
        .object_server()
        .at("/org/freedesktop/network1", Networkd)
        .await
        .unwrap();
    networkd
        .object_server()
        .at(LINK, NetworkdLink(managed.clone()))
        .await
        .unwrap();
    networkd.request_name(NETD).await.unwrap();
    let bus = Builder::address(address.as_str()).build().await.unwrap();
    let status = dispatch(&bus, &["network_status".into()], "")
        .await
        .unwrap();
    let link = &status["links"][0];
    assert_eq!(link["name"], "wlan9");
    let binding = link["binding"].as_str().unwrap();
    assert!(!binding.is_empty());
    let mut request = [
        "link_action".into(),
        "renew".into(),
        "wlan9".into(),
        binding.into(),
    ];
    assert_eq!(dispatch(&bus, &request, "").await, Err("renew_unsupported"));
    request[1] = "down".into();
    request[3].push('!');
    assert_eq!(dispatch(&bus, &request, "").await, Err("owner_changed"));
    assert_eq!(writes.load(Ordering::SeqCst), 0);
    let args = ["wifi_disconnect".into(), "wlan9".into()];
    assert_eq!(dispatch(&bus, &args, "").await.unwrap()["success"], true);
    assert_eq!(writes.load(Ordering::SeqCst), 1);
    managed.store(true, Ordering::SeqCst);
    assert_eq!(dispatch(&bus, &args, "").await, Err("owner_conflict"));
    assert_eq!(writes.load(Ordering::SeqCst), 1);
}
