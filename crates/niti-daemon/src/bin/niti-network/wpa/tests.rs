use super::*;

#[tokio::test]
async fn control_datagrams_confirm_repeat_and_empty_scans() {
    let dir = tempfile::tempdir().unwrap();
    let iface = "wifi-fixture";
    let _env = test_env(&[iface], Some(dir.path().to_owned()));
    let server = UnixDatagram::bind(dir.path().join(iface)).unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let stub = std::thread::spawn(move || {
        let mut data = [0; 256];
        let answer = |command: &str, reply: &str, data: &mut [u8]| {
            let (len, sender) = server.recv_from(data).unwrap();
            assert_eq!(&data[..len], command.as_bytes());
            server.send_to_addr(reply.as_bytes(), &sender).unwrap();
            sender
        };
        let connected = "wpa_state=COMPLETED\nssid=Lab\nbssid=02:00:00:00:00:02\n";
        answer("STATUS", connected, &mut data);
        answer("STATUS", connected, &mut data);
        let rows = "02:00:00:00:00:01\t2412\t-40\t[ESS]\tLab\n02:00:00:00:00:02\t2412\t-70\t[WPA2-PSK]\tLab\n";
        for result in [
            rows,
            rows,
            "bssid / frequency / signal level / flags / ssid\n",
        ] {
            let monitor = answer("ATTACH", "OK\n", &mut data);
            answer("SCAN", "OK\n", &mut data);
            server
                .send_to_addr(b"<3>CTRL-EVENT-SCAN-RESULTS", &monitor)
                .unwrap();
            answer("SCAN_RESULTS", result, &mut data);
            answer("STATUS", connected, &mut data);
        }
        answer("DISCONNECT", "OK\n", &mut data);
    });
    assert!(standalone("eth-fixture").is_none());
    assert!(standalone(iface).is_some());
    assert_eq!(status(iface), Some(("Lab".into(), true)));
    for _ in 0..2 {
        let nets = scan(iface, Duration::from_secs(5)).await.unwrap();
        assert_eq!(nets.len(), 1);
        assert!(nets[0].connected);
        assert_eq!(nets[0].security, "wpa2");
    }
    assert!(scan(iface, Duration::from_secs(5))
        .await
        .unwrap()
        .is_empty());
    disconnect(iface).unwrap();
    stub.join().unwrap();
}
