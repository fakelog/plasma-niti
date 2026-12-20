use niti_core::{CredentialId, Profile, ProfileId};

pub(crate) fn make_test_profile(id: &str, name: &str) -> Profile {
    let cert_id = CredentialId::new(format!("sha256:{}", "a".repeat(64))).unwrap();
    let ca_id = CredentialId::new(format!("sha256:{}", "c".repeat(64))).unwrap();
    Profile {
        id: ProfileId::new(id.to_string()).unwrap(),
        name: name.to_string(),
        enabled: true,
        gateway: "vpn.example.com".to_string(),
        server_id: "vpn.example.com".to_string(),
        auth: "cert".to_string(),
        local_id: "user@example.com".to_string(),
        cert_id,
        ca_id,
        eap_id: String::new(),
        proposals_ike: "aes256-sha256-modp2048".to_string(),
        proposals_esp: "aes256-sha256".to_string(),
        mode: "full".to_string(),
        remote_ts: vec![],
        dns: vec![],
        dpd_delay: "30s".to_string(),
        always_on: false,
    }
}
