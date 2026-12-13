use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::errors::Error;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Profile {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub gateway: String,
    pub server_id: String,
    #[serde(default = "default_auth")]
    pub auth: String,
    #[serde(default)]
    pub local_id: String,
    #[serde(default)]
    pub cert_id: String,
    #[serde(default)]
    pub ca_id: String,
    #[serde(default)]
    pub eap_id: String,
    #[serde(default = "default_ike")]
    pub proposals_ike: String,
    #[serde(default = "default_esp")]
    pub proposals_esp: String,
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default)]
    pub remote_ts: Vec<String>,
    #[serde(default)]
    pub dns: Vec<String>,
    #[serde(default = "default_dpd")]
    pub dpd_delay: String,
    #[serde(default)]
    pub always_on: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eap_secret: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eap_secret_set: Option<bool>,
}

fn default_true() -> bool {
    true
}

fn default_auth() -> String {
    "cert".to_string()
}

fn default_ike() -> String {
    "aes256-sha256-modp2048".to_string()
}

fn default_esp() -> String {
    "aes256-sha256".to_string()
}

fn default_mode() -> String {
    "full".to_string()
}

fn default_dpd() -> String {
    "30s".to_string()
}

impl Profile {
    pub fn from_value(value: &Value) -> Result<Self, Error> {
        let mut profile: Profile =
            serde_json::from_value(value.clone()).map_err(|_| Error::InvalidArg)?;
        profile.id = match profile.id.is_empty() {
            true => slug(&profile.name),
            false => profile.id,
        };
        profile.normalise();
        Ok(profile)
    }

    fn normalise(&mut self) {
        self.name = self.name.trim().to_string();
        self.gateway = self.gateway.trim().to_string();
        self.server_id = self.server_id.trim().to_string();
        self.local_id = self.local_id.trim().to_string();
        self.eap_id = self.eap_id.trim().to_string();
        self.remote_ts = clean_list(self.remote_ts.clone());
        self.dns = clean_list(self.dns.clone());
        if self.id.is_empty() {
            self.id = slug(&self.name);
        }
    }

    pub fn validate(&self) -> Result<(), (Error, &'static str)> {
        crate::paths::check_id(&self.id)
            .map_err(|_| (Error::InvalidArg, "Недопустимый идентификатор профиля."))?;
        for value in [
            self.name.as_str(),
            self.gateway.as_str(),
            self.server_id.as_str(),
            self.local_id.as_str(),
            self.eap_id.as_str(),
            self.proposals_ike.as_str(),
            self.proposals_esp.as_str(),
            self.dpd_delay.as_str(),
        ] {
            if !is_renderable(value) {
                return Err((
                    Error::InvalidArg,
                    "Значение содержит недопустимые для конфигурации символы.",
                ));
            }
        }
        for value in self.remote_ts.iter().chain(self.dns.iter()) {
            if !is_renderable(value) {
                return Err((
                    Error::InvalidArg,
                    "Значение содержит недопустимые для конфигурации символы.",
                ));
            }
        }
        if self.gateway.is_empty() {
            return Err((Error::InvalidArg, "Не указан адрес шлюза VPN."));
        }
        if self.server_id.is_empty() {
            return Err((
                Error::InvalidArg,
                "Не указан идентификатор сервера: без него проверка подлинности VPN-сервера невозможна.",
            ));
        }
        if self.ca_id.is_empty() {
            return Err((
                Error::InvalidArg,
                "Не выбран удостоверяющий центр: без него проверка подлинности VPN-сервера невозможна.",
            ));
        }
        crate::paths::check_cert_id(&self.ca_id)
            .map_err(|_| (Error::InvalidArg, "Недопустимый идентификатор CA."))?;
        match self.auth.as_str() {
            "cert" | "eap-tls" => {}
            _ => {
                return Err((
                    Error::InvalidArg,
                    "Поддерживаются только клиентский сертификат и EAP-TLS.",
                ))
            }
        }
        if !self.cert_id.is_empty() {
            crate::paths::check_cert_id(&self.cert_id).map_err(|_| {
                (Error::InvalidArg, "Недопустимый идентификатор сертификата.")
            })?;
        } else {
            return Err((Error::InvalidArg, "Не выбран клиентский сертификат."));
        }
        match self.mode.as_str() {
            "full" => {}
            "split" => {
                if self.remote_ts.is_empty() {
                    return Err((
                        Error::InvalidArg,
                        "Для раздельного туннеля укажите хотя бы одну подсеть.",
                    ));
                }
            }
            _ => {
                return Err((
                    Error::InvalidArg,
                    "Режим туннеля должен быть full или split.",
                ))
            }
        }
        Ok(())
    }

    pub fn remote_ts_value(&self) -> String {
        let subnets: Vec<&str> = self
            .remote_ts
            .iter()
            .map(|item| item.trim())
            .filter(|item| !item.is_empty())
            .collect();
        match self.mode.as_str() {
            "full" => "0.0.0.0/0,::/0".to_string(),
            _ if subnets.is_empty() => "dynamic".to_string(),
            _ => subnets.join(","),
        }
    }

    pub fn render(&self) -> String {
        let connection = format!("niti-{}", self.id);
        let mut out = String::new();
        out.push_str(&format!("connections {{\n    {connection} {{\n"));
        for (key, value) in [
            ("name", self.name.as_str()),
            ("enabled", match self.enabled { true => "yes", false => "no" }),
            ("dns", self.dns.join(", ").as_str()),
            ("always_on", match self.always_on { true => "yes", false => "no" }),
        ] {
            out.push_str(&meta_line(key, value));
        }
        out.push_str("        version = 2\n");
        out.push_str(&format!("        remote_addrs = {}\n", self.gateway));
        out.push_str("        vips = 0.0.0.0, ::\n");
        out.push_str(&format!("        proposals = {}\n", self.proposals_ike));
        out.push_str("        mobike = yes\n");
        out.push_str("        fragmentation = yes\n");
        out.push_str("        send_cert = always\n");
        out.push_str(&format!("        dpd_delay = {}\n", self.dpd_delay));
        out.push_str(&format!("        rekey_time = {}\n", "4h"));

        out.push_str("\n        local {\n");
        match self.auth.as_str() {
            "eap-tls" => out.push_str("            auth = eap-tls\n"),
            _ => out.push_str("            auth = pubkey\n"),
        }
        out.push_str(&format!("            certs = {}\n", cert_file(&self.cert_id)));
        if !self.local_id.is_empty() {
            out.push_str(&format!("            id = {}\n", self.local_id));
        }
        if !self.eap_id.is_empty() {
            out.push_str(&format!("            eap_id = {}\n", self.eap_id));
        }
        out.push_str("        }\n");

        out.push_str("\n        remote {\n");
        out.push_str("            auth = pubkey\n");
        out.push_str(&format!("            id = {}\n", self.server_id));
        out.push_str(&format!("            cacerts = {}\n", cert_file(&self.ca_id)));
        out.push_str("        }\n");

        out.push_str(&format!("\n        children {{\n            {connection} {{\n"));
        out.push_str(&format!("                remote_ts = {}\n", self.remote_ts_value()));
        out.push_str(&format!("                esp_proposals = {}\n", self.proposals_esp));
        out.push_str("                dpd_action = clear\n");
        out.push_str("                start_action = none\n");
        out.push_str("            }\n        }\n");
        out.push_str("    }\n}\n");
        out
    }

    pub(crate) fn render_if_valid(&self) -> Result<String, (Error, &'static str)> {
        self.validate()?;
        Ok(self.render())
    }

    /// The EAP secret is kept in its own file so connection reloads never touch it.
    pub fn render_secrets(&self) -> Option<String> {
        if self.auth != "eap-tls" {
            return None;
        }
        let eap_id = match self.eap_id.is_empty() {
            true => &self.local_id,
            false => &self.eap_id,
        };
        if eap_id.is_empty() {
            return None;
        }
        Some(format!(
            "secrets {{\n    eap-{} {{\n        id = {eap_id}\n        secret = \"%any\"\n    }}\n}}\n",
            self.id
        ))
    }

    /// Parses a `niti-<id>.conf` the helper itself wrote. `None` means the text
    /// is not a single `connections { niti-<id> { ... } }` block.
    pub fn from_config(id: &str, text: &str) -> Option<Self> {
        let name = format!("niti-{id}");
        let root = crate::swanctl::Block::parse(text);
        let connection = root.block("connections")?.block(&name)?;

        let local = connection.block("local");
        let remote = connection.block("remote");
        let child = connection.block("children")?.block(&name)?;
        let meta = |key: &str| comment_value(connection.comments(), key);

        let remote_ts = match child.field("remote_ts") {
            None => Vec::new(),
            Some(value) if value.split(',').map(str::trim).eq(["0.0.0.0/0", "::/0"]) => {
                Vec::new()
            }
            Some(value) => split_list(value),
        };
        let mode = match remote_ts.is_empty() {
            true => "full".to_string(),
            false => "split".to_string(),
        };

        Some(Profile {
            id: id.to_string(),
            name: meta("name").unwrap_or(id).to_string(),
            enabled: meta("enabled") != Some("no"),
            gateway: connection.field("remote_addrs").unwrap_or_default().to_string(),
            server_id: remote
                .and_then(|block| block.field("id"))
                .unwrap_or_default()
                .to_string(),
            auth: match local.and_then(|block| block.field("auth")) {
                Some("eap-tls") => "eap-tls".to_string(),
                _ => default_auth(),
            },
            local_id: local
                .and_then(|block| block.field("id"))
                .unwrap_or_default()
                .to_string(),
            cert_id: local
                .and_then(|block| block.field("certs"))
                .map(cert_id)
                .unwrap_or_default(),
            ca_id: remote
                .and_then(|block| block.field("cacerts"))
                .map(cert_id)
                .unwrap_or_default(),
            eap_id: local
                .and_then(|block| block.field("eap_id"))
                .unwrap_or_default()
                .to_string(),
            proposals_ike: connection
                .raw("proposals")
                .map(str::to_string)
                .unwrap_or_else(default_ike),
            proposals_esp: child
                .raw("esp_proposals")
                .map(str::to_string)
                .unwrap_or_else(default_esp),
            mode,
            remote_ts,
            dns: meta("dns").map(split_list).unwrap_or_default(),
            dpd_delay: connection
                .raw("dpd_delay")
                .map(str::to_string)
                .unwrap_or_else(default_dpd),
            always_on: meta("always_on") == Some("yes"),
            eap_secret: None,
            eap_secret_set: None,
        })
    }

    pub fn summary(&self) -> Value {
        let mut value = serde_json::to_value(self).unwrap_or_else(|_| json!({}));
        if let Some(object) = value.as_object_mut() {
            object.remove("eap_secret");
        }
        value
    }
}

/// Values are written into `swanctl.conf` verbatim, so control characters and
/// block delimiters would let a value open or close sections.
fn is_renderable(value: &str) -> bool {
    value.chars().all(|ch| !ch.is_control() && !matches!(ch, '{' | '}' | '"'))
}

fn cert_file(cert_id: &str) -> String {
    format!("niti-{}.pem", cert_id.trim_start_matches("sha256:"))
}

/// settings without a strongSwan key are stored beside the connection block, so
/// a saved profile reads back exactly as the user entered it.
fn meta_line(key: &str, value: &str) -> String {
    format!("        # {key} = {}\n", value.replace(['\r', '\n'], " ").trim())
}

fn comment_value<'a>(comments: &'a [String], key: &str) -> Option<&'a str> {
    comments.iter().find_map(|comment| {
        let rest = comment.strip_prefix(key)?.trim_start();
        rest.strip_prefix('=').map(str::trim)
    })
}

fn split_list(value: &str) -> Vec<String> {
    clean_list(value.split(',').map(str::to_string).collect())
}

fn cert_id(files: &str) -> String {
    let first = files.split(',').map(str::trim).next().unwrap_or_default();
    match first.strip_prefix("niti-").and_then(|stem| stem.strip_suffix(".pem")) {
        Some(stem) => format!("sha256:{stem}"),
        None => String::new(),
    }
}

fn clean_list(items: Vec<String>) -> Vec<String> {
    items
        .into_iter()
        .map(|item| item.trim().to_string())
        .filter(|item| !item.is_empty())
        .collect()
}

fn slug(name: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in name.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
        if out.len() >= 40 {
            break;
        }
    }
    let trimmed = out.trim_end_matches('-').to_string();
    match trimmed.is_empty() {
        true => "vpn".to_string(),
        false => trimmed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Profile {
        Profile {
            id: "corp-vpn".into(),
            name: "Corporate VPN".into(),
            enabled: true,
            gateway: "vpn.example.com".into(),
            server_id: "vpn.example.com".into(),
            auth: "cert".into(),
            local_id: "user@example.com".into(),
            cert_id: format!("sha256:{}", "ab".repeat(32)),
            ca_id: format!("sha256:{}", "cd".repeat(32)),
            eap_id: String::new(),
            proposals_ike: default_ike(),
            proposals_esp: default_esp(),
            mode: "full".into(),
            remote_ts: vec![],
            dns: vec![],
            dpd_delay: default_dpd(),
            always_on: false,
            eap_secret: None,
            eap_secret_set: None,
        }
    }

    #[test]
    fn full_tunnel_uses_default_routes() {
        let profile = sample();
        let text = profile.render();
        assert!(text.contains("remote_ts = 0.0.0.0/0,::/0"));
    }

    #[test]
    fn split_tunnel_lists_only_given_subnets() {
        let mut profile = sample();
        profile.mode = "split".into();
        profile.remote_ts = vec!["10.0.0.0/8".into(), "  ".into()];
        assert!(profile.validate().is_ok());
        assert_eq!(profile.remote_ts_value(), "10.0.0.0/8");
    }

    #[test]
    fn split_tunnel_requires_a_subnet() {
        let mut profile = sample();
        profile.mode = "split".into();
        assert!(profile.validate().is_err());
    }

    #[test]
    fn requesting_a_virtual_ip_is_mandatory() {
        let text = sample().render();
        assert!(text.contains("vips = 0.0.0.0, ::"));
    }

    #[test]
    fn server_identity_and_ca_are_required() {
        let mut profile = sample();
        profile.server_id = String::new();
        assert!(profile.validate().is_err());
        let mut profile = sample();
        profile.ca_id = String::new();
        assert!(profile.validate().is_err());
    }

    #[test]
    fn eap_tls_uses_eap_auth_and_separate_secret_file() {
        let mut profile = sample();
        profile.auth = "eap-tls".into();
        profile.eap_id = "user@example.com".into();
        let text = profile.render();
        assert!(text.contains("auth = eap-tls"));
        assert!(!text.contains("secret ="));
        let secrets = profile.render_secrets().expect("secret file");
        assert!(secrets.contains("secret = \"%any\""));
    }

    #[test]
    fn cert_mode_never_writes_a_secret_file() {
        assert!(sample().render_secrets().is_none());
    }

    #[test]
    fn rejected_identifiers_do_not_reach_the_filesystem() {
        let mut profile = sample();
        profile.id = "../../etc/passwd".into();
        assert!(profile.validate().is_err());
    }

    #[test]
    fn values_that_would_inject_sections_are_rejected() {
        let mut server_id = sample();
        server_id.server_id = "vpn.example.com\n        }\n    }\n    evil {\n        cacerts = niti-evil.pem".into();
        assert_eq!(server_id.validate().unwrap_err().0, Error::InvalidArg);

        let mut name = sample();
        name.name = "Corp\n}\nconnections {".into();
        assert_eq!(name.validate().unwrap_err().0, Error::InvalidArg);

        let mut proposals = sample();
        proposals.proposals_ike = "aes256-sha256 { }".into();
        assert_eq!(proposals.validate().unwrap_err().0, Error::InvalidArg);
    }

    #[test]
    fn safe_profiles_still_validate_and_roundtrip() {
        for profile in [sample(), split_eap()] {
            assert!(profile.validate().is_ok());
            let parsed = Profile::from_config(&profile.id, &profile.render()).expect("parsed");
            assert_eq!(parsed, profile);
        }
    }

    #[test]
    fn ids_are_validated() {
        assert!(crate::paths::check_id("corp-vpn").is_ok());
        assert!(crate::paths::check_id("-leading").is_err());
        assert!(crate::paths::check_id("with space").is_err());
        assert!(crate::paths::check_id("").is_err());
        assert!(crate::paths::check_id("a/b").is_err());
    }

    #[test]
    fn missing_id_is_derived_from_the_name() {
        let value = json!({
            "name": "Corporate VPN!",
            "gateway": "vpn.example.com",
            "server_id": "vpn.example.com",
            "cert_id": format!("sha256:{}", "ab".repeat(32)),
            "ca_id": format!("sha256:{}", "cd".repeat(32)),
        });
        let profile = Profile::from_value(&value).expect("profile");
        assert_eq!(profile.id, "corporate-vpn");
    }

    fn split_eap() -> Profile {
        let mut profile = sample();
        profile.auth = "eap-tls".into();
        profile.eap_id = "eap@example.com".into();
        profile.mode = "split".into();
        profile.remote_ts = vec!["10.0.0.0/8".into(), "192.168.0.0/16".into()];
        profile.dns = vec!["10.10.0.1".into()];
        profile.dpd_delay = "60s".into();
        profile.always_on = true;
        profile.enabled = false;
        profile
    }

    #[test]
    fn rendered_profile_parses_back_to_the_same_settings() {
        let mut cert_with_eap_id = sample();
        cert_with_eap_id.eap_id = "identity@example.com".into();
        let mut minimal = sample();
        minimal.name = String::new();
        minimal.local_id = String::new();
        for profile in [sample(), split_eap(), cert_with_eap_id, minimal] {
            let parsed = Profile::from_config(&profile.id, &profile.render()).expect("parsed");
            assert_eq!(parsed, profile);
        }
    }

    #[test]
    fn empty_values_read_back_as_written() {
        let mut profile = sample();
        profile.proposals_ike = String::new();
        profile.proposals_esp = String::new();
        profile.dpd_delay = String::new();
        profile.remote_ts = vec!["10.0.0.0/8".into()];
        profile.mode = "split".into();
        let parsed = Profile::from_config(&profile.id, &profile.render()).expect("parsed");
        assert_eq!(parsed.proposals_ike, "");
        assert_eq!(parsed.proposals_esp, "");
        assert_eq!(parsed.dpd_delay, "");
    }

    #[test]
    fn rendered_config_stays_loadable_by_swanctl() {
        let text = split_eap().render();
        assert_eq!(text.matches('{').count(), text.matches('}').count());
        assert!(text.contains("start_action = none"));
        assert!(text.contains("remote_ts = 10.0.0.0/8,192.168.0.0/16"));
    }

    #[test]
    fn rendered_profile_hides_only_the_secret() {
        let mut profile = split_eap();
        profile.eap_secret = Some("s3cret".into());
        let parsed = Profile::from_config(&profile.id, &profile.render()).expect("parsed");
        assert_eq!(parsed.eap_secret, None);
        assert_eq!(parsed.summary().get("eap_secret"), None);
        assert_eq!(parsed.summary()["auth"], "eap-tls");
    }

    #[test]
    fn unparsable_config_yields_no_profile() {
        assert!(Profile::from_config("corp-vpn", "").is_none());
        assert!(Profile::from_config("corp-vpn", "garbage {{{ ]").is_none());
        assert!(Profile::from_config("other-vpn", &sample().render()).is_none());
        let truncated = sample().render().replace("children {", "");
        assert!(Profile::from_config("corp-vpn", &truncated).is_none());
    }

    #[test]
    fn full_tunnel_and_cert_auth_are_read_back() {
        let parsed = Profile::from_config("corp-vpn", &sample().render()).expect("parsed");
        assert_eq!(parsed.mode, "full");
        assert!(parsed.remote_ts.is_empty());
        assert_eq!(parsed.auth, "cert");
        assert_eq!(parsed.cert_id, sample().cert_id);
        assert_eq!(parsed.ca_id, sample().ca_id);
        assert!(parsed.eap_id.is_empty());
        assert_eq!(parsed.server_id, "vpn.example.com");
    }

    #[test]
    fn split_tunnel_and_eap_auth_are_read_back() {
        let profile = split_eap();
        let parsed = Profile::from_config(&profile.id, &profile.render()).expect("parsed");
        assert_eq!(parsed.mode, "split");
        assert_eq!(parsed.remote_ts, profile.remote_ts);
        assert_eq!(parsed.auth, "eap-tls");
        assert_eq!(parsed.eap_id, "eap@example.com");
        assert_eq!(parsed.dns, vec!["10.10.0.1".to_string()]);
        assert!(parsed.always_on);
        assert!(!parsed.enabled);
    }
}
