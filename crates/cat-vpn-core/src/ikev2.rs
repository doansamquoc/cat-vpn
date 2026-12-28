use crate::wireguard::validate_cidr;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::net::IpAddr;
use thiserror::Error;

pub const DEFAULT_IKEV2_PORT: u16 = 500;

#[derive(Debug, Error)]
pub enum IkeV2Error {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Invalid .sswan JSON profile: {0}")]
    InvalidFormat(String),
    #[error("Unsupported IKEv2 profile type: {0}")]
    UnsupportedType(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum IkeV2AuthMode {
    #[default]
    EapMschapv2,
    Psk,
    Certificate,
    EapTls,
}

impl IkeV2AuthMode {
    pub fn display_name(self) -> &'static str {
        match self {
            Self::EapMschapv2 => "EAP-MSCHAPv2 (Username & Password)",
            Self::Psk => "Pre-Shared Key (PSK)",
            Self::Certificate => "Certificate (IKEv2 Pubkey)",
            Self::EapTls => "EAP-TLS (Certificate)",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::EapMschapv2 => "EAP-MSCHAPv2",
            Self::Psk => "PSK",
            Self::Certificate => "Cert",
            Self::EapTls => "EAP-TLS",
        }
    }

    pub fn from_index(idx: u32) -> Self {
        match idx {
            1 => Self::Psk,
            2 => Self::Certificate,
            3 => Self::EapTls,
            _ => Self::EapMschapv2,
        }
    }

    pub fn to_index(self) -> u32 {
        match self {
            Self::EapMschapv2 => 0,
            Self::Psk => 1,
            Self::Certificate => 2,
            Self::EapTls => 3,
        }
    }

    pub fn needs_username_password(self) -> bool {
        matches!(self, Self::EapMschapv2)
    }

    pub fn needs_psk(self) -> bool {
        matches!(self, Self::Psk)
    }

    pub fn needs_client_cert(self) -> bool {
        matches!(self, Self::Certificate | Self::EapTls)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IkeV2Config {
    pub remote_host: String,
    #[serde(default = "default_ikev2_port")]
    pub remote_port: u16,
    #[serde(default)]
    pub remote_id: Option<String>,
    #[serde(default)]
    pub local_id: Option<String>,
    #[serde(default)]
    pub auth_mode: IkeV2AuthMode,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub ca_cert_pem: Option<String>,
    #[serde(default)]
    pub client_cert_pem: Option<String>,
    #[serde(default)]
    pub has_client_key: bool,
    #[serde(default)]
    pub has_psk: bool,
    #[serde(default = "default_remote_subnets")]
    pub remote_subnets: Vec<String>,
    #[serde(default)]
    pub dns_servers: Vec<String>,
    #[serde(default)]
    pub dns_search_domains: Vec<String>,
    #[serde(default)]
    pub mtu: Option<u16>,
    #[serde(default)]
    pub ike_proposals: Option<String>,
    #[serde(default)]
    pub esp_proposals: Option<String>,
    #[serde(default = "default_true")]
    pub mobike: bool,
    #[serde(default)]
    pub request_ipv6: bool,
}

fn default_ikev2_port() -> u16 {
    DEFAULT_IKEV2_PORT
}

fn default_remote_subnets() -> Vec<String> {
    vec!["0.0.0.0/0".to_string()]
}

fn default_true() -> bool {
    true
}

impl Default for IkeV2Config {
    fn default() -> Self {
        Self {
            remote_host: String::new(),
            remote_port: DEFAULT_IKEV2_PORT,
            remote_id: None,
            local_id: None,
            auth_mode: IkeV2AuthMode::EapMschapv2,
            username: None,
            ca_cert_pem: None,
            client_cert_pem: None,
            has_client_key: false,
            has_psk: false,
            remote_subnets: default_remote_subnets(),
            dns_servers: Vec::new(),
            dns_search_domains: Vec::new(),
            mtu: None,
            ike_proposals: None,
            esp_proposals: None,
            mobike: true,
            request_ipv6: false,
        }
    }
}

/// Returns true if the IKEv2 profile routes all IPv4 or IPv6 traffic through the tunnel.
pub fn is_full_tunnel_ikev2(cfg: &IkeV2Config) -> bool {
    if cfg.remote_subnets.is_empty() {
        return true;
    }
    cfg.remote_subnets
        .iter()
        .any(|cidr| matches!(cidr.trim(), "0.0.0.0/0" | "::/0"))
}

/// Validates an IKEv2 remote host (hostname or IP literal without whitespace/control chars).
pub fn validate_ikev2_host(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return false;
    }
    !trimmed
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == ',' || c == ';')
}

/// Validates an IKEv2 identity (`local_id` / `remote_id`): no control characters or newlines.
pub fn validate_ikev2_identity(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return false;
    }
    !trimmed.chars().any(|c| c.is_control())
}

/// Validates comma-separated strongSwan cipher proposals (e.g. `aes256-sha256-modp2048,default`).
pub fn validate_ikev2_proposals(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return false;
    }
    trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ',' | '.' | ' '))
}

/// Validates an IPv4 or IPv6 DNS server address.
pub fn validate_dns_server(value: &str) -> bool {
    value.trim().parse::<IpAddr>().is_ok()
}

/// Validates a DNS search domain name.
pub fn validate_search_domain(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return false;
    }
    !trimmed
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == ';' || c == ',')
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSswanImport {
    pub name: Option<String>,
    pub config: IkeV2Config,
    pub secrets: HashMap<String, String>,
    pub warnings: Vec<String>,
}

/// Parses a strongSwan Android `.sswan` JSON profile into an `IkeV2Config` and extracted secrets.
pub fn parse_sswan(raw: &str) -> Result<ParsedSswanImport, IkeV2Error> {
    let root: Value = serde_json::from_str(raw)
        .map_err(|e| IkeV2Error::InvalidFormat(format!("malformed JSON: {e}")))?;
    let obj = root
        .as_object()
        .ok_or_else(|| IkeV2Error::InvalidFormat("root must be a JSON object".into()))?;

    let remote_obj = obj
        .get("remote")
        .and_then(Value::as_object)
        .ok_or_else(|| IkeV2Error::InvalidFormat("missing 'remote' section".into()))?;
    let remote_host = remote_obj
        .get("addr")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| IkeV2Error::InvalidFormat("missing 'remote.addr'".into()))?
        .to_string();

    let remote_port = remote_obj
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|p| u16::try_from(p).ok())
        .filter(|&p| p > 0)
        .unwrap_or(DEFAULT_IKEV2_PORT);
    let remote_id = remote_obj
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let mut warnings = Vec::new();
    let mut secrets = HashMap::new();

    let ca_cert_pem = match remote_obj.get("cert").and_then(Value::as_str) {
        Some(raw_cert) if !raw_cert.trim().is_empty() => normalize_cert_to_pem(raw_cert),
        _ => None,
    };

    let profile_type = obj
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("ikev2-eap")
        .trim()
        .to_ascii_lowercase();
    let auth_mode = match profile_type.as_str() {
        "ikev2-eap" | "ikev2-byod-eap" => IkeV2AuthMode::EapMschapv2,
        "ikev2-cert" => IkeV2AuthMode::Certificate,
        "ikev2-cert-eap" => {
            warnings.push(
                "Profile type 'ikev2-cert-eap' mapped to EAP-TLS; verify certificate/auth settings."
                    .into(),
            );
            IkeV2AuthMode::EapTls
        }
        "ikev2-eap-tls" => IkeV2AuthMode::EapTls,
        "ikev2-psk" => IkeV2AuthMode::Psk,
        other => return Err(IkeV2Error::UnsupportedType(other.to_string())),
    };

    let local_obj = obj.get("local").and_then(Value::as_object);
    let auth_obj = obj.get("auth").and_then(Value::as_object);

    let local_id = local_obj
        .and_then(|l| l.get("id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let username = auth_obj
        .and_then(|a| a.get("user").or_else(|| a.get("username")))
        .or_else(|| local_obj.and_then(|l| l.get("user")))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    if let Some(pass) = auth_obj
        .and_then(|a| a.get("password"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        secrets.insert(
            crate::importer::SECRET_KEY_IKEV2_PASSWORD.to_string(),
            pass.to_string(),
        );
    }

    let mut has_psk = false;
    if let Some(psk) = auth_obj
        .and_then(|a| a.get("psk").or_else(|| a.get("secret")))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        secrets.insert(
            crate::importer::SECRET_KEY_IKEV2_PSK.to_string(),
            psk.to_string(),
        );
        has_psk = true;
    }

    let client_cert_pem = local_obj
        .and_then(|l| l.get("cert"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .and_then(normalize_cert_to_pem);

    let mut has_client_key = false;
    if let Some(key_pem) = local_obj
        .and_then(|l| l.get("key"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        secrets.insert(
            crate::importer::SECRET_KEY_IKEV2_CLIENT_KEY.to_string(),
            key_pem.to_string(),
        );
        has_client_key = true;
    }

    if local_obj.and_then(|l| l.get("p12")).is_some() {
        warnings.push(
            "Embedded PKCS#12 ('local.p12') is not automatically unpacked; export PEM client certificate and key and attach them in Edit Profile.".into(),
        );
    }

    let mut remote_subnets = Vec::new();
    if let Some(split) = obj.get("split-tunneling").and_then(Value::as_object) {
        if let Some(subnets) = split.get("subnets").and_then(Value::as_array) {
            for item in subnets {
                if let Some(cidr) = item.as_str().map(str::trim).filter(|s| validate_cidr(s)) {
                    remote_subnets.push(cidr.to_string());
                }
            }
        }
    }
    if remote_subnets.is_empty() {
        remote_subnets = default_remote_subnets();
    }

    let mut dns_servers = Vec::new();
    if let Some(dns_arr) = obj.get("dns-servers").and_then(Value::as_array) {
        for item in dns_arr {
            if let Some(ip) = item
                .as_str()
                .map(str::trim)
                .filter(|s| validate_dns_server(s))
            {
                dns_servers.push(ip.to_string());
            }
        }
    }

    let mtu = obj
        .get("mtu")
        .and_then(Value::as_u64)
        .and_then(|v| u16::try_from(v).ok())
        .filter(|&v| v >= 576);

    let proposals_obj = obj.get("proposals").and_then(Value::as_object);
    let ike_proposals = proposals_obj
        .and_then(|p| p.get("ike"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && validate_ikev2_proposals(s))
        .map(ToString::to_string);
    let esp_proposals = proposals_obj
        .and_then(|p| p.get("esp"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && validate_ikev2_proposals(s))
        .map(ToString::to_string);

    let name = obj
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let config = IkeV2Config {
        remote_host,
        remote_port,
        remote_id,
        local_id,
        auth_mode,
        username,
        ca_cert_pem,
        client_cert_pem,
        has_client_key,
        has_psk,
        remote_subnets,
        dns_servers,
        dns_search_domains: Vec::new(),
        mtu,
        ike_proposals,
        esp_proposals,
        mobike: true,
        request_ipv6: false,
    };

    Ok(ParsedSswanImport {
        name,
        config,
        secrets,
        warnings,
    })
}

fn normalize_cert_to_pem(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains("-----BEGIN ") {
        return Some(trimmed.to_string());
    }
    let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    if B64.decode(&compact).is_err() {
        return None;
    }
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in compact.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            pem.push_str(line);
            pem.push('\n');
        }
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    Some(pem)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::importer::{SECRET_KEY_IKEV2_PASSWORD, SECRET_KEY_IKEV2_PSK};

    #[test]
    fn detects_full_tunnel_vs_split_tunnel() {
        let full = IkeV2Config::default();
        assert!(is_full_tunnel_ikev2(&full));

        let split = IkeV2Config {
            remote_subnets: vec!["10.10.0.0/16".into(), "172.16.0.0/12".into()],
            ..Default::default()
        };
        assert!(!is_full_tunnel_ikev2(&split));

        let full_v6 = IkeV2Config {
            remote_subnets: vec!["10.10.0.0/16".into(), "::/0".into()],
            ..Default::default()
        };
        assert!(is_full_tunnel_ikev2(&full_v6));
    }

    #[test]
    fn parses_sswan_eap_profile_and_extracts_secrets() {
        let cert_b64 = B64.encode(b"fake-der-certificate-bytes");
        let raw = format!(
            r#"{{
                "name": "Corp IKEv2",
                "type": "ikev2-eap",
                "remote": {{
                    "addr": "vpn.corp.example",
                    "port": 4500,
                    "id": "vpn.corp.example",
                    "cert": "{cert_b64}"
                }},
                "local": {{
                    "id": "alice@corp.example"
                }},
                "auth": {{
                    "user": "alice",
                    "password": "s3cret-password"
                }},
                "split-tunneling": {{
                    "subnets": ["10.20.0.0/16", "192.168.50.0/24"]
                }},
                "dns-servers": ["10.20.0.53"],
                "mtu": 1380,
                "proposals": {{
                    "ike": "aes256-sha256-modp2048",
                    "esp": "aes256gcm16"
                }}
            }}"#
        );

        let parsed = parse_sswan(&raw).unwrap();
        assert_eq!(parsed.name.as_deref(), Some("Corp IKEv2"));
        assert_eq!(parsed.config.remote_host, "vpn.corp.example");
        assert_eq!(parsed.config.remote_port, 4500);
        assert_eq!(parsed.config.auth_mode, IkeV2AuthMode::EapMschapv2);
        assert_eq!(parsed.config.username.as_deref(), Some("alice"));
        assert_eq!(
            parsed
                .secrets
                .get(SECRET_KEY_IKEV2_PASSWORD)
                .map(String::as_str),
            Some("s3cret-password")
        );
        assert!(parsed
            .config
            .ca_cert_pem
            .as_deref()
            .unwrap()
            .contains("-----BEGIN CERTIFICATE-----"));
        assert_eq!(
            parsed.config.remote_subnets,
            vec!["10.20.0.0/16", "192.168.50.0/24"]
        );
        assert_eq!(parsed.config.dns_servers, vec!["10.20.0.53"]);
        assert_eq!(parsed.config.mtu, Some(1380));
        assert!(!is_full_tunnel_ikev2(&parsed.config));
    }

    #[test]
    fn parses_sswan_psk_and_warns_on_p12() {
        let raw = r#"{
            "type": "ikev2-psk",
            "remote": { "addr": "203.0.113.10" },
            "local": { "p12": "AAAA" },
            "auth": { "psk": "shared-secret" }
        }"#;
        let parsed = parse_sswan(raw).unwrap();
        assert_eq!(parsed.config.auth_mode, IkeV2AuthMode::Psk);
        assert!(parsed.config.has_psk);
        assert_eq!(
            parsed.secrets.get(SECRET_KEY_IKEV2_PSK).map(String::as_str),
            Some("shared-secret")
        );
        assert_eq!(parsed.warnings.len(), 1);
        assert!(parsed.warnings[0].contains("PKCS#12"));
    }

    #[test]
    fn rejects_invalid_hosts_and_proposals() {
        assert!(!validate_ikev2_host("vpn.example.com; rm -rf /"));
        assert!(!validate_ikev2_host("bad host"));
        assert!(validate_ikev2_host("vpn.example.com"));
        assert!(validate_ikev2_proposals("aes256-sha256-modp2048,default"));
        assert!(!validate_ikev2_proposals("aes256;evil"));
    }
}
