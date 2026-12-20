use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use thiserror::Error;

const FORBIDDEN_WG_DIRECTIVES: &[&str] = &["preup", "postup", "predown", "postdown", "saveconfig"];

#[derive(Debug, Error)]
pub enum WireGuardError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Invalid WireGuard configuration: {0}")]
    InvalidFormat(String),
    #[error("Invalid WireGuard key: {0}")]
    InvalidKey(String),
    #[error("Invalid WireGuard address or CIDR: {0}")]
    InvalidAddress(String),
    #[error("Invalid WireGuard endpoint: {0}")]
    InvalidEndpoint(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireGuardConfig {
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default)]
    pub dns_servers: Vec<String>,
    #[serde(default)]
    pub dns_search_domains: Vec<String>,
    #[serde(default)]
    pub mtu: Option<u16>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub peer_public_key: String,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default = "default_allowed_ips")]
    pub allowed_ips: Vec<String>,
    #[serde(default = "default_keepalive")]
    pub persistent_keepalive: Option<u16>,
    #[serde(default)]
    pub has_preshared_key: bool,
    #[serde(default)]
    pub raw_conf: Option<String>,
}

fn default_allowed_ips() -> Vec<String> {
    vec!["0.0.0.0/0".to_string(), "::/0".to_string()]
}

fn default_keepalive() -> Option<u16> {
    Some(25)
}

impl Default for WireGuardConfig {
    fn default() -> Self {
        Self {
            addresses: Vec::new(),
            dns_servers: Vec::new(),
            dns_search_domains: Vec::new(),
            mtu: None,
            listen_port: None,
            peer_public_key: String::new(),
            endpoint: String::new(),
            allowed_ips: default_allowed_ips(),
            persistent_keepalive: default_keepalive(),
            has_preshared_key: false,
            raw_conf: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedWireGuardImport {
    pub config: WireGuardConfig,
    pub private_key: String,
    pub preshared_key: Option<String>,
    pub stripped_directives: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedWireGuard {
    pub wg_setconf: String,
    pub addresses: Vec<String>,
    pub dns_servers: Vec<String>,
    pub dns_search_domains: Vec<String>,
    pub mtu: Option<u16>,
    pub allowed_ips: Vec<String>,
    pub endpoint: String,
    pub peer_public_key: String,
    pub stripped_directives: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    None,
    Interface,
    Peer,
}

/// Validates a Base64-encoded 32-byte WireGuard key.
pub fn validate_wg_key(key: &str) -> bool {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return false;
    }
    B64.decode(trimmed).is_ok_and(|bytes| bytes.len() == 32)
}

/// Validates an IPv4/IPv6 CIDR string (or plain IP address).
pub fn validate_cidr(cidr: &str) -> bool {
    let trimmed = cidr.trim();
    if trimmed.is_empty() {
        return false;
    }
    match trimmed.split_once('/') {
        Some((ip_str, prefix_str)) => {
            let Ok(ip) = ip_str.parse::<IpAddr>() else {
                return false;
            };
            let Ok(prefix) = prefix_str.parse::<u8>() else {
                return false;
            };
            match ip {
                IpAddr::V4(_) => prefix <= 32,
                IpAddr::V6(_) => prefix <= 128,
            }
        }
        None => trimmed.parse::<IpAddr>().is_ok(),
    }
}

/// Normalizes a plain IP to `/32` or `/128` CIDR while leaving valid CIDRs untouched.
pub fn normalize_cidr(cidr: &str) -> Result<String, WireGuardError> {
    let trimmed = cidr.trim();
    if !validate_cidr(trimmed) {
        return Err(WireGuardError::InvalidAddress(trimmed.to_string()));
    }
    if trimmed.contains('/') {
        Ok(trimmed.to_string())
    } else {
        match trimmed.parse::<IpAddr>() {
            Ok(IpAddr::V4(_)) => Ok(format!("{trimmed}/32")),
            Ok(IpAddr::V6(_)) => Ok(format!("{trimmed}/128")),
            Err(_) => Err(WireGuardError::InvalidAddress(trimmed.to_string())),
        }
    }
}

/// Validates a WireGuard endpoint (`host:port` or `[ipv6]:port`).
pub fn validate_endpoint(ep: &str) -> bool {
    let trimmed = ep.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let (host, port_str) = if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((h, after)) = rest.split_once(']') else {
            return false;
        };
        let Some(p) = after.strip_prefix(':') else {
            return false;
        };
        (h, p)
    } else {
        let Some((h, p)) = trimmed.rsplit_once(':') else {
            return false;
        };
        if h.contains(':') {
            return false;
        }
        (h, p)
    };
    if host.trim().is_empty() {
        return false;
    }
    matches!(port_str.parse::<u16>(), Ok(p) if p > 0)
}

/// Parses a WireGuard `.conf` file while stripping dangerous shell hooks
/// (`PreUp`, `PostUp`, `PreDown`, `PostDown`, `SaveConfig`).
pub fn parse_wg_conf(raw: &str) -> Result<ParsedWireGuardImport, WireGuardError> {
    let raw = raw.trim_start_matches('\u{feff}');
    let mut section = Section::None;
    let mut seen_peer = false;
    let mut cfg = WireGuardConfig {
        allowed_ips: Vec::new(),
        persistent_keepalive: None,
        ..Default::default()
    };
    let mut private_key = String::new();
    let mut preshared_key: Option<String> = None;
    let mut stripped_directives = Vec::new();

    for raw_line in raw.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        let line = line.split(';').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let name = line[1..line.len() - 1].trim().to_ascii_lowercase();
            section = match name.as_str() {
                "interface" => Section::Interface,
                "peer" => {
                    if seen_peer {
                        return Err(WireGuardError::InvalidFormat(
                            "Multiple [Peer] sections are not yet supported in a single profile"
                                .into(),
                        ));
                    }
                    seen_peer = true;
                    Section::Peer
                }
                _ => {
                    return Err(WireGuardError::InvalidFormat(format!(
                        "Unknown section [{name}]"
                    )));
                }
            };
            continue;
        }

        let Some((k, v)) = line.split_once('=') else {
            return Err(WireGuardError::InvalidFormat(format!(
                "Invalid config line: {line}"
            )));
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();

        if FORBIDDEN_WG_DIRECTIVES.contains(&key.as_str()) {
            stripped_directives.push(k.trim().to_string());
            continue;
        }

        match (section, key.as_str()) {
            (Section::Interface, "privatekey") => private_key = val.to_string(),
            (Section::Interface, "address") => {
                for item in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    cfg.addresses.push(normalize_cidr(item)?);
                }
            }
            (Section::Interface, "dns") => {
                for item in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    if item.parse::<IpAddr>().is_ok() {
                        cfg.dns_servers.push(item.to_string());
                    } else if !item.chars().any(|c| c.is_whitespace() || c.is_control()) {
                        cfg.dns_search_domains.push(item.to_string());
                    }
                }
            }
            (Section::Interface, "mtu") => {
                let mtu = val.parse::<u16>().map_err(|_| {
                    WireGuardError::InvalidFormat(format!("Invalid MTU value: {val}"))
                })?;
                if mtu < 576 {
                    return Err(WireGuardError::InvalidFormat(format!(
                        "MTU {mtu} is too small (minimum 576)"
                    )));
                }
                cfg.mtu = Some(mtu);
            }
            (Section::Interface, "listenport") => {
                let port = val.parse::<u16>().map_err(|_| {
                    WireGuardError::InvalidFormat(format!("Invalid ListenPort value: {val}"))
                })?;
                if port > 0 {
                    cfg.listen_port = Some(port);
                }
            }
            (Section::Interface, "table") => {
                stripped_directives.push(format!("{}={}", k.trim(), val));
            }
            (Section::Peer, "publickey") => cfg.peer_public_key = val.to_string(),
            (Section::Peer, "presharedkey") => {
                if !val.is_empty() {
                    preshared_key = Some(val.to_string());
                    cfg.has_preshared_key = true;
                }
            }
            (Section::Peer, "endpoint") => cfg.endpoint = val.to_string(),
            (Section::Peer, "allowedips") => {
                for item in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    cfg.allowed_ips.push(normalize_cidr(item)?);
                }
            }
            (Section::Peer, "persistentkeepalive") => {
                let secs = val.parse::<u16>().map_err(|_| {
                    WireGuardError::InvalidFormat(format!(
                        "Invalid PersistentKeepalive value: {val}"
                    ))
                })?;
                cfg.persistent_keepalive = if secs == 0 { None } else { Some(secs) };
            }
            (Section::None, _) => {
                return Err(WireGuardError::InvalidFormat(
                    "Directive found outside [Interface] or [Peer] section".into(),
                ));
            }
            _ => {
                stripped_directives.push(k.trim().to_string());
            }
        }
    }

    if !validate_wg_key(&private_key) {
        return Err(WireGuardError::InvalidKey(
            "Interface PrivateKey must be valid 32-byte Base64".into(),
        ));
    }
    if !validate_wg_key(&cfg.peer_public_key) {
        return Err(WireGuardError::InvalidKey(
            "Peer PublicKey must be valid 32-byte Base64".into(),
        ));
    }
    if let Some(ref psk) = preshared_key {
        if !validate_wg_key(psk) {
            return Err(WireGuardError::InvalidKey(
                "Peer PresharedKey must be valid 32-byte Base64".into(),
            ));
        }
    }
    if cfg.addresses.is_empty() {
        return Err(WireGuardError::InvalidAddress(
            "At least one Interface Address is required".into(),
        ));
    }
    if !cfg.endpoint.is_empty() && !validate_endpoint(&cfg.endpoint) {
        return Err(WireGuardError::InvalidEndpoint(cfg.endpoint.clone()));
    }
    if cfg.allowed_ips.is_empty() {
        cfg.allowed_ips = default_allowed_ips();
    }

    // Store sanitized human-readable config without inline private secrets.
    cfg.raw_conf = Some(generate_wg_conf(&cfg, None, None));

    Ok(ParsedWireGuardImport {
        config: cfg,
        private_key,
        preshared_key,
        stripped_directives,
    })
}

/// Generates a WireGuard `.conf` text representation. When `private_key` or
/// `preshared_key` is `None`, secret values are omitted so secrets stay in keyring.
pub fn generate_wg_conf(
    cfg: &WireGuardConfig,
    private_key: Option<&str>,
    preshared_key: Option<&str>,
) -> String {
    let mut lines = vec!["[Interface]".to_string()];
    if let Some(pk) = private_key.map(str::trim).filter(|s| !s.is_empty()) {
        lines.push(format!("PrivateKey = {pk}"));
    }
    if !cfg.addresses.is_empty() {
        lines.push(format!("Address = {}", cfg.addresses.join(", ")));
    }
    let mut dns_items = cfg.dns_servers.clone();
    dns_items.extend(cfg.dns_search_domains.iter().cloned());
    if !dns_items.is_empty() {
        lines.push(format!("DNS = {}", dns_items.join(", ")));
    }
    if let Some(mtu) = cfg.mtu {
        lines.push(format!("MTU = {mtu}"));
    }
    if let Some(port) = cfg.listen_port {
        lines.push(format!("ListenPort = {port}"));
    }

    lines.push(String::new());
    lines.push("[Peer]".to_string());
    lines.push(format!("PublicKey = {}", cfg.peer_public_key.trim()));
    if let Some(psk) = preshared_key.map(str::trim).filter(|s| !s.is_empty()) {
        lines.push(format!("PresharedKey = {psk}"));
    }
    if !cfg.endpoint.trim().is_empty() {
        lines.push(format!("Endpoint = {}", cfg.endpoint.trim()));
    }
    if !cfg.allowed_ips.is_empty() {
        lines.push(format!("AllowedIPs = {}", cfg.allowed_ips.join(", ")));
    }
    if let Some(ka) = cfg.persistent_keepalive {
        lines.push(format!("PersistentKeepalive = {ka}"));
    }

    let mut out = lines.join("\n");
    out.push('\n');
    out
}

/// Produces a strictly sanitized configuration split between `wg setconf` data
/// and interface/DNS/routing parameters for the privileged helper.
pub fn sanitize_wg_for_helper(
    cfg: &WireGuardConfig,
    private_key: &str,
    preshared_key: Option<&str>,
    fwmark: Option<u32>,
) -> Result<SanitizedWireGuard, WireGuardError> {
    let pk = private_key.trim();
    if !validate_wg_key(pk) {
        return Err(WireGuardError::InvalidKey(
            "Private key must be valid 32-byte Base64".into(),
        ));
    }
    let pubkey = cfg.peer_public_key.trim();
    if !validate_wg_key(pubkey) {
        return Err(WireGuardError::InvalidKey(
            "Peer public key must be valid 32-byte Base64".into(),
        ));
    }
    let psk_clean = match preshared_key.map(str::trim).filter(|s| !s.is_empty()) {
        Some(v) => {
            if !validate_wg_key(v) {
                return Err(WireGuardError::InvalidKey(
                    "Preshared key must be valid 32-byte Base64".into(),
                ));
            }
            Some(v.to_string())
        }
        None => None,
    };
    if cfg.addresses.is_empty() {
        return Err(WireGuardError::InvalidAddress(
            "At least one interface address is required".into(),
        ));
    }
    let mut addresses = Vec::with_capacity(cfg.addresses.len());
    for a in &cfg.addresses {
        addresses.push(normalize_cidr(a)?);
    }
    let mut allowed_ips = Vec::with_capacity(cfg.allowed_ips.len());
    for cidr in &cfg.allowed_ips {
        allowed_ips.push(normalize_cidr(cidr)?);
    }
    if allowed_ips.is_empty() {
        allowed_ips = default_allowed_ips();
    }
    let endpoint = cfg.endpoint.trim().to_string();
    if !endpoint.is_empty() && !validate_endpoint(&endpoint) {
        return Err(WireGuardError::InvalidEndpoint(endpoint));
    }
    let dns_servers: Vec<String> = cfg
        .dns_servers
        .iter()
        .map(|s| s.trim())
        .filter(|s| s.parse::<IpAddr>().is_ok())
        .map(String::from)
        .collect();
    let dns_search_domains: Vec<String> = cfg
        .dns_search_domains
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && !s.chars().any(|c| c.is_whitespace() || c.is_control()))
        .map(String::from)
        .collect();

    let mut setconf = vec!["[Interface]".to_string(), format!("PrivateKey = {pk}")];
    if let Some(port) = cfg.listen_port.filter(|p| *p > 0) {
        setconf.push(format!("ListenPort = {port}"));
    }
    if let Some(mark) = fwmark {
        setconf.push(format!("FwMark = {mark}"));
    }
    setconf.push(String::new());
    setconf.push("[Peer]".to_string());
    setconf.push(format!("PublicKey = {pubkey}"));
    if let Some(ref psk) = psk_clean {
        setconf.push(format!("PresharedKey = {psk}"));
    }
    if !endpoint.is_empty() {
        setconf.push(format!("Endpoint = {endpoint}"));
    }
    setconf.push(format!("AllowedIPs = {}", allowed_ips.join(", ")));
    if let Some(ka) = cfg.persistent_keepalive.filter(|k| *k > 0) {
        setconf.push(format!("PersistentKeepalive = {ka}"));
    }
    let mut wg_setconf = setconf.join("\n");
    wg_setconf.push('\n');

    Ok(SanitizedWireGuard {
        wg_setconf,
        addresses,
        dns_servers,
        dns_search_domains,
        mtu: cfg.mtu,
        allowed_ips,
        endpoint,
        peer_public_key: pubkey.to_string(),
        stripped_directives: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_key(seed: u8) -> String {
        B64.encode([seed; 32])
    }

    #[test]
    fn parses_valid_conf_and_strips_shell_hooks() {
        let priv_key = sample_key(1);
        let pub_key = sample_key(2);
        let psk = sample_key(3);
        let raw = format!(
            r#"
[Interface]
PrivateKey = {priv_key}
Address = 10.66.66.2/32, fd42:42:42::2/128
DNS = 1.1.1.1, 8.8.8.8, corp.local
MTU = 1420
PreUp = echo evil
PostUp = iptables -A FORWARD -i %i -j ACCEPT
PostDown = echo bye
SaveConfig = true

[Peer]
PublicKey = {pub_key}
PresharedKey = {psk}
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
"#
        );

        let parsed = parse_wg_conf(&raw).unwrap();
        assert_eq!(parsed.private_key, priv_key);
        assert_eq!(parsed.preshared_key.as_deref(), Some(psk.as_str()));
        assert_eq!(
            parsed.config.addresses,
            vec!["10.66.66.2/32", "fd42:42:42::2/128"]
        );
        assert_eq!(parsed.config.dns_servers, vec!["1.1.1.1", "8.8.8.8"]);
        assert_eq!(parsed.config.dns_search_domains, vec!["corp.local"]);
        assert_eq!(parsed.config.mtu, Some(1420));
        assert!(parsed.config.has_preshared_key);
        assert!(parsed
            .stripped_directives
            .iter()
            .any(|d| d.eq_ignore_ascii_case("PostUp")));
        assert!(parsed
            .stripped_directives
            .iter()
            .any(|d| d.eq_ignore_ascii_case("PreUp")));
        assert!(parsed
            .stripped_directives
            .iter()
            .any(|d| d.eq_ignore_ascii_case("SaveConfig")));
        // Stored sanitized raw_conf omits inline secrets
        assert!(!parsed
            .config
            .raw_conf
            .as_deref()
            .unwrap()
            .contains(&priv_key));
    }

    #[test]
    fn validates_keys_cidrs_and_endpoints() {
        assert!(validate_wg_key(&sample_key(9)));
        assert!(!validate_wg_key("not-a-key"));
        assert!(!validate_wg_key(&B64.encode([1_u8; 16])));

        assert!(validate_cidr("10.0.0.2/32"));
        assert!(validate_cidr("fd00::1/64"));
        assert!(validate_cidr("10.0.0.2"));
        assert!(!validate_cidr("10.0.0.2/33"));
        assert!(!validate_cidr("fd00::1/129"));
        assert!(!validate_cidr("invalid"));

        assert!(validate_endpoint("vpn.example.com:51820"));
        assert!(validate_endpoint("1.2.3.4:51820"));
        assert!(validate_endpoint("[2001:db8::1]:51820"));
        assert!(!validate_endpoint("vpn.example.com"));
        assert!(!validate_endpoint("vpn.example.com:0"));
        assert!(!validate_endpoint("bad host:51820"));
        assert!(!validate_endpoint("2001:db8::1:51820"));
    }

    #[test]
    fn sanitize_wg_for_helper_emits_pure_setconf() {
        let priv_key = sample_key(4);
        let pub_key = sample_key(5);
        let cfg = WireGuardConfig {
            addresses: vec!["10.8.0.2/24".into()],
            dns_servers: vec!["1.1.1.1".into()],
            mtu: Some(1400),
            peer_public_key: pub_key.clone(),
            endpoint: "gw.example.com:51820".into(),
            allowed_ips: vec!["0.0.0.0/0".into()],
            persistent_keepalive: Some(25),
            ..Default::default()
        };

        let sanitized = sanitize_wg_for_helper(&cfg, &priv_key, None, Some(51820)).unwrap();
        assert!(sanitized.wg_setconf.contains("PrivateKey ="));
        assert!(sanitized.wg_setconf.contains("FwMark = 51820"));
        assert!(sanitized.wg_setconf.contains(&pub_key));
        assert!(!sanitized.wg_setconf.contains("Address ="));
        assert!(!sanitized.wg_setconf.contains("DNS ="));
        assert!(!sanitized.wg_setconf.contains("MTU ="));
        assert!(!sanitized.wg_setconf.contains("PostUp"));
    }
}
