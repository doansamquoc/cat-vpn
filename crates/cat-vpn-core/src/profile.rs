use crate::ikev2::{
    validate_dns_server, validate_ikev2_host, validate_ikev2_identity, validate_ikev2_proposals,
    validate_search_domain, IkeV2Config,
};
use crate::protocol::{AuthMode, ThemePreference, TlsKeyMode, TransportProto, VpnProtocol};
use crate::wireguard::{validate_cidr, validate_endpoint, validate_wg_key, WireGuardConfig};
use serde::{Deserialize, Deserializer, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProfileSource {
    #[serde(alias = "imported_ovpn")]
    ImportedFile,
    #[default]
    Manual,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionPolicy {
    #[serde(default)]
    pub auto_connect_on_startup: bool,
    #[serde(default = "default_true")]
    pub auto_reconnect: bool,
    #[serde(default = "default_true")]
    pub reconnect_on_resume: bool,
    #[serde(default = "default_max_reconnect_attempts")]
    pub max_reconnect_attempts: u32,
}

fn default_max_reconnect_attempts() -> u32 {
    10
}

impl Default for ConnectionPolicy {
    fn default() -> Self {
        Self {
            auto_connect_on_startup: false,
            auto_reconnect: true,
            reconnect_on_resume: true,
            max_reconnect_attempts: default_max_reconnect_attempts(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenVpnConfig {
    pub remote_host: String,
    pub remote_port: u16,
    pub transport: TransportProto,
    #[serde(default)]
    pub auth_mode: AuthMode,
    #[serde(default)]
    pub auth_mode_user_set: bool,
    #[serde(default)]
    pub is_aws_saml: bool,
    #[serde(default)]
    pub sso_skip_initial_auth: bool,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub ca_cert_pem: Option<String>,
    #[serde(default)]
    pub client_cert_pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_key_pem: Option<String>,
    #[serde(default)]
    pub has_client_key: bool,
    #[serde(default)]
    pub tls_key_mode: TlsKeyMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_key_pem: Option<String>,
    #[serde(default)]
    pub has_tls_key: bool,
    #[serde(default)]
    pub tls_key_direction: Option<u8>,
    #[serde(default)]
    pub data_ciphers: Option<String>,
    #[serde(default)]
    pub custom_directives: String,
    #[serde(default)]
    pub raw_ovpn: Option<String>,
}

impl Default for OpenVpnConfig {
    fn default() -> Self {
        Self {
            remote_host: String::new(),
            remote_port: 1194,
            transport: TransportProto::Udp,
            auth_mode: AuthMode::WebAuthSaml,
            auth_mode_user_set: false,
            is_aws_saml: false,
            sso_skip_initial_auth: false,
            username: None,
            ca_cert_pem: None,
            client_cert_pem: None,
            client_key_pem: None,
            has_client_key: false,
            tls_key_mode: TlsKeyMode::None,
            tls_key_pem: None,
            has_tls_key: false,
            tls_key_direction: Some(1),
            data_ciphers: None,
            custom_directives: String::new(),
            raw_ovpn: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "protocol", content = "data", rename_all = "snake_case")]
pub enum ProtocolConfig {
    OpenVpn(OpenVpnConfig),
    WireGuard(WireGuardConfig),
    IkeV2(IkeV2Config),
}

impl OpenVpnConfig {
    pub(crate) fn effective_config(&self, source: ProfileSource) -> String {
        if source == ProfileSource::ImportedFile {
            if let Some(raw) = self.raw_ovpn.as_ref().filter(|s| !s.trim().is_empty()) {
                return raw.clone();
            }
        }
        crate::ovpn::generate_ovpn(self)
    }
}

impl ProtocolConfig {
    pub fn protocol(&self) -> VpnProtocol {
        match self {
            Self::OpenVpn(_) => VpnProtocol::OpenVpn,
            Self::WireGuard(_) => VpnProtocol::WireGuard,
            Self::IkeV2(_) => VpnProtocol::IkeV2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VpnProfile {
    pub id: Uuid,
    pub name: String,
    pub protocol: VpnProtocol,
    pub source: ProfileSource,
    pub config: ProtocolConfig,
    pub policy: ConnectionPolicy,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_connected_at: Option<u64>,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Deserialize)]
struct RawVpnProfile {
    id: Uuid,
    name: String,
    #[serde(default)]
    protocol: Option<VpnProtocol>,
    #[serde(default)]
    source: ProfileSource,
    #[serde(default)]
    config: Option<ProtocolConfig>,
    // Legacy OpenVPN-only field kept for backwards-compatible deserialization.
    #[serde(default)]
    openvpn: Option<OpenVpnConfig>,
    #[serde(default)]
    policy: ConnectionPolicy,
    #[serde(default)]
    pinned: bool,
    #[serde(default)]
    last_connected_at: Option<u64>,
    created_at: u64,
    updated_at: u64,
}

impl<'de> Deserialize<'de> for VpnProfile {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawVpnProfile::deserialize(deserializer)?;
        let config = if let Some(cfg) = raw.config {
            cfg
        } else if let Some(ovpn) = raw.openvpn {
            ProtocolConfig::OpenVpn(ovpn)
        } else {
            return Err(serde::de::Error::missing_field("config"));
        };
        let protocol = raw.protocol.unwrap_or_else(|| config.protocol());
        Ok(Self {
            id: raw.id,
            name: raw.name,
            protocol,
            source: raw.source,
            config,
            policy: raw.policy,
            pinned: raw.pinned,
            last_connected_at: raw.last_connected_at,
            created_at: raw.created_at,
            updated_at: raw.updated_at,
        })
    }
}

impl VpnProfile {
    pub fn new_manual(name: String, openvpn: OpenVpnConfig) -> Self {
        Self::new_manual_config(name, ProtocolConfig::OpenVpn(openvpn))
    }

    pub fn new_manual_config(name: String, config: ProtocolConfig) -> Self {
        let now = now_epoch_secs();
        Self {
            id: Uuid::new_v4(),
            name,
            protocol: config.protocol(),
            source: ProfileSource::Manual,
            config,
            policy: ConnectionPolicy::default(),
            pinned: false,
            last_connected_at: None,
            created_at: now,
            updated_at: now,
        }
    }

    pub fn new_imported(name: String, config: ProtocolConfig) -> Self {
        let now = now_epoch_secs();
        Self {
            id: Uuid::new_v4(),
            name,
            protocol: config.protocol(),
            source: ProfileSource::ImportedFile,
            config,
            policy: ConnectionPolicy::default(),
            pinned: false,
            last_connected_at: None,
            created_at: now,
            updated_at: now,
        }
    }

    pub fn openvpn(&self) -> Option<&OpenVpnConfig> {
        match &self.config {
            ProtocolConfig::OpenVpn(cfg) => Some(cfg),
            _ => None,
        }
    }

    pub fn openvpn_mut(&mut self) -> Option<&mut OpenVpnConfig> {
        match &mut self.config {
            ProtocolConfig::OpenVpn(cfg) => Some(cfg),
            _ => None,
        }
    }

    pub fn wireguard(&self) -> Option<&WireGuardConfig> {
        match &self.config {
            ProtocolConfig::WireGuard(cfg) => Some(cfg),
            _ => None,
        }
    }

    pub fn wireguard_mut(&mut self) -> Option<&mut WireGuardConfig> {
        match &mut self.config {
            ProtocolConfig::WireGuard(cfg) => Some(cfg),
            _ => None,
        }
    }

    pub fn ikev2(&self) -> Option<&IkeV2Config> {
        match &self.config {
            ProtocolConfig::IkeV2(cfg) => Some(cfg),
            _ => None,
        }
    }

    pub fn ikev2_mut(&mut self) -> Option<&mut IkeV2Config> {
        match &mut self.config {
            ProtocolConfig::IkeV2(cfg) => Some(cfg),
            _ => None,
        }
    }

    pub fn subtitle(&self) -> String {
        match &self.config {
            ProtocolConfig::OpenVpn(ovpn) => {
                let host = if ovpn.remote_host.trim().is_empty() {
                    "custom remote"
                } else {
                    ovpn.remote_host.trim()
                };
                format!(
                    "{} • {}:{} • {}",
                    self.protocol.display_name(),
                    host,
                    ovpn.remote_port,
                    ovpn.auth_mode.short_label()
                )
            }
            ProtocolConfig::WireGuard(wg) => {
                let endpoint = if wg.endpoint.trim().is_empty() {
                    "no endpoint"
                } else {
                    wg.endpoint.trim()
                };
                let addr = wg
                    .addresses
                    .first()
                    .map(String::as_str)
                    .unwrap_or("unassigned");
                format!("{} • {} • {}", self.protocol.display_name(), endpoint, addr)
            }
            ProtocolConfig::IkeV2(ike) => {
                let host = if ike.remote_host.trim().is_empty() {
                    "custom remote"
                } else {
                    ike.remote_host.trim()
                };
                format!(
                    "{} • {} • {}",
                    self.protocol.display_name(),
                    host,
                    ike.auth_mode.short_label()
                )
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSettings {
    #[serde(default)]
    pub theme: ThemePreference,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    #[serde(default = "default_true")]
    pub minimize_to_tray: bool,
    #[serde(default = "default_true")]
    pub notifications: bool,
    #[serde(default = "default_true")]
    pub default_auto_reconnect: bool,
    #[serde(default)]
    pub autostart_on_login: bool,
}

fn default_true() -> bool {
    true
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: ThemePreference::System,
            language: None,
            minimize_to_tray: true,
            notifications: true,
            default_auto_reconnect: true,
            autostart_on_login: false,
        }
    }
}

#[derive(Debug, Error)]
pub enum ValidationError {
    #[error("Profile name cannot be empty")]
    EmptyName,
    #[error("Server address cannot be empty")]
    EmptyRemoteHost,
    #[error("Server address contains invalid characters")]
    InvalidRemoteHost,
    #[error("Port must be between 1 and 65535")]
    InvalidPort,
    #[error("CA certificate is required for manual OpenVPN profiles")]
    MissingCaCert,
    #[error("Client certificate and private key are required for certificate authentication")]
    MissingClientCertOrKey,
    #[error("Imported .ovpn profile has empty configuration")]
    EmptyRawOvpn,
    #[error("At least one WireGuard interface address (CIDR) is required")]
    MissingWgAddress,
    #[error("Invalid WireGuard address or CIDR: {0}")]
    InvalidWgAddress(String),
    #[error("WireGuard peer public key must be valid 32-byte Base64")]
    InvalidWgPublicKey,
    #[error("Invalid WireGuard endpoint (expected host:port)")]
    InvalidWgEndpoint,
    #[error("Invalid WireGuard AllowedIPs CIDR: {0}")]
    InvalidWgAllowedIp(String),
    #[error("Invalid IKEv2 remote subnet CIDR: {0}")]
    InvalidIkeV2Subnet(String),
    #[error("Invalid IKEv2 DNS server address: {0}")]
    InvalidIkeV2Dns(String),
    #[error("Invalid IKEv2 identity value")]
    InvalidIkeV2Identity,
    #[error("Invalid IKEv2 cipher proposals")]
    InvalidIkeV2Proposals,
    #[error("Username is required for EAP-MSCHAPv2 authentication")]
    MissingIkeV2Username,
    #[error("Pre-shared key is required for PSK authentication")]
    MissingIkeV2Psk,
}

/// Validates profile fields before saving or connecting.
pub fn validate_profile(profile: &VpnProfile) -> Result<(), ValidationError> {
    if profile.name.trim().is_empty() {
        return Err(ValidationError::EmptyName);
    }

    match &profile.config {
        ProtocolConfig::OpenVpn(cfg) => {
            if profile.source == ProfileSource::ImportedFile {
                if cfg.raw_ovpn.as_deref().unwrap_or("").trim().is_empty() {
                    return Err(ValidationError::EmptyRawOvpn);
                }
                return Ok(());
            }

            let host = cfg.remote_host.trim();
            if host.is_empty() {
                return Err(ValidationError::EmptyRemoteHost);
            }
            if host.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(ValidationError::InvalidRemoteHost);
            }
            if cfg.remote_port == 0 {
                return Err(ValidationError::InvalidPort);
            }
            if cfg.ca_cert_pem.as_deref().unwrap_or("").trim().is_empty() {
                return Err(ValidationError::MissingCaCert);
            }
            if cfg.auth_mode.needs_client_cert()
                && (cfg
                    .client_cert_pem
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .is_empty()
                    || (!cfg.has_client_key
                        && cfg
                            .client_key_pem
                            .as_deref()
                            .unwrap_or("")
                            .trim()
                            .is_empty()))
            {
                return Err(ValidationError::MissingClientCertOrKey);
            }
            Ok(())
        }
        ProtocolConfig::WireGuard(wg) => {
            if wg.addresses.is_empty() {
                return Err(ValidationError::MissingWgAddress);
            }
            for addr in &wg.addresses {
                if !validate_cidr(addr) {
                    return Err(ValidationError::InvalidWgAddress(addr.clone()));
                }
            }
            if !validate_wg_key(&wg.peer_public_key) {
                return Err(ValidationError::InvalidWgPublicKey);
            }
            if !wg.endpoint.trim().is_empty() && !validate_endpoint(&wg.endpoint) {
                return Err(ValidationError::InvalidWgEndpoint);
            }
            for cidr in &wg.allowed_ips {
                if !validate_cidr(cidr) {
                    return Err(ValidationError::InvalidWgAllowedIp(cidr.clone()));
                }
            }
            Ok(())
        }
        ProtocolConfig::IkeV2(ike) => {
            let host = ike.remote_host.trim();
            if host.is_empty() {
                return Err(ValidationError::EmptyRemoteHost);
            }
            if !validate_ikev2_host(host) {
                return Err(ValidationError::InvalidRemoteHost);
            }
            if ike.remote_port == 0 {
                return Err(ValidationError::InvalidPort);
            }
            if let Some(ref rid) = ike.remote_id {
                if !rid.trim().is_empty() && !validate_ikev2_identity(rid) {
                    return Err(ValidationError::InvalidIkeV2Identity);
                }
            }
            if let Some(ref lid) = ike.local_id {
                if !lid.trim().is_empty() && !validate_ikev2_identity(lid) {
                    return Err(ValidationError::InvalidIkeV2Identity);
                }
            }
            if let Some(ref prop) = ike.ike_proposals {
                if !prop.trim().is_empty() && !validate_ikev2_proposals(prop) {
                    return Err(ValidationError::InvalidIkeV2Proposals);
                }
            }
            if let Some(ref prop) = ike.esp_proposals {
                if !prop.trim().is_empty() && !validate_ikev2_proposals(prop) {
                    return Err(ValidationError::InvalidIkeV2Proposals);
                }
            }
            for cidr in &ike.remote_subnets {
                if !validate_cidr(cidr) {
                    return Err(ValidationError::InvalidIkeV2Subnet(cidr.clone()));
                }
            }
            for dns in &ike.dns_servers {
                if !validate_dns_server(dns) {
                    return Err(ValidationError::InvalidIkeV2Dns(dns.clone()));
                }
            }
            for dom in &ike.dns_search_domains {
                if !validate_search_domain(dom) {
                    return Err(ValidationError::InvalidIkeV2Dns(dom.clone()));
                }
            }
            if ike.auth_mode.needs_username_password()
                && ike.username.as_deref().unwrap_or("").trim().is_empty()
            {
                return Err(ValidationError::MissingIkeV2Username);
            }
            if ike.auth_mode.needs_psk() && !ike.has_psk {
                return Err(ValidationError::MissingIkeV2Psk);
            }
            if ike.auth_mode.needs_client_cert()
                && (ike
                    .client_cert_pem
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .is_empty()
                    || !ike.has_client_key)
            {
                return Err(ValidationError::MissingClientCertOrKey);
            }
            Ok(())
        }
    }
}

pub fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;

    #[test]
    fn deserializes_legacy_openvpn_profile_json() {
        let legacy_json = r#"{
            "id": "550e8400-e29b-41d4-a716-446655440000",
            "name": "Legacy Office",
            "protocol": { "type": "open_vpn" },
            "source": "imported_ovpn",
            "openvpn": {
                "remote_host": "vpn.legacy.local",
                "remote_port": 1194,
                "transport": "udp",
                "auth_mode": "user_pass",
                "auth_mode_user_set": true,
                "is_aws_saml": false,
                "sso_skip_initial_auth": false,
                "raw_ovpn": "client\nremote vpn.legacy.local 1194\n"
            },
            "created_at": 100,
            "updated_at": 200
        }"#;

        let loaded: VpnProfile = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(loaded.name, "Legacy Office");
        assert_eq!(loaded.protocol, VpnProtocol::OpenVpn);
        assert_eq!(loaded.source, ProfileSource::ImportedFile);
        assert!(loaded.policy.auto_reconnect);
        assert!(loaded.policy.reconnect_on_resume);
        assert!(!loaded.pinned);
        assert_eq!(loaded.last_connected_at, None);
        assert_eq!(loaded.openvpn().unwrap().remote_host, "vpn.legacy.local");

        let mut pinned_recent = loaded;
        pinned_recent.pinned = true;
        pinned_recent.last_connected_at = Some(1_700_000_000);
        let round_trip: VpnProfile =
            serde_json::from_str(&serde_json::to_string(&pinned_recent).unwrap()).unwrap();
        assert!(round_trip.pinned);
        assert_eq!(round_trip.last_connected_at, Some(1_700_000_000));
    }

    #[test]
    fn validates_wireguard_profile() {
        let valid_pub = B64.encode([7_u8; 32]);
        let profile = VpnProfile::new_manual_config(
            "Home WG".into(),
            ProtocolConfig::WireGuard(WireGuardConfig {
                addresses: vec!["10.66.66.2/32".into()],
                peer_public_key: valid_pub,
                endpoint: "wg.example.com:51820".into(),
                allowed_ips: vec!["0.0.0.0/0".into(), "::/0".into()],
                ..Default::default()
            }),
        );
        assert!(validate_profile(&profile).is_ok());
        assert!(profile.subtitle().contains("WireGuard"));
        assert!(profile.subtitle().contains("wg.example.com:51820"));
    }

    #[test]
    fn validates_ikev2_profiles_across_auth_modes() {
        use crate::ikev2::{IkeV2AuthMode, IkeV2Config};

        let eap = VpnProfile::new_manual_config(
            "Corp IKEv2".into(),
            ProtocolConfig::IkeV2(IkeV2Config {
                remote_host: "vpn.corp.example".into(),
                auth_mode: IkeV2AuthMode::EapMschapv2,
                username: Some("alice".into()),
                ..Default::default()
            }),
        );
        assert!(validate_profile(&eap).is_ok());
        assert!(eap.subtitle().contains("IKEv2 / IPsec"));
        assert!(eap.subtitle().contains("EAP-MSCHAPv2"));

        let missing_psk = VpnProfile::new_manual_config(
            "Site PSK".into(),
            ProtocolConfig::IkeV2(IkeV2Config {
                remote_host: "203.0.113.5".into(),
                auth_mode: IkeV2AuthMode::Psk,
                has_psk: false,
                ..Default::default()
            }),
        );
        assert!(matches!(
            validate_profile(&missing_psk),
            Err(ValidationError::MissingIkeV2Psk)
        ));

        let missing_cert = VpnProfile::new_manual_config(
            "mTLS IKEv2".into(),
            ProtocolConfig::IkeV2(IkeV2Config {
                remote_host: "vpn.corp.example".into(),
                auth_mode: IkeV2AuthMode::Certificate,
                client_cert_pem: None,
                has_client_key: true,
                ..Default::default()
            }),
        );
        assert!(matches!(
            validate_profile(&missing_cert),
            Err(ValidationError::MissingClientCertOrKey)
        ));
    }
}
