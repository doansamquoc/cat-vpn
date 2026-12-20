use crate::protocol::{
    AuthMode, ThemePreference, TlsKeyMode, TransportProto, TrayIconPreference, VpnProtocol,
};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProfileSource {
    ImportedOvpn,
    #[default]
    Manual,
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
    #[serde(default)]
    pub client_key_pem: Option<String>,
    #[serde(default)]
    pub tls_key_mode: TlsKeyMode,
    #[serde(default)]
    pub tls_key_pem: Option<String>,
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
            tls_key_mode: TlsKeyMode::None,
            tls_key_pem: None,
            tls_key_direction: Some(1),
            data_ciphers: None,
            custom_directives: String::new(),
            raw_ovpn: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnProfile {
    pub id: Uuid,
    pub name: String,
    #[serde(default)]
    pub protocol: VpnProtocol,
    #[serde(default)]
    pub source: ProfileSource,
    pub openvpn: OpenVpnConfig,
    pub created_at: u64,
    pub updated_at: u64,
}

impl VpnProfile {
    pub fn new_manual(name: String, openvpn: OpenVpnConfig) -> Self {
        let now = now_epoch_secs();
        Self {
            id: Uuid::new_v4(),
            name,
            protocol: VpnProtocol::OpenVpn,
            source: ProfileSource::Manual,
            openvpn,
            created_at: now,
            updated_at: now,
        }
    }

    pub fn subtitle(&self) -> String {
        let host = if self.openvpn.remote_host.trim().is_empty() {
            "custom remote"
        } else {
            self.openvpn.remote_host.trim()
        };
        format!(
            "{} • {}:{} • {}",
            self.protocol.display_name(),
            host,
            self.openvpn.remote_port,
            self.openvpn.auth_mode.short_label()
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSettings {
    #[serde(default)]
    pub theme: ThemePreference,
    #[serde(default)]
    pub tray_icon: TrayIconPreference,
    #[serde(default = "default_true")]
    pub minimize_to_tray: bool,
    #[serde(default = "default_true")]
    pub notifications: bool,
    #[serde(default)]
    pub auto_connect_on_startup: bool,
    #[serde(default)]
    pub autostart_on_login: bool,
    #[serde(default)]
    pub last_profile_id: Option<Uuid>,
}

fn default_true() -> bool {
    true
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: ThemePreference::System,
            tray_icon: TrayIconPreference::Auto,
            minimize_to_tray: true,
            notifications: true,
            auto_connect_on_startup: false,
            autostart_on_login: false,
            last_profile_id: None,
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
}

/// Validates profile fields before saving or connecting.
pub fn validate_profile(profile: &VpnProfile) -> Result<(), ValidationError> {
    if profile.name.trim().is_empty() {
        return Err(ValidationError::EmptyName);
    }
    let cfg = &profile.openvpn;
    if profile.source == ProfileSource::ImportedOvpn {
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
            || cfg
                .client_key_pem
                .as_deref()
                .unwrap_or("")
                .trim()
                .is_empty())
    {
        return Err(ValidationError::MissingClientCertOrKey);
    }
    Ok(())
}

pub fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
