use serde::{Deserialize, Serialize};
use std::fmt;

/// Extensible VPN protocol descriptor.
/// Keep `#[serde(tag = "type", rename_all = "snake_case")]` for backwards compatibility
/// with existing `profile.json` files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum VpnProtocol {
    #[default]
    OpenVpn,
    WireGuard,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtocolCapabilities {
    pub engine_id: &'static str,
    pub import_extensions: &'static [&'static str],
    pub supports_manual_form: bool,
    pub supports_interactive_auth: bool,
    pub supports_traffic_stats: bool,
    pub implemented: bool,
}

impl VpnProtocol {
    pub fn id(self) -> &'static str {
        match self {
            Self::OpenVpn => "openvpn",
            Self::WireGuard => "wireguard",
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        match id {
            "openvpn" => Some(Self::OpenVpn),
            "wireguard" => Some(Self::WireGuard),
            _ => None,
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            Self::OpenVpn => "OpenVPN",
            Self::WireGuard => "WireGuard",
        }
    }

    pub fn from_index(idx: u32) -> Self {
        match idx {
            1 => Self::WireGuard,
            _ => Self::OpenVpn,
        }
    }

    pub fn to_index(self) -> u32 {
        match self {
            Self::OpenVpn => 0,
            Self::WireGuard => 1,
        }
    }

    pub fn all_supported() -> &'static [VpnProtocol] {
        &[Self::OpenVpn, Self::WireGuard]
    }

    pub fn capabilities(self) -> ProtocolCapabilities {
        match self {
            Self::OpenVpn => ProtocolCapabilities {
                engine_id: "openvpn",
                import_extensions: &["ovpn"],
                supports_manual_form: true,
                supports_interactive_auth: true,
                supports_traffic_stats: true,
                implemented: true,
            },
            Self::WireGuard => ProtocolCapabilities {
                engine_id: "wireguard",
                import_extensions: &["conf"],
                supports_manual_form: true,
                supports_interactive_auth: false,
                supports_traffic_stats: true,
                implemented: true,
            },
        }
    }
}

impl fmt::Display for VpnProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.display_name())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    #[default]
    WebAuthSaml,
    UserPass,
    Certificate,
    UserPassCert,
}

impl AuthMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WebAuthSaml => "web_auth_saml",
            Self::UserPass => "user_pass",
            Self::Certificate => "certificate",
            Self::UserPassCert => "user_pass_cert",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::WebAuthSaml => "WEB_AUTH / SAML",
            Self::UserPass => "Username & Password",
            Self::Certificate => "Certificate (mTLS)",
            Self::UserPassCert => "User/Pass + Certificate",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::WebAuthSaml => "WEB_AUTH/SAML",
            Self::UserPass => "User/Pass",
            Self::Certificate => "mTLS",
            Self::UserPassCert => "User/Pass+Cert",
        }
    }

    pub fn from_index(idx: u32) -> Self {
        match idx {
            0 => Self::WebAuthSaml,
            1 => Self::UserPass,
            2 => Self::Certificate,
            _ => Self::UserPassCert,
        }
    }

    pub fn to_index(self) -> u32 {
        match self {
            Self::WebAuthSaml => 0,
            Self::UserPass => 1,
            Self::Certificate => 2,
            Self::UserPassCert => 3,
        }
    }

    pub fn needs_username_password(self) -> bool {
        matches!(self, Self::UserPass | Self::UserPassCert)
    }

    pub fn needs_client_cert(self) -> bool {
        matches!(self, Self::Certificate | Self::UserPassCert)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TransportProto {
    #[default]
    Udp,
    Tcp,
}

impl TransportProto {
    pub fn as_ovpn_str(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Udp => "UDP",
            Self::Tcp => "TCP",
        }
    }

    pub fn from_index(idx: u32) -> Self {
        match idx {
            1 => Self::Tcp,
            _ => Self::Udp,
        }
    }

    pub fn to_index(self) -> u32 {
        match self {
            Self::Udp => 0,
            Self::Tcp => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TlsKeyMode {
    #[default]
    None,
    TlsAuth,
    TlsCrypt,
}

impl TlsKeyMode {
    pub fn from_index(idx: u32) -> Self {
        match idx {
            1 => Self::TlsAuth,
            2 => Self::TlsCrypt,
            _ => Self::None,
        }
    }

    pub fn to_index(self) -> u32 {
        match self {
            Self::None => 0,
            Self::TlsAuth => 1,
            Self::TlsCrypt => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ThemePreference {
    #[default]
    System,
    Light,
    Dark,
}

impl ThemePreference {
    pub fn from_index(idx: u32) -> Self {
        match idx {
            1 => Self::Light,
            2 => Self::Dark,
            _ => Self::System,
        }
    }

    pub fn to_index(self) -> u32 {
        match self {
            Self::System => 0,
            Self::Light => 1,
            Self::Dark => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TrayIconPreference {
    #[default]
    Auto,
    White,
    Black,
}

impl TrayIconPreference {
    pub fn from_index(idx: u32) -> Self {
        match idx {
            1 => Self::White,
            2 => Self::Black,
            _ => Self::Auto,
        }
    }

    pub fn to_index(self) -> u32 {
        match self {
            Self::Auto => 0,
            Self::White => 1,
            Self::Black => 2,
        }
    }
}
