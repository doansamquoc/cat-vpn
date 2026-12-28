use crate::ikev2::IkeV2Config;
use crate::profile::{ConnectionPolicy, ProtocolConfig, VpnProfile};
use crate::protocol::VpnProtocol;
use crate::wireguard::WireGuardConfig;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use zeroize::Zeroize;

pub const DBUS_BUS_NAME: &str = "io.github.catvpn.Helper";
pub const DBUS_OBJECT_PATH: &str = "/io/github/catvpn/Helper";
pub const DBUS_INTERFACE: &str = "io.github.catvpn.Helper";
pub const POLKIT_ACTION_ID: &str = "io.github.catvpn.manage";
pub const POLKIT_ENGINE_ACTION_ID: &str = "io.github.catvpn.manage-engines";
pub const CONNECT_REQUEST_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionState {
    #[default]
    Disconnected,
    Connecting,
    WaitingForBrowserAuth,
    Connected,
    Reconnecting,
    Disconnecting,
    Error,
}

impl ConnectionState {
    pub fn display_title(self) -> &'static str {
        match self {
            Self::Disconnected => "Disconnected",
            Self::Connecting => "Connecting…",
            Self::WaitingForBrowserAuth => "Waiting for Browser Sign-in",
            Self::Connected => "Connected",
            Self::Reconnecting => "Reconnecting…",
            Self::Disconnecting => "Disconnecting…",
            Self::Error => "Connection Failed",
        }
    }

    pub fn is_active(self) -> bool {
        matches!(
            self,
            Self::Connecting
                | Self::WaitingForBrowserAuth
                | Self::Connected
                | Self::Reconnecting
                | Self::Disconnecting
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct StatusSnapshot {
    pub state: ConnectionState,
    #[serde(default)]
    pub session_id: u64,
    #[serde(default)]
    pub protocol: Option<VpnProtocol>,
    pub profile_id: Option<String>,
    pub profile_name: Option<String>,
    pub vpn_ip: Option<String>,
    #[serde(default)]
    pub interface_name: Option<String>,
    pub connected_since_epoch: Option<u64>,
    pub bytes_in: u64,
    pub bytes_out: u64,
    #[serde(default)]
    pub last_handshake_epoch: Option<u64>,
    #[serde(default)]
    pub reconnect_attempt: u32,
    pub auth_url: Option<String>,
    pub error_message: Option<String>,
    #[serde(default)]
    pub disconnect_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "protocol", content = "data", rename_all = "snake_case")]
pub enum ConnectPayload {
    OpenVpn {
        raw_ovpn: String,
        #[serde(default)]
        sso_skip_initial_auth: bool,
        #[serde(default)]
        saved_username: Option<String>,
    },
    WireGuard {
        config: WireGuardConfig,
    },
    IkeV2 {
        config: IkeV2Config,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectRequest {
    pub schema_version: u32,
    pub profile_id: String,
    pub profile_name: String,
    pub protocol: VpnProtocol,
    pub payload: ConnectPayload,
    #[serde(default)]
    pub secrets: HashMap<String, String>,
    #[serde(default)]
    pub policy: ConnectionPolicy,
    #[serde(default)]
    pub is_startup_auto_connect: bool,
}

impl ConnectRequest {
    pub fn from_profile(profile: &VpnProfile) -> Self {
        let payload = match &profile.config {
            ProtocolConfig::OpenVpn(cfg) => ConnectPayload::OpenVpn {
                raw_ovpn: cfg.effective_config(profile.source),
                sso_skip_initial_auth: cfg.sso_skip_initial_auth,
                saved_username: cfg.username.clone().filter(|s| !s.trim().is_empty()),
            },
            ProtocolConfig::WireGuard(config) => ConnectPayload::WireGuard {
                config: config.clone(),
            },
            ProtocolConfig::IkeV2(config) => ConnectPayload::IkeV2 {
                config: config.clone(),
            },
        };
        Self {
            schema_version: CONNECT_REQUEST_SCHEMA_VERSION,
            profile_id: profile.id.to_string(),
            profile_name: profile.name.clone(),
            protocol: profile.config.protocol(),
            payload,
            secrets: HashMap::new(),
            policy: profile.policy.clone(),
            is_startup_auto_connect: false,
        }
    }
}

impl Drop for ConnectRequest {
    fn drop(&mut self) {
        for val in self.secrets.values_mut() {
            val.zeroize();
        }
        if let ConnectPayload::OpenVpn { raw_ovpn, .. } = &mut self.payload {
            raw_ovpn.zeroize();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthPromptKind {
    UserPass,
    OtpChallenge,
    PrivateKeyPassphrase,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthPromptRequest {
    #[serde(default)]
    pub session_id: u64,
    pub request_id: String,
    pub kind: AuthPromptKind,
    pub prompt: String,
    pub echo: bool,
    pub username_prefill: Option<String>,
    pub state_id: Option<String>,
    #[serde(default)]
    pub can_skip_for_sso: bool,
    #[serde(default)]
    pub failed_previous: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    pub timestamp_secs: u64,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineProgressEvent {
    pub engine_id: String,
    pub action: String,
    pub line: String,
    pub done: bool,
    pub ok: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_snapshot_backwards_compatible_deserialize() {
        let legacy = r#"{
            "state": "connected",
            "profile_id": "id-1",
            "profile_name": "Work",
            "vpn_ip": "10.0.0.2",
            "connected_since_epoch": 123,
            "bytes_in": 100,
            "bytes_out": 200,
            "auth_url": null,
            "error_message": null
        }"#;
        let snap: StatusSnapshot = serde_json::from_str(legacy).unwrap();
        assert_eq!(snap.state, ConnectionState::Connected);
        assert_eq!(snap.session_id, 0);
        assert_eq!(snap.reconnect_attempt, 0);
        assert!(snap.protocol.is_none());
    }

    #[test]
    fn creates_engine_specific_payloads_for_imported_profiles() {
        let raw = "client\ndev tun\nremote example.test 1194\n";
        let profile = VpnProfile::new_imported(
            "Work".into(),
            ProtocolConfig::OpenVpn(crate::OpenVpnConfig {
                raw_ovpn: Some(raw.into()),
                username: Some("alice".into()),
                sso_skip_initial_auth: true,
                ..Default::default()
            }),
        );
        let req = ConnectRequest::from_profile(&profile);
        assert_eq!(req.protocol, VpnProtocol::OpenVpn);
        assert_eq!(
            req.payload,
            ConnectPayload::OpenVpn {
                raw_ovpn: raw.into(),
                saved_username: Some("alice".into()),
                sso_skip_initial_auth: true
            }
        );

        let config = WireGuardConfig {
            endpoint: "example.test:51820".into(),
            ..Default::default()
        };
        let profile =
            VpnProfile::new_imported("Work".into(), ProtocolConfig::WireGuard(config.clone()));
        let req = ConnectRequest::from_profile(&profile);
        assert_eq!(req.protocol, VpnProtocol::WireGuard);
        assert_eq!(req.payload, ConnectPayload::WireGuard { config });
        assert!(req.secrets.is_empty());
    }

    #[test]
    fn connect_request_round_trip() {
        let req = ConnectRequest {
            schema_version: CONNECT_REQUEST_SCHEMA_VERSION,
            profile_id: "abc".into(),
            profile_name: "Test WG".into(),
            protocol: VpnProtocol::WireGuard,
            payload: ConnectPayload::WireGuard {
                config: WireGuardConfig::default(),
            },
            secrets: HashMap::new(),
            policy: ConnectionPolicy::default(),
            is_startup_auto_connect: true,
        };
        let json = serde_json::to_string(&req).unwrap();
        let parsed: ConnectRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, req);

        // Legacy requests omitting `is_startup_auto_connect` default to false.
        let mut legacy_val: serde_json::Value = serde_json::from_str(&json).unwrap();
        legacy_val
            .as_object_mut()
            .unwrap()
            .remove("is_startup_auto_connect");
        let legacy: ConnectRequest = serde_json::from_value(legacy_val).unwrap();
        assert!(!legacy.is_startup_auto_connect);
    }
}
