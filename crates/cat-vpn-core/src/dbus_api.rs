use serde::{Deserialize, Serialize};

pub const DBUS_BUS_NAME: &str = "io.github.catvpn.Helper";
pub const DBUS_OBJECT_PATH: &str = "/io/github/catvpn/Helper";
pub const DBUS_INTERFACE: &str = "io.github.catvpn.Helper";
pub const POLKIT_ACTION_ID: &str = "io.github.catvpn.manage";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionState {
    #[default]
    Disconnected,
    Connecting,
    WaitingForBrowserAuth,
    Connected,
    Reconnecting,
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
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct StatusSnapshot {
    pub state: ConnectionState,
    pub profile_id: Option<String>,
    pub profile_name: Option<String>,
    pub vpn_ip: Option<String>,
    pub connected_since_epoch: Option<u64>,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub auth_url: Option<String>,
    pub error_message: Option<String>,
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
