pub mod aws_saml;
pub mod mgmt_protocol;
pub mod openvpn;

use cat_vpn_core::{AuthPromptRequest, ConnectionState, LogEntry};
use thiserror::Error;
use tokio::sync::mpsc;

#[derive(Debug, Error)]
pub enum BackendError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Invalid OpenVPN configuration: {0}")]
    InvalidConfig(String),
    #[error("OpenVPN failed to start: {0}")]
    SpawnFailed(String),
    #[error("Management socket error: {0}")]
    Management(String),
    #[error("SAML authentication error: {0}")]
    Saml(String),
}

#[derive(Debug, Clone)]
pub struct StartParams {
    pub profile_id: String,
    pub profile_name: String,
    pub sso_skip_initial_auth: bool,
    pub raw_ovpn: String,
    pub saved_username: Option<String>,
    pub saved_password: Option<String>,
    pub saved_key_passphrase: Option<String>,
}

#[derive(Debug, Clone)]
pub enum BackendEvent {
    StateChanged {
        state: ConnectionState,
        vpn_ip: Option<String>,
        error_message: Option<String>,
    },
    WebAuthRequired {
        url: String,
    },
    AuthPromptRequired(AuthPromptRequest),
    StatsUpdated {
        bytes_in: u64,
        bytes_out: u64,
    },
    Log(LogEntry),
}

pub trait VpnBackend: Send + Sync {
    fn start(
        &self,
        params: StartParams,
        events: mpsc::UnboundedSender<BackendEvent>,
    ) -> impl std::future::Future<Output = Result<(), BackendError>> + Send;

    fn submit_auth(
        &self,
        request_id: String,
        username: String,
        secret: String,
    ) -> impl std::future::Future<Output = Result<(), BackendError>> + Send;

    fn stop(&self) -> impl std::future::Future<Output = Result<(), BackendError>> + Send;
}
