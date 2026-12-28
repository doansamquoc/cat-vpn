pub mod aws_saml;
pub mod ikev2;
pub mod mgmt_protocol;
pub mod openvpn;
pub mod vici;
pub mod wireguard;

use crate::dns_manager::DnsManager;
use cat_vpn_core::{AuthPromptRequest, ConnectRequest, ConnectionState, LogEntry, VpnProtocol};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::mpsc;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Error)]
pub enum BackendError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Invalid configuration: {0}")]
    FatalConfig(String),
    #[allow(dead_code)]
    #[error("Authentication rejected: {0}")]
    AuthRejected(String),
    #[error("Connection error: {0}")]
    Transient(String),
    #[error("Management socket error: {0}")]
    Management(String),
    #[error("SAML authentication error: {0}")]
    Saml(String),
    #[error("Unsupported VPN protocol: {0}")]
    UnsupportedProtocol(VpnProtocol),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEndReason {
    UserStopped,
    UnexpectedExit(String),
    FatalError(String),
    AuthFailed(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedSessionState {
    pub session_id: u64,
    pub protocol: VpnProtocol,
    pub profile_id: String,
    pub pid: Option<u32>,
    pub interface_name: Option<String>,
    pub started_at: u64,
}

#[derive(Debug, Clone)]
pub enum BackendEvent {
    StateChanged {
        state: ConnectionState,
        vpn_ip: Option<String>,
        interface_name: Option<String>,
        error_message: Option<String>,
    },
    WebAuthRequired {
        url: String,
    },
    AuthPromptRequired(AuthPromptRequest),
    StatsUpdated {
        bytes_in: u64,
        bytes_out: u64,
        last_handshake_epoch: Option<u64>,
    },
    ProcessStarted {
        pid: Option<u32>,
        interface_name: Option<String>,
    },
    Log(LogEntry),
    SessionEnded {
        reason: SessionEndReason,
    },
}

#[derive(Debug, Clone)]
pub struct SessionEvent {
    pub session_id: u64,
    pub event: BackendEvent,
}

pub trait DynVpnBackend: Send + Sync {
    fn protocol(&self) -> VpnProtocol;

    fn start(
        &self,
        session_id: u64,
        request: ConnectRequest,
        events: mpsc::UnboundedSender<SessionEvent>,
        dns: Arc<DnsManager>,
    ) -> BoxFuture<'_, Result<(), BackendError>>;

    fn submit_auth(
        &self,
        session_id: u64,
        request_id: String,
        username: String,
        secret: String,
    ) -> BoxFuture<'_, Result<(), BackendError>>;

    fn on_network_change(&self, session_id: u64) -> BoxFuture<'_, Result<(), BackendError>>;

    fn on_system_resume(&self, session_id: u64) -> BoxFuture<'_, Result<(), BackendError>>;

    fn stop(&self, session_id: u64) -> BoxFuture<'_, Result<(), BackendError>>;

    fn cleanup_orphan(
        &self,
        state: &PersistedSessionState,
        dns: Arc<DnsManager>,
    ) -> BoxFuture<'_, Result<(), BackendError>>;
}

pub struct BackendRegistry {
    backends: HashMap<VpnProtocol, Arc<dyn DynVpnBackend>>,
}

impl BackendRegistry {
    pub fn new() -> Self {
        Self {
            backends: HashMap::new(),
        }
    }

    pub fn builtin() -> Self {
        let mut registry = Self::new();
        for &protocol in VpnProtocol::all_supported() {
            let backend: Arc<dyn DynVpnBackend> = match protocol {
                VpnProtocol::OpenVpn => Arc::new(openvpn::OpenVpnBackend::new()),
                VpnProtocol::WireGuard => Arc::new(wireguard::WireGuardBackend::new()),
                VpnProtocol::IkeV2 => Arc::new(ikev2::IkeV2Backend::new()),
            };
            registry.register(backend);
        }
        registry
    }

    pub fn register(&mut self, backend: Arc<dyn DynVpnBackend>) {
        self.backends.insert(backend.protocol(), backend);
    }

    pub fn get(&self, proto: VpnProtocol) -> Option<Arc<dyn DynVpnBackend>> {
        self.backends.get(&proto).cloned()
    }

    #[allow(dead_code)]
    pub fn all(&self) -> Vec<Arc<dyn DynVpnBackend>> {
        self.backends.values().cloned().collect()
    }
}

impl Default for BackendRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_installable_engine_resolves_to_its_session_backend() {
        let registry = BackendRegistry::builtin();
        for manifest in cat_vpn_core::builtin_engines() {
            let protocol = VpnProtocol::from_id(&manifest.id).unwrap();
            assert_eq!(registry.get(protocol).unwrap().protocol(), protocol);
        }
    }
}
