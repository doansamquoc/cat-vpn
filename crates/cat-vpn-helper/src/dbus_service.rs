use crate::package_manager::{detect_all_engines, execute_engine_action};
use crate::polkit::check_caller_authorized;
use crate::session_manager::{SessionEventSink, SessionManager};
use cat_vpn_core::{
    AuthPromptRequest, ConnectPayload, ConnectRequest, ConnectionPolicy, EngineProgressEvent,
    LogEntry, StatusSnapshot, VpnProtocol, CONNECT_REQUEST_SCHEMA_VERSION,
};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use zbus::object_server::SignalContext;
use zbus::{interface, message::Header, Connection};

pub struct DbusEventSink {
    conn: Connection,
}

impl DbusEventSink {
    pub fn new(conn: Connection) -> Arc<Self> {
        Arc::new(Self { conn })
    }
}

impl SessionEventSink for DbusEventSink {
    fn on_status_changed(&self, snapshot: StatusSnapshot) {
        let conn = self.conn.clone();
        tokio::spawn(async move {
            if let (Ok(ctxt), Ok(json)) = (
                SignalContext::new(&conn, cat_vpn_core::DBUS_OBJECT_PATH),
                serde_json::to_string(&snapshot),
            ) {
                let _ = HelperService::status_changed(&ctxt, json).await;
            }
        });
    }

    fn on_sessions_changed(&self, snapshots: Vec<StatusSnapshot>) {
        let conn = self.conn.clone();
        tokio::spawn(async move {
            if let (Ok(ctxt), Ok(json)) = (
                SignalContext::new(&conn, cat_vpn_core::DBUS_OBJECT_PATH),
                serde_json::to_string(&snapshots),
            ) {
                let _ = HelperService::sessions_changed(&ctxt, json).await;
            }
        });
    }

    fn on_web_auth_required(&self, session_id: u64, url: String) {
        let conn = self.conn.clone();
        tokio::spawn(async move {
            if let Ok(ctxt) = SignalContext::new(&conn, cat_vpn_core::DBUS_OBJECT_PATH) {
                let _ = HelperService::web_auth_required(&ctxt, url.clone()).await;
                let _ = HelperService::session_web_auth_required(&ctxt, session_id, url).await;
            }
        });
    }

    fn on_auth_prompt_required(&self, prompt: AuthPromptRequest) {
        let conn = self.conn.clone();
        tokio::spawn(async move {
            if let (Ok(ctxt), Ok(json)) = (
                SignalContext::new(&conn, cat_vpn_core::DBUS_OBJECT_PATH),
                serde_json::to_string(&prompt),
            ) {
                let _ = HelperService::auth_prompt_required(&ctxt, json).await;
            }
        });
    }

    fn on_log(&self, entry: LogEntry) {
        let conn = self.conn.clone();
        tokio::spawn(async move {
            if let (Ok(ctxt), Ok(json)) = (
                SignalContext::new(&conn, cat_vpn_core::DBUS_OBJECT_PATH),
                serde_json::to_string(&entry),
            ) {
                let _ = HelperService::log_received(&ctxt, json).await;
            }
        });
    }
}

pub struct HelperService {
    session_manager: Arc<SessionManager>,
    last_activity_epoch: Arc<AtomicU64>,
}

impl HelperService {
    pub fn new(session_manager: Arc<SessionManager>, last_activity_epoch: Arc<AtomicU64>) -> Self {
        Self {
            session_manager,
            last_activity_epoch,
        }
    }

    pub fn touch(&self) {
        self.last_activity_epoch
            .store(now_epoch(), Ordering::Relaxed);
    }

    async fn authorize(&self, conn: &Connection, hdr: &Header<'_>) -> zbus::fdo::Result<()> {
        let sender = hdr
            .sender()
            .ok_or_else(|| zbus::fdo::Error::AccessDenied("Missing D-Bus sender".into()))?;
        check_caller_authorized(conn, sender.as_str()).await
    }
}

#[interface(name = "io.github.catvpn.Helper")]
impl HelperService {
    /// Extensible protocol-agnostic connect method taking a JSON `ConnectRequest`.
    async fn connect_session(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] hdr: Header<'_>,
        request_json: String,
    ) -> zbus::fdo::Result<()> {
        self.touch();
        self.authorize(conn, &hdr).await?;

        let request: ConnectRequest = serde_json::from_str(&request_json)
            .map_err(|e| zbus::fdo::Error::InvalidArgs(format!("Invalid ConnectRequest: {e}")))?;

        self.session_manager
            .connect(request)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
    }

    /// Legacy OpenVPN-only connect wrapper retained for seamless upgrades.
    #[allow(clippy::too_many_arguments)]
    async fn connect(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] hdr: Header<'_>,
        profile_id: String,
        profile_name: String,
        sso_skip_initial_auth: bool,
        raw_ovpn: String,
        saved_username: String,
        saved_password: String,
        saved_key_passphrase: String,
    ) -> zbus::fdo::Result<()> {
        self.touch();
        self.authorize(conn, &hdr).await?;

        let mut secrets = HashMap::new();
        if !saved_password.is_empty() {
            secrets.insert("password".into(), saved_password);
        }
        if !saved_key_passphrase.is_empty() {
            secrets.insert("key_passphrase".into(), saved_key_passphrase);
        }

        let request = ConnectRequest {
            schema_version: CONNECT_REQUEST_SCHEMA_VERSION,
            profile_id,
            profile_name,
            protocol: VpnProtocol::OpenVpn,
            payload: ConnectPayload::OpenVpn {
                raw_ovpn,
                sso_skip_initial_auth,
                saved_username: (!saved_username.is_empty()).then_some(saved_username),
            },
            secrets,
            policy: ConnectionPolicy::default(),
        };

        self.session_manager
            .connect(request)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
    }

    async fn disconnect(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] hdr: Header<'_>,
    ) -> zbus::fdo::Result<()> {
        self.touch();
        self.authorize(conn, &hdr).await?;
        self.session_manager
            .disconnect()
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
    }

    async fn disconnect_session(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] hdr: Header<'_>,
        session_id: u64,
    ) -> zbus::fdo::Result<()> {
        self.touch();
        self.authorize(conn, &hdr).await?;
        self.session_manager
            .disconnect_session(session_id)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
    }

    async fn submit_auth(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] hdr: Header<'_>,
        request_id: String,
        username: String,
        secret: String,
    ) -> zbus::fdo::Result<()> {
        self.touch();
        self.authorize(conn, &hdr).await?;
        self.session_manager
            .submit_auth(request_id, username, secret)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
    }

    async fn submit_auth_session(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] hdr: Header<'_>,
        session_id: u64,
        request_id: String,
        username: String,
        secret: String,
    ) -> zbus::fdo::Result<()> {
        self.touch();
        self.authorize(conn, &hdr).await?;
        self.session_manager
            .submit_auth_for_session(session_id, request_id, username, secret)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
    }

    async fn get_status(&self) -> zbus::fdo::Result<String> {
        self.touch();
        let st = self.session_manager.get_status().await;
        serde_json::to_string(&st).map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
    }

    async fn get_sessions(&self) -> zbus::fdo::Result<String> {
        self.touch();
        let sessions = self.session_manager.get_sessions().await;
        serde_json::to_string(&sessions).map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
    }

    async fn get_logs(&self) -> zbus::fdo::Result<String> {
        self.touch();
        let logs = self.session_manager.get_logs().await;
        serde_json::to_string(&logs).map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
    }

    async fn list_engines(&self) -> zbus::fdo::Result<String> {
        self.touch();
        let engines = detect_all_engines().await;
        serde_json::to_string(&engines).map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
    }

    async fn install_engine(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] hdr: Header<'_>,
        engine_id: String,
    ) -> zbus::fdo::Result<()> {
        self.spawn_engine_task(conn, &hdr, engine_id, "install")
            .await
    }

    async fn repair_engine(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] hdr: Header<'_>,
        engine_id: String,
    ) -> zbus::fdo::Result<()> {
        self.spawn_engine_task(conn, &hdr, engine_id, "repair")
            .await
    }

    async fn uninstall_engine(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] hdr: Header<'_>,
        engine_id: String,
    ) -> zbus::fdo::Result<()> {
        self.touch();
        self.authorize(conn, &hdr).await?;
        // Only stop the active VPN session if it belongs to the engine being uninstalled.
        if let Some(proto) = VpnProtocol::from_id(&engine_id) {
            self.session_manager.disconnect_if_protocol(proto).await;
        }
        self.spawn_engine_task_authorized(conn, engine_id, "uninstall");
        Ok(())
    }

    #[zbus(signal)]
    async fn status_changed(ctxt: &SignalContext<'_>, status_json: String) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn sessions_changed(ctxt: &SignalContext<'_>, sessions_json: String) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn web_auth_required(ctxt: &SignalContext<'_>, url: String) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn session_web_auth_required(
        ctxt: &SignalContext<'_>,
        session_id: u64,
        url: String,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn auth_prompt_required(
        ctxt: &SignalContext<'_>,
        prompt_json: String,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn log_received(ctxt: &SignalContext<'_>, log_json: String) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn engine_progress(ctxt: &SignalContext<'_>, progress_json: String) -> zbus::Result<()>;
}

impl HelperService {
    async fn spawn_engine_task(
        &self,
        conn: &Connection,
        hdr: &Header<'_>,
        engine_id: String,
        action: &'static str,
    ) -> zbus::fdo::Result<()> {
        self.touch();
        self.authorize(conn, hdr).await?;
        self.spawn_engine_task_authorized(conn, engine_id, action);
        Ok(())
    }

    fn spawn_engine_task_authorized(
        &self,
        conn: &Connection,
        engine_id: String,
        action: &'static str,
    ) {
        let (tx, mut rx) = mpsc::unbounded_channel::<EngineProgressEvent>();
        let conn_clone = conn.clone();
        let activity_ref = Arc::clone(&self.last_activity_epoch);

        tokio::spawn(async move {
            let Ok(iface_ctxt) = SignalContext::new(&conn_clone, cat_vpn_core::DBUS_OBJECT_PATH)
            else {
                return;
            };
            while let Some(evt) = rx.recv().await {
                activity_ref.store(now_epoch(), Ordering::Relaxed);
                if let Ok(json) = serde_json::to_string(&evt) {
                    let _ = HelperService::engine_progress(&iface_ctxt, json).await;
                }
            }
        });

        tokio::spawn(async move {
            let _ = execute_engine_action(&engine_id, action, tx).await;
        });
    }
}

pub fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
