use crate::package_manager::{detect_all_engines, execute_engine_action};
use crate::polkit::{check_caller_authorized, check_caller_authorized_for};
use crate::session_manager::{SessionEventSink, SessionManager};
use cat_vpn_core::{
    AuthPromptRequest, ConnectPayload, ConnectRequest, ConnectionPolicy, EngineProgressEvent,
    LogEntry, StatusSnapshot, VpnProtocol, CONNECT_REQUEST_SCHEMA_VERSION, DBUS_INTERFACE,
    DBUS_OBJECT_PATH, POLKIT_ACTION_ID, POLKIT_ENGINE_ACTION_ID, SECRET_KEY_OVPN_KEY_PASSPHRASE,
    SECRET_KEY_OVPN_PASSWORD,
};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use zbus::object_server::SignalContext;
use zbus::{interface, message::Header, Connection};
use zeroize::Zeroize;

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
                SignalContext::new(&conn, DBUS_OBJECT_PATH),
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
                SignalContext::new(&conn, DBUS_OBJECT_PATH),
                serde_json::to_string(&snapshots),
            ) {
                let _ = HelperService::sessions_changed(&ctxt, json).await;
            }
        });
    }

    fn on_web_auth_required(&self, session_id: u64, url: String, target_sender: Option<String>) {
        let conn = self.conn.clone();
        tokio::spawn(async move {
            if let Some(ref dest) = target_sender {
                let _ = conn
                    .emit_signal(
                        Some(dest.as_str()),
                        DBUS_OBJECT_PATH,
                        DBUS_INTERFACE,
                        "WebAuthRequired",
                        &url,
                    )
                    .await;
                let _ = conn
                    .emit_signal(
                        Some(dest.as_str()),
                        DBUS_OBJECT_PATH,
                        DBUS_INTERFACE,
                        "SessionWebAuthRequired",
                        &(session_id, &url),
                    )
                    .await;
            } else if let Ok(ctxt) = SignalContext::new(&conn, DBUS_OBJECT_PATH) {
                let _ = HelperService::web_auth_required(&ctxt, url.clone()).await;
                let _ = HelperService::session_web_auth_required(&ctxt, session_id, url).await;
            }
        });
    }

    fn on_auth_prompt_required(&self, prompt: AuthPromptRequest, target_sender: Option<String>) {
        let conn = self.conn.clone();
        tokio::spawn(async move {
            let Ok(json) = serde_json::to_string(&prompt) else {
                return;
            };
            if let Some(ref dest) = target_sender {
                let _ = conn
                    .emit_signal(
                        Some(dest.as_str()),
                        DBUS_OBJECT_PATH,
                        DBUS_INTERFACE,
                        "AuthPromptRequired",
                        &json,
                    )
                    .await;
            } else if let Ok(ctxt) = SignalContext::new(&conn, DBUS_OBJECT_PATH) {
                let _ = HelperService::auth_prompt_required(&ctxt, json).await;
            }
        });
    }

    fn on_log(&self, entry: LogEntry) {
        let conn = self.conn.clone();
        tokio::spawn(async move {
            if let (Ok(ctxt), Ok(json)) = (
                SignalContext::new(&conn, DBUS_OBJECT_PATH),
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

    async fn authorize(&self, conn: &Connection, hdr: &Header<'_>) -> zbus::fdo::Result<String> {
        let sender = hdr
            .sender()
            .ok_or_else(|| zbus::fdo::Error::AccessDenied("Missing D-Bus sender".into()))?;
        check_caller_authorized(conn, sender.as_str()).await?;
        Ok(sender.to_string())
    }

    async fn authorize_non_interactive(
        &self,
        conn: &Connection,
        hdr: &Header<'_>,
    ) -> zbus::fdo::Result<String> {
        let sender = hdr
            .sender()
            .ok_or_else(|| zbus::fdo::Error::AccessDenied("Missing D-Bus sender".into()))?;
        check_caller_authorized_for(conn, sender.as_str(), POLKIT_ACTION_ID, false).await?;
        Ok(sender.to_string())
    }

    async fn authorize_engines(
        &self,
        conn: &Connection,
        hdr: &Header<'_>,
    ) -> zbus::fdo::Result<String> {
        let sender = hdr
            .sender()
            .ok_or_else(|| zbus::fdo::Error::AccessDenied("Missing D-Bus sender".into()))?;
        check_caller_authorized_for(conn, sender.as_str(), POLKIT_ENGINE_ACTION_ID, true).await?;
        Ok(sender.to_string())
    }
}

#[interface(name = "io.github.catvpn.Helper")]
impl HelperService {
    /// Extensible protocol-agnostic connect method taking a JSON `ConnectRequest`.
    async fn connect_session(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] hdr: Header<'_>,
        mut request_json: String,
    ) -> zbus::fdo::Result<()> {
        self.touch();
        let sender = self.authorize(conn, &hdr).await?;

        let parsed = serde_json::from_str::<ConnectRequest>(&request_json);
        request_json.zeroize();
        let request = parsed
            .map_err(|e| zbus::fdo::Error::InvalidArgs(format!("Invalid ConnectRequest: {e}")))?;

        self.session_manager
            .connect_for_sender(request, Some(sender))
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
        mut saved_password: String,
        mut saved_key_passphrase: String,
    ) -> zbus::fdo::Result<()> {
        self.touch();
        let sender = self.authorize(conn, &hdr).await?;

        let mut secrets = HashMap::new();
        if !saved_password.is_empty() {
            secrets.insert(SECRET_KEY_OVPN_PASSWORD.into(), saved_password.clone());
        }
        saved_password.zeroize();
        if !saved_key_passphrase.is_empty() {
            secrets.insert(
                SECRET_KEY_OVPN_KEY_PASSPHRASE.into(),
                saved_key_passphrase.clone(),
            );
        }
        saved_key_passphrase.zeroize();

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
            is_startup_auto_connect: false,
        };

        self.session_manager
            .connect_for_sender(request, Some(sender))
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
    }

    async fn disconnect(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] hdr: Header<'_>,
    ) -> zbus::fdo::Result<()> {
        self.touch();
        let _ = self.authorize(conn, &hdr).await?;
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
        let _ = self.authorize(conn, &hdr).await?;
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
        mut secret: String,
    ) -> zbus::fdo::Result<()> {
        self.touch();
        if let Err(err) = self.authorize(conn, &hdr).await {
            secret.zeroize();
            return Err(err);
        }
        let secret_copy = secret.clone();
        secret.zeroize();
        self.session_manager
            .submit_auth(request_id, username, secret_copy)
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
        mut secret: String,
    ) -> zbus::fdo::Result<()> {
        self.touch();
        if let Err(err) = self.authorize(conn, &hdr).await {
            secret.zeroize();
            return Err(err);
        }
        let secret_copy = secret.clone();
        secret.zeroize();
        self.session_manager
            .submit_auth_for_session(session_id, request_id, username, secret_copy)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
    }

    async fn get_status(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] hdr: Header<'_>,
    ) -> zbus::fdo::Result<String> {
        self.touch();
        let _ = self.authorize_non_interactive(conn, &hdr).await?;
        let st = self.session_manager.get_status().await;
        serde_json::to_string(&st).map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
    }

    async fn get_sessions(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] hdr: Header<'_>,
    ) -> zbus::fdo::Result<String> {
        self.touch();
        let sender = self.authorize_non_interactive(conn, &hdr).await?;
        self.session_manager.set_active_client_sender(sender).await;
        let sessions = self.session_manager.get_sessions().await;
        serde_json::to_string(&sessions).map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
    }

    async fn get_logs(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] hdr: Header<'_>,
    ) -> zbus::fdo::Result<String> {
        self.touch();
        let _ = self.authorize_non_interactive(conn, &hdr).await?;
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
        let _ = self.authorize_engines(conn, &hdr).await?;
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
        let _ = self.authorize_engines(conn, hdr).await?;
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
