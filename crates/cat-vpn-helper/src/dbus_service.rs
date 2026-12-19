use crate::backend::openvpn::OpenVpnBackend;
use crate::backend::{BackendEvent, StartParams, VpnBackend};
use crate::package_manager::{detect_all_engines, execute_engine_action};
use crate::polkit::check_caller_authorized;
use cat_vpn_core::{ConnectionState, EngineProgressEvent, LogEntry, StatusSnapshot};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, Mutex};
use zbus::object_server::SignalContext;
use zbus::{interface, message::Header, Connection};

const MAX_LOG_LINES: usize = 500;

pub struct HelperService {
    backend: Arc<OpenVpnBackend>,
    status: Arc<Mutex<StatusSnapshot>>,
    logs: Arc<Mutex<VecDeque<LogEntry>>>,
    last_activity_epoch: Arc<AtomicU64>,
}

impl HelperService {
    pub fn new(backend: Arc<OpenVpnBackend>) -> Self {
        Self {
            backend,
            status: Arc::new(Mutex::new(StatusSnapshot::default())),
            logs: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_LOG_LINES))),
            last_activity_epoch: Arc::new(AtomicU64::new(now_epoch())),
        }
    }

    pub fn last_activity_epoch(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.last_activity_epoch)
    }

    pub fn status_arc(&self) -> Arc<Mutex<StatusSnapshot>> {
        Arc::clone(&self.status)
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
    #[allow(clippy::too_many_arguments)]
    async fn connect(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] hdr: Header<'_>,
        #[zbus(signal_context)] ctxt: SignalContext<'_>,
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

        {
            let mut st = self.status.lock().await;
            *st = StatusSnapshot {
                state: ConnectionState::Connecting,
                profile_id: Some(profile_id.clone()),
                profile_name: Some(profile_name.clone()),
                vpn_ip: None,
                connected_since_epoch: None,
                bytes_in: 0,
                bytes_out: 0,
                auth_url: None,
                error_message: None,
            };
            if let Ok(json) = serde_json::to_string(&*st) {
                let _ = Self::status_changed(&ctxt, json).await;
            }
        }
        self.logs.lock().await.clear();

        let (tx, mut rx) = mpsc::unbounded_channel();
        let status_ref = Arc::clone(&self.status);
        let logs_ref = Arc::clone(&self.logs);
        let activity_ref = Arc::clone(&self.last_activity_epoch);
        let conn_clone = conn.clone();

        tokio::spawn(async move {
            let Ok(iface_ctxt) = SignalContext::new(&conn_clone, cat_vpn_core::DBUS_OBJECT_PATH)
            else {
                return;
            };
            while let Some(evt) = rx.recv().await {
                activity_ref.store(now_epoch(), Ordering::Relaxed);
                match evt {
                    BackendEvent::StateChanged {
                        state,
                        vpn_ip,
                        error_message,
                    } => {
                        let mut st = status_ref.lock().await;
                        st.state = state;
                        if vpn_ip.is_some() {
                            st.vpn_ip = vpn_ip;
                        }
                        if state == ConnectionState::Connected {
                            if st.connected_since_epoch.is_none() {
                                st.connected_since_epoch = Some(now_epoch());
                            }
                            st.auth_url = None;
                        }
                        if !state.is_active() {
                            st.connected_since_epoch = None;
                            st.auth_url = None;
                        }
                        st.error_message = error_message;
                        if let Ok(json) = serde_json::to_string(&*st) {
                            let _ = HelperService::status_changed(&iface_ctxt, json).await;
                        }
                    }
                    BackendEvent::WebAuthRequired { url } => {
                        {
                            let mut st = status_ref.lock().await;
                            st.auth_url = Some(url.clone());
                            if let Ok(json) = serde_json::to_string(&*st) {
                                let _ = HelperService::status_changed(&iface_ctxt, json).await;
                            }
                        }
                        let _ = HelperService::web_auth_required(&iface_ctxt, url).await;
                    }
                    BackendEvent::AuthPromptRequired(req) => {
                        if let Ok(json) = serde_json::to_string(&req) {
                            let _ = HelperService::auth_prompt_required(&iface_ctxt, json).await;
                        }
                    }
                    BackendEvent::StatsUpdated {
                        bytes_in,
                        bytes_out,
                    } => {
                        let mut st = status_ref.lock().await;
                        st.bytes_in = bytes_in;
                        st.bytes_out = bytes_out;
                        if let Ok(json) = serde_json::to_string(&*st) {
                            let _ = HelperService::status_changed(&iface_ctxt, json).await;
                        }
                    }
                    BackendEvent::Log(entry) => {
                        {
                            let mut logs = logs_ref.lock().await;
                            if logs.len() >= MAX_LOG_LINES {
                                logs.pop_front();
                            }
                            logs.push_back(entry.clone());
                        }
                        if let Ok(json) = serde_json::to_string(&entry) {
                            let _ = HelperService::log_received(&iface_ctxt, json).await;
                        }
                    }
                }
            }
        });

        let params = StartParams {
            profile_id,
            profile_name,
            sso_skip_initial_auth,
            raw_ovpn,
            saved_username: non_empty(saved_username),
            saved_password: non_empty(saved_password),
            saved_key_passphrase: non_empty(saved_key_passphrase),
        };

        self.backend
            .start(params, tx)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
    }

    async fn disconnect(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] hdr: Header<'_>,
        #[zbus(signal_context)] ctxt: SignalContext<'_>,
    ) -> zbus::fdo::Result<()> {
        self.touch();
        self.authorize(conn, &hdr).await?;
        self.backend
            .stop()
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;

        let mut st = self.status.lock().await;
        *st = StatusSnapshot::default();
        if let Ok(json) = serde_json::to_string(&*st) {
            let _ = Self::status_changed(&ctxt, json).await;
        }
        Ok(())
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
        self.backend
            .submit_auth(request_id, username, secret)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
    }

    async fn get_status(&self) -> zbus::fdo::Result<String> {
        self.touch();
        let st = self.status.lock().await;
        serde_json::to_string(&*st).map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
    }

    async fn get_logs(&self) -> zbus::fdo::Result<String> {
        self.touch();
        let logs = self.logs.lock().await;
        let vec: Vec<&LogEntry> = logs.iter().collect();
        serde_json::to_string(&vec).map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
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
        #[zbus(signal_context)] ctxt: SignalContext<'_>,
        engine_id: String,
    ) -> zbus::fdo::Result<()> {
        self.touch();
        self.authorize(conn, &hdr).await?;
        // Stop active VPN session cleanly before removing engine packages
        let _ = self.backend.stop().await;
        {
            let mut st = self.status.lock().await;
            *st = StatusSnapshot::default();
            if let Ok(json) = serde_json::to_string(&*st) {
                let _ = Self::status_changed(&ctxt, json).await;
            }
        }
        self.spawn_engine_task_authorized(conn, engine_id, "uninstall");
        Ok(())
    }

    #[zbus(signal)]
    async fn status_changed(ctxt: &SignalContext<'_>, status_json: String) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn web_auth_required(ctxt: &SignalContext<'_>, url: String) -> zbus::Result<()>;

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

fn non_empty(s: String) -> Option<String> {
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

pub fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
