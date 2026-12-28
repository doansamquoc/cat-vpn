use crate::backend::{
    BackendError, BackendEvent, BackendRegistry, PersistedSessionState, SessionEndReason,
    SessionEvent,
};
use crate::dns_manager::{ensure_run_dir, write_private_file, DnsManager};
use cat_vpn_core::{
    is_full_tunnel_ikev2, AuthPromptRequest, ConnectPayload, ConnectRequest, ConnectionState,
    LogEntry, StatusSnapshot, VpnProtocol,
};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, oneshot, Mutex, Notify};
use zeroize::Zeroize;

const MAX_LOG_LINES: usize = 500;
const STATE_FILE_NAME: &str = "active-session.json";
const MAX_BACKOFF_SECS: u64 = 30;

pub trait SessionEventSink: Send + Sync {
    fn on_status_changed(&self, snapshot: StatusSnapshot);
    fn on_sessions_changed(&self, snapshots: Vec<StatusSnapshot>);
    fn on_web_auth_required(&self, session_id: u64, url: String, target_sender: Option<String>);
    fn on_auth_prompt_required(&self, prompt: AuthPromptRequest, target_sender: Option<String>);
    fn on_log(&self, entry: LogEntry);
}

struct ActiveSessionMeta {
    session_id: u64,
    protocol: VpnProtocol,
    request: ConnectRequest,
    owner_sender: Option<String>,
    reconnect_cancel_tx: Option<oneshot::Sender<()>>,
    reconnect_wake: Arc<Notify>,
    waiting_reconnect: bool,
    reconnect_attempt: u32,
    has_connected: bool,
}

struct SessionEntry {
    status: StatusSnapshot,
    meta: Option<ActiveSessionMeta>,
}

pub struct SessionManager {
    registry: Arc<BackendRegistry>,
    dns: Arc<DnsManager>,
    logs: Arc<Mutex<VecDeque<LogEntry>>>,
    op_lock: Arc<Mutex<()>>,
    sessions: Arc<Mutex<HashMap<u64, SessionEntry>>>,
    pending_auth: Arc<Mutex<HashMap<String, u64>>>,
    next_session_id: Arc<AtomicU64>,
    last_activity_epoch: Arc<AtomicU64>,
    last_authorized_sender: Mutex<Option<String>>,
    sink: Arc<Mutex<Option<Arc<dyn SessionEventSink>>>>,
    state_path: PathBuf,
    backoff_base_ms: u64,
}

impl SessionManager {
    pub fn new(
        registry: Arc<BackendRegistry>,
        dns: Arc<DnsManager>,
        last_activity_epoch: Arc<AtomicU64>,
    ) -> io::Result<Arc<Self>> {
        let state_path = ensure_run_dir()?.join(STATE_FILE_NAME);
        Ok(Arc::new(Self {
            registry,
            dns,
            logs: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_LOG_LINES))),
            op_lock: Arc::new(Mutex::new(())),
            sessions: Arc::new(Mutex::new(HashMap::new())),
            pending_auth: Arc::new(Mutex::new(HashMap::new())),
            next_session_id: Arc::new(AtomicU64::new(0)),
            last_activity_epoch,
            last_authorized_sender: Mutex::new(None),
            sink: Arc::new(Mutex::new(None)),
            state_path,
            backoff_base_ms: 2_000,
        }))
    }

    #[cfg(test)]
    pub fn new_for_test(
        registry: Arc<BackendRegistry>,
        dns: Arc<DnsManager>,
        state_path: PathBuf,
        backoff_base_ms: u64,
    ) -> Arc<Self> {
        Arc::new(Self {
            registry,
            dns,
            logs: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_LOG_LINES))),
            op_lock: Arc::new(Mutex::new(())),
            sessions: Arc::new(Mutex::new(HashMap::new())),
            pending_auth: Arc::new(Mutex::new(HashMap::new())),
            next_session_id: Arc::new(AtomicU64::new(0)),
            last_activity_epoch: Arc::new(AtomicU64::new(now_epoch())),
            last_authorized_sender: Mutex::new(None),
            sink: Arc::new(Mutex::new(None)),
            state_path,
            backoff_base_ms,
        })
    }

    pub async fn set_event_sink(&self, sink: Arc<dyn SessionEventSink>) {
        *self.sink.lock().await = Some(sink);
    }

    pub async fn set_active_client_sender(&self, sender: String) {
        *self.last_authorized_sender.lock().await = Some(sender);
    }

    pub async fn get_status(&self) -> StatusSnapshot {
        let map = self.sessions.lock().await;
        primary_snapshot(&map)
    }

    pub async fn get_sessions(&self) -> Vec<StatusSnapshot> {
        let map = self.sessions.lock().await;
        sorted_snapshots(&map)
    }

    pub async fn any_active(&self) -> bool {
        self.sessions
            .lock()
            .await
            .values()
            .any(|entry| entry.status.state.is_active())
    }

    pub async fn get_logs(&self) -> Vec<LogEntry> {
        self.logs.lock().await.iter().cloned().collect()
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub async fn connect(self: &Arc<Self>, request: ConnectRequest) -> Result<(), BackendError> {
        self.connect_for_sender(request, None).await
    }

    pub async fn connect_for_sender(
        self: &Arc<Self>,
        request: ConnectRequest,
        owner_sender: Option<String>,
    ) -> Result<(), BackendError> {
        if let Some(ref sender) = owner_sender {
            *self.last_authorized_sender.lock().await = Some(sender.clone());
        }
        let _op = self.op_lock.lock().await;
        let duplicate_ids: Vec<u64> = self
            .sessions
            .lock()
            .await
            .values()
            .filter(|entry| {
                entry
                    .meta
                    .as_ref()
                    .is_some_and(|meta| meta.request.profile_id == request.profile_id)
                    || entry.status.profile_id.as_deref() == Some(request.profile_id.as_str())
            })
            .map(|entry| entry.status.session_id)
            .collect();
        for sid in duplicate_ids {
            self.record_session_log(
                sid,
                LogEntry {
                    timestamp_secs: now_epoch(),
                    level: "WARN".into(),
                    message: "Replacing existing session for the same profile".into(),
                },
            )
            .await;
            self.stop_session_locked(sid, false).await;
        }
        if request_is_full_tunnel(&request) {
            let conflict = {
                let map = self.sessions.lock().await;
                map.values()
                    .filter(|entry| entry.meta.is_some() && entry.status.state.is_active())
                    .find(|entry| {
                        entry
                            .meta
                            .as_ref()
                            .is_some_and(|meta| request_is_full_tunnel(&meta.request))
                    })
                    .and_then(|entry| entry.status.profile_name.clone())
            };
            if let Some(other) = conflict {
                return Err(BackendError::FatalConfig(format!(
                    "Another full-tunnel VPN session ({other}) is active. Disconnect it or use a split-tunnel profile."
                )));
            }
        }
        let session_id = self.next_session_id.fetch_add(1, Ordering::SeqCst) + 1;
        self.start_attempt_locked(session_id, request, owner_sender, 0, false)
            .await
    }

    pub async fn disconnect(&self) -> Result<(), BackendError> {
        let _op = self.op_lock.lock().await;
        let ids = {
            let map = self.sessions.lock().await;
            let mut ids: Vec<u64> = map.keys().copied().collect();
            ids.sort_unstable();
            ids
        };
        for sid in ids {
            self.stop_session_locked(sid, true).await;
        }
        Ok(())
    }

    pub async fn disconnect_session(&self, session_id: u64) -> Result<(), BackendError> {
        let _op = self.op_lock.lock().await;
        self.stop_session_locked(session_id, true).await;
        Ok(())
    }

    pub async fn disconnect_if_protocol(&self, proto: VpnProtocol) {
        let _op = self.op_lock.lock().await;
        let ids: Vec<u64> = {
            let map = self.sessions.lock().await;
            map.values()
                .filter(|entry| entry.status.protocol == Some(proto))
                .map(|entry| entry.status.session_id)
                .collect()
        };
        for sid in ids {
            self.stop_session_locked(sid, true).await;
        }
    }

    pub async fn submit_auth(
        &self,
        request_id: String,
        username: String,
        secret: String,
    ) -> Result<(), BackendError> {
        self.submit_auth_internal(None, request_id, username, secret)
            .await
    }

    pub async fn submit_auth_for_session(
        &self,
        session_id: u64,
        request_id: String,
        username: String,
        secret: String,
    ) -> Result<(), BackendError> {
        self.submit_auth_internal(Some(session_id), request_id, username, secret)
            .await
    }

    async fn submit_auth_internal(
        &self,
        session_id: Option<u64>,
        request_id: String,
        username: String,
        secret: String,
    ) -> Result<(), BackendError> {
        self.touch();
        let sid = match session_id {
            Some(sid) => sid,
            None => self
                .pending_auth
                .lock()
                .await
                .get(&request_id)
                .copied()
                .ok_or_else(|| BackendError::Management("No pending auth request".into()))?,
        };
        let proto = self
            .sessions
            .lock()
            .await
            .get(&sid)
            .and_then(|entry| entry.status.protocol)
            .ok_or_else(|| BackendError::Management("No active VPN session".into()))?;
        let backend = self
            .registry
            .get(proto)
            .ok_or(BackendError::UnsupportedProtocol(proto))?;
        let result = backend
            .submit_auth(sid, request_id.clone(), username, secret)
            .await;
        if result.is_ok() {
            self.pending_auth.lock().await.remove(&request_id);
        }
        result
    }

    pub async fn on_network_change(&self) {
        let targets: Vec<(u64, VpnProtocol, bool, Arc<Notify>)> = {
            let map = self.sessions.lock().await;
            map.values()
                .filter_map(|entry| {
                    let meta = entry.meta.as_ref()?;
                    Some((
                        meta.session_id,
                        meta.protocol,
                        meta.waiting_reconnect,
                        Arc::clone(&meta.reconnect_wake),
                    ))
                })
                .collect()
        };
        for (sid, proto, waiting_reconnect, wake) in targets {
            if waiting_reconnect {
                wake.notify_one();
                continue;
            }
            if let Some(backend) = self.registry.get(proto) {
                self.record_session_log(
                    sid,
                    LogEntry {
                        timestamp_secs: now_epoch(),
                        level: "INFO".into(),
                        message: "Network change detected; refreshing VPN tunnel".into(),
                    },
                )
                .await;
                let _ = backend.on_network_change(sid).await;
            }
        }
    }

    pub async fn on_system_resume(&self) {
        let targets: Vec<(u64, VpnProtocol, bool, bool, Arc<Notify>)> = {
            let map = self.sessions.lock().await;
            map.values()
                .filter_map(|entry| {
                    let meta = entry.meta.as_ref()?;
                    Some((
                        meta.session_id,
                        meta.protocol,
                        meta.request.policy.reconnect_on_resume,
                        meta.waiting_reconnect,
                        Arc::clone(&meta.reconnect_wake),
                    ))
                })
                .collect()
        };
        for (sid, proto, should_resume, waiting_reconnect, wake) in targets {
            if !should_resume {
                continue;
            }
            if waiting_reconnect {
                wake.notify_one();
                continue;
            }
            if let Some(backend) = self.registry.get(proto) {
                self.record_session_log(
                    sid,
                    LogEntry {
                        timestamp_secs: now_epoch(),
                        level: "INFO".into(),
                        message: "System resumed from sleep; refreshing VPN tunnel".into(),
                    },
                )
                .await;
                let _ = backend.on_system_resume(sid).await;
            }
        }
    }

    pub async fn recover_orphans_on_startup(&self) {
        if self.state_path.exists() {
            if let Ok(data) = fs::read_to_string(&self.state_path) {
                let states: Vec<PersistedSessionState> = serde_json::from_str::<
                    Vec<PersistedSessionState>,
                >(&data)
                .or_else(|_| {
                    serde_json::from_str::<PersistedSessionState>(&data).map(|state| vec![state])
                })
                .unwrap_or_default();
                for state in states {
                    tracing::info!(
                        protocol = ?state.protocol,
                        pid = ?state.pid,
                        iface = ?state.interface_name,
                        "Cleaning up orphaned VPN session state"
                    );
                    if let Some(backend) = self.registry.get(state.protocol) {
                        let _ = backend.cleanup_orphan(&state, Arc::clone(&self.dns)).await;
                    }
                }
            }
            let _ = fs::remove_file(&self.state_path);
        }
        for msg in self.dns.recover_orphans().await {
            tracing::info!("{msg}");
        }
    }

    async fn stop_session_locked(&self, session_id: u64, emit_disconnected: bool) {
        if emit_disconnected {
            let mut map = self.sessions.lock().await;
            if let Some(entry) = map.get_mut(&session_id) {
                if entry.status.state.is_active() {
                    entry.status.state = ConnectionState::Disconnecting;
                }
            }
            drop(map);
            self.emit_current().await;
        }

        let meta = {
            let mut map = self.sessions.lock().await;
            map.remove(&session_id).and_then(|entry| entry.meta)
        };
        self.purge_pending_auth(session_id).await;
        if let Some(mut meta) = meta {
            if let Some(tx) = meta.reconnect_cancel_tx.take() {
                let _ = tx.send(());
            }
            if let Some(backend) = self.registry.get(meta.protocol) {
                let _ = backend.stop(meta.session_id).await;
            }
        }
        self.remove_persisted_session(session_id);
        if emit_disconnected {
            self.emit_current().await;
        }
    }

    fn start_attempt_locked<'a>(
        self: &'a Arc<Self>,
        session_id: u64,
        request: ConnectRequest,
        owner_sender: Option<String>,
        reconnect_attempt: u32,
        has_connected: bool,
    ) -> crate::backend::BoxFuture<'a, Result<(), BackendError>> {
        Box::pin(async move {
            let backend = self
                .registry
                .get(request.protocol)
                .ok_or(BackendError::UnsupportedProtocol(request.protocol))?;

            let keep_secrets_for_reconnect = request.policy.auto_reconnect
                || request.policy.reconnect_on_resume
                || request.is_startup_auto_connect;
            let wake = Arc::new(Notify::new());
            let status = StatusSnapshot {
                state: if reconnect_attempt > 0 {
                    ConnectionState::Reconnecting
                } else {
                    ConnectionState::Connecting
                },
                session_id,
                protocol: Some(request.protocol),
                profile_id: Some(request.profile_id.clone()),
                profile_name: Some(request.profile_name.clone()),
                vpn_ip: None,
                interface_name: None,
                connected_since_epoch: None,
                bytes_in: 0,
                bytes_out: 0,
                last_handshake_epoch: None,
                reconnect_attempt,
                auth_url: None,
                error_message: None,
                disconnect_reason: None,
            };
            {
                let mut map = self.sessions.lock().await;
                let mut stored_request = request.clone();
                if !keep_secrets_for_reconnect {
                    for val in stored_request.secrets.values_mut() {
                        val.zeroize();
                    }
                    stored_request.secrets.clear();
                }
                map.insert(
                    session_id,
                    SessionEntry {
                        status,
                        meta: Some(ActiveSessionMeta {
                            session_id,
                            protocol: request.protocol,
                            request: stored_request,
                            owner_sender,
                            reconnect_cancel_tx: None,
                            reconnect_wake: Arc::clone(&wake),
                            waiting_reconnect: false,
                            reconnect_attempt,
                            has_connected,
                        }),
                    },
                );
            }
            self.emit_current().await;

            let (tx, rx) = mpsc::unbounded_channel();
            let manager = Arc::clone(self);
            let profile_id_for_state = request.profile_id.clone();
            let proto_for_state = request.protocol;
            tokio::spawn(async move {
                manager
                    .consume_events(session_id, proto_for_state, profile_id_for_state, rx)
                    .await;
            });

            match backend
                .start(session_id, request, tx, Arc::clone(&self.dns))
                .await
            {
                Ok(()) => Ok(()),
                Err(e) => {
                    {
                        let mut map = self.sessions.lock().await;
                        if let Some(entry) = map.get_mut(&session_id) {
                            entry.meta = None;
                            entry.status.state = ConnectionState::Error;
                            entry.status.error_message = Some(e.to_string());
                        }
                    }
                    self.remove_persisted_session(session_id);
                    self.emit_current().await;
                    Err(e)
                }
            }
        })
    }

    async fn consume_events(
        self: Arc<Self>,
        session_id: u64,
        protocol: VpnProtocol,
        profile_id: String,
        mut rx: mpsc::UnboundedReceiver<SessionEvent>,
    ) {
        while let Some(sevt) = rx.recv().await {
            if sevt.session_id != session_id {
                continue;
            }
            let is_current = {
                let map = self.sessions.lock().await;
                map.get(&session_id)
                    .is_some_and(|entry| entry.meta.is_some())
            };
            if !is_current {
                continue;
            }
            self.touch();

            match sevt.event {
                BackendEvent::StateChanged {
                    state,
                    vpn_ip,
                    interface_name,
                    error_message,
                } => {
                    {
                        let mut map = self.sessions.lock().await;
                        let Some(entry) = map.get_mut(&session_id) else {
                            continue;
                        };
                        let effective_state = if state == ConnectionState::Connecting
                            && entry
                                .meta
                                .as_ref()
                                .is_some_and(|meta| meta.reconnect_attempt > 0)
                        {
                            ConnectionState::Reconnecting
                        } else {
                            state
                        };
                        if effective_state == ConnectionState::Connected {
                            if let Some(meta) = entry.meta.as_mut() {
                                meta.has_connected = true;
                                meta.reconnect_attempt = 0;
                            }
                        }
                        entry.status.state = effective_state;
                        if vpn_ip.is_some() {
                            entry.status.vpn_ip = vpn_ip;
                        }
                        if interface_name.is_some() {
                            entry.status.interface_name = interface_name;
                        }
                        if effective_state == ConnectionState::Connected {
                            if entry.status.connected_since_epoch.is_none() {
                                entry.status.connected_since_epoch = Some(now_epoch());
                            }
                            entry.status.auth_url = None;
                            entry.status.reconnect_attempt = 0;
                        }
                        if !effective_state.is_active() {
                            entry.status.connected_since_epoch = None;
                            entry.status.auth_url = None;
                        }
                        entry.status.error_message = error_message;
                    }
                    self.emit_current().await;
                }
                BackendEvent::WebAuthRequired { url } => {
                    let target_sender = {
                        let mut map = self.sessions.lock().await;
                        if let Some(entry) = map.get_mut(&session_id) {
                            entry.status.auth_url = Some(url.clone());
                            entry
                                .meta
                                .as_ref()
                                .and_then(|meta| meta.owner_sender.clone())
                        } else {
                            None
                        }
                    };
                    let target_sender = match target_sender {
                        Some(s) => Some(s),
                        None => self.last_authorized_sender.lock().await.clone(),
                    };
                    self.emit_current().await;
                    if let Some(sink) = self.sink.lock().await.clone() {
                        sink.on_web_auth_required(session_id, url, target_sender);
                    }
                }
                BackendEvent::AuthPromptRequired(mut req) => {
                    req.session_id = session_id;
                    self.pending_auth
                        .lock()
                        .await
                        .insert(req.request_id.clone(), session_id);
                    let target_sender = {
                        let map = self.sessions.lock().await;
                        map.get(&session_id)
                            .and_then(|entry| entry.meta.as_ref())
                            .and_then(|meta| meta.owner_sender.clone())
                    };
                    let target_sender = match target_sender {
                        Some(s) => Some(s),
                        None => self.last_authorized_sender.lock().await.clone(),
                    };
                    if let Some(sink) = self.sink.lock().await.clone() {
                        sink.on_auth_prompt_required(req, target_sender);
                    }
                }
                BackendEvent::StatsUpdated {
                    bytes_in,
                    bytes_out,
                    last_handshake_epoch,
                } => {
                    {
                        let mut map = self.sessions.lock().await;
                        let Some(entry) = map.get_mut(&session_id) else {
                            continue;
                        };
                        entry.status.bytes_in = bytes_in;
                        entry.status.bytes_out = bytes_out;
                        if last_handshake_epoch.is_some() {
                            entry.status.last_handshake_epoch = last_handshake_epoch;
                        }
                    }
                    self.emit_current().await;
                }
                BackendEvent::ProcessStarted {
                    pid,
                    interface_name,
                } => {
                    self.upsert_persisted_session(PersistedSessionState {
                        session_id,
                        protocol,
                        profile_id: profile_id.clone(),
                        pid,
                        interface_name,
                        started_at: now_epoch(),
                    });
                }
                BackendEvent::Log(entry) => {
                    self.record_session_log(session_id, entry).await;
                }
                BackendEvent::SessionEnded { reason } => {
                    self.remove_persisted_session(session_id);
                    self.handle_session_ended(session_id, reason).await;
                    return;
                }
            }
        }
    }

    async fn handle_session_ended(self: &Arc<Self>, session_id: u64, reason: SessionEndReason) {
        let reason = match reason {
            SessionEndReason::UnexpectedExit(msg) => {
                SessionEndReason::UnexpectedExit(redact_sensitive_log_text(&msg))
            }
            SessionEndReason::FatalError(msg) => {
                SessionEndReason::FatalError(redact_sensitive_log_text(&msg))
            }
            SessionEndReason::AuthFailed(msg) => {
                SessionEndReason::AuthFailed(redact_sensitive_log_text(&msg))
            }
            SessionEndReason::UserStopped => SessionEndReason::UserStopped,
        };
        match reason {
            SessionEndReason::UserStopped => {
                let removed = {
                    let mut map = self.sessions.lock().await;
                    map.remove(&session_id)
                };
                if removed.is_some() {
                    self.purge_pending_auth(session_id).await;
                    self.emit_current().await;
                }
            }
            SessionEndReason::FatalError(msg) | SessionEndReason::AuthFailed(msg) => {
                {
                    let mut map = self.sessions.lock().await;
                    if let Some(entry) = map.get_mut(&session_id) {
                        entry.meta = None;
                        entry.status.state = ConnectionState::Error;
                        entry.status.connected_since_epoch = None;
                        entry.status.auth_url = None;
                        entry.status.error_message = Some(msg.clone());
                        entry.status.disconnect_reason = Some(msg);
                    }
                }
                self.purge_pending_auth(session_id).await;
                self.emit_current().await;
            }
            SessionEndReason::UnexpectedExit(msg) => {
                let next_plan = {
                    let mut map = self.sessions.lock().await;
                    let Some(entry) = map.get_mut(&session_id) else {
                        return;
                    };
                    let Some(meta) = entry.meta.as_mut() else {
                        return;
                    };
                    let policy = &meta.request.policy;
                    let allow_drop_retry = policy.auto_reconnect && meta.has_connected;
                    let allow_startup_retry =
                        meta.request.is_startup_auto_connect && !meta.has_connected;
                    let within_limit = policy.max_reconnect_attempts == 0
                        || meta.reconnect_attempt < policy.max_reconnect_attempts;
                    let can_retry = (allow_drop_retry || allow_startup_retry) && within_limit;
                    if can_retry {
                        let attempt = meta.reconnect_attempt + 1;
                        let (cancel_tx, cancel_rx) = oneshot::channel();
                        meta.reconnect_attempt = attempt;
                        meta.reconnect_cancel_tx = Some(cancel_tx);
                        meta.waiting_reconnect = true;
                        let wake = Arc::clone(&meta.reconnect_wake);
                        let req = meta.request.clone();
                        let owner_sender = meta.owner_sender.clone();
                        let has_connected = meta.has_connected;
                        Some((attempt, has_connected, req, owner_sender, cancel_rx, wake))
                    } else {
                        entry.meta = None;
                        entry.status.state = ConnectionState::Error;
                        entry.status.connected_since_epoch = None;
                        entry.status.auth_url = None;
                        entry.status.error_message = Some(msg.clone());
                        entry.status.disconnect_reason = Some(msg.clone());
                        None
                    }
                };

                let Some((attempt, has_connected, req, owner_sender, cancel_rx, wake)) = next_plan
                else {
                    self.purge_pending_auth(session_id).await;
                    self.emit_current().await;
                    return;
                };

                let delay = compute_backoff_delay(self.backoff_base_ms, attempt - 1);
                {
                    let mut map = self.sessions.lock().await;
                    if let Some(entry) = map.get_mut(&session_id) {
                        entry.status.state = ConnectionState::Reconnecting;
                        entry.status.connected_since_epoch = None;
                        entry.status.auth_url = None;
                        entry.status.reconnect_attempt = attempt;
                        entry.status.error_message = Some(msg.clone());
                    }
                }
                self.emit_current().await;
                self.record_session_log(
                    session_id,
                    LogEntry {
                        timestamp_secs: now_epoch(),
                        level: "WARN".into(),
                        message: format!(
                            "{msg} — retrying in {}ms (attempt {attempt})",
                            delay.as_millis()
                        ),
                    },
                )
                .await;

                tokio::select! {
                    _ = cancel_rx => {
                        return;
                    }
                    _ = wake.notified() => {}
                    _ = tokio::time::sleep(delay) => {}
                }

                let _op = self.op_lock.lock().await;
                let still_same = {
                    let mut map = self.sessions.lock().await;
                    if let Some(entry) = map.get_mut(&session_id) {
                        if let Some(meta) = entry.meta.as_mut() {
                            if meta.session_id == session_id {
                                meta.waiting_reconnect = false;
                                meta.reconnect_cancel_tx = None;
                                true
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                };
                if still_same {
                    let _ = self
                        .start_attempt_locked(session_id, req, owner_sender, attempt, has_connected)
                        .await;
                }
            }
        }
    }

    async fn purge_pending_auth(&self, session_id: u64) {
        self.pending_auth
            .lock()
            .await
            .retain(|_, sid| *sid != session_id);
    }

    async fn emit_current(&self) {
        let (sessions, primary) = {
            let map = self.sessions.lock().await;
            (sorted_snapshots(&map), primary_snapshot(&map))
        };
        if let Some(sink) = self.sink.lock().await.clone() {
            sink.on_sessions_changed(sessions);
            sink.on_status_changed(primary);
        }
    }

    async fn record_session_log(&self, session_id: u64, mut entry: LogEntry) {
        let label = {
            let map = self.sessions.lock().await;
            map.get(&session_id)
                .and_then(|e| e.status.profile_name.clone())
                .unwrap_or_else(|| format!("session {session_id}"))
        };
        entry.message = format!(
            "[{label} #{session_id}] {}",
            redact_sensitive_log_text(&entry.message)
        );
        self.record_log(entry).await;
    }

    async fn record_log(&self, entry: LogEntry) {
        {
            let mut logs = self.logs.lock().await;
            if logs.len() >= MAX_LOG_LINES {
                logs.pop_front();
            }
            logs.push_back(entry.clone());
        }
        if let Some(sink) = self.sink.lock().await.clone() {
            sink.on_log(entry);
        }
    }

    fn load_persisted_sessions(&self) -> Vec<PersistedSessionState> {
        let Ok(data) = fs::read_to_string(&self.state_path) else {
            return Vec::new();
        };
        serde_json::from_str::<Vec<PersistedSessionState>>(&data)
            .or_else(|_| {
                serde_json::from_str::<PersistedSessionState>(&data).map(|state| vec![state])
            })
            .unwrap_or_default()
    }

    fn write_persisted_sessions(&self, states: &[PersistedSessionState]) {
        if states.is_empty() {
            let _ = fs::remove_file(&self.state_path);
            return;
        }
        if let Ok(json) = serde_json::to_string(states) {
            let _ = write_private_file(&self.state_path, &json);
        }
    }

    fn upsert_persisted_session(&self, state: PersistedSessionState) {
        let mut states = self.load_persisted_sessions();
        states.retain(|s| s.session_id != state.session_id);
        states.push(state);
        states.sort_by_key(|s| s.session_id);
        self.write_persisted_sessions(&states);
    }

    fn remove_persisted_session(&self, session_id: u64) {
        let mut states = self.load_persisted_sessions();
        let before = states.len();
        states.retain(|s| s.session_id != session_id);
        if states.len() != before || states.is_empty() {
            self.write_persisted_sessions(&states);
        }
    }

    fn touch(&self) {
        self.last_activity_epoch
            .store(now_epoch(), Ordering::Relaxed);
    }
}

fn sorted_snapshots(map: &HashMap<u64, SessionEntry>) -> Vec<StatusSnapshot> {
    let mut list: Vec<StatusSnapshot> = map.values().map(|e| e.status.clone()).collect();
    list.sort_by_key(|s| s.session_id);
    list
}

fn primary_snapshot(map: &HashMap<u64, SessionEntry>) -> StatusSnapshot {
    map.values()
        .map(|entry| &entry.status)
        .max_by_key(|status| (u8::from(status.state.is_active()), status.session_id))
        .cloned()
        .unwrap_or_default()
}

fn request_is_full_tunnel(request: &ConnectRequest) -> bool {
    match &request.payload {
        ConnectPayload::OpenVpn { raw_ovpn, .. } => raw_ovpn.lines().any(|line| {
            let trimmed = line.trim();
            if trimmed.starts_with('#') || trimmed.starts_with(';') {
                return false;
            }
            let lower = trimmed.to_ascii_lowercase();
            lower.starts_with("redirect-gateway") && !lower.contains("local")
        }),
        ConnectPayload::WireGuard { config } => config
            .allowed_ips
            .iter()
            .any(|cidr| matches!(cidr.trim(), "0.0.0.0/0" | "::/0")),
        ConnectPayload::IkeV2 { config } => is_full_tunnel_ikev2(config),
    }
}

fn redact_sensitive_log_text(message: &str) -> String {
    let mut text = message.to_string();
    redact_management_credentials(&mut text);
    for marker in ["WEB_AUTH::", "OPEN_URL:"] {
        redact_value_after(&mut text, marker, &[' ', '\'', '"', ')', ',']);
    }
    redact_value_after(&mut text, "RelayState=", &['&', ' ', '\'', '"', ')', ',']);
    redact_value_after(&mut text, "auth-token-user ", &[' ', '\'', '"', ',']);
    redact_value_after(&mut text, "auth-token ", &[' ', '\'', '"', ',']);
    text
}

fn redact_value_after(text: &mut String, marker: &str, stop_chars: &[char]) {
    let mut search_from = 0;
    while let Some(rel) = text[search_from..].find(marker) {
        let value_start = search_from + rel + marker.len();
        let rest = &text[value_start..];
        let value_len = rest
            .char_indices()
            .find(|(_, ch)| stop_chars.contains(ch))
            .map(|(idx, _)| idx)
            .unwrap_or(rest.len());
        if value_len == 0 {
            search_from = value_start;
            continue;
        }
        text.replace_range(value_start..value_start + value_len, "<redacted>");
        search_from = value_start + "<redacted>".len();
    }
}

fn redact_management_credentials(text: &mut String) {
    let prefix = "MANAGEMENT: CMD '";
    let mut search_from = 0;
    while let Some(rel) = text[search_from..].find(prefix) {
        let cmd_start = search_from + rel + prefix.len();
        let Some(cmd_len) = text[cmd_start..].find('\'') else {
            break;
        };
        let cmd_end = cmd_start + cmd_len;
        let replacement = if text[cmd_start..cmd_end].starts_with("username ") {
            Some("username [redacted]")
        } else if text[cmd_start..cmd_end].starts_with("password ") {
            Some("password [redacted]")
        } else {
            None
        };
        if let Some(replacement) = replacement {
            text.replace_range(cmd_start..cmd_end, replacement);
            search_from = cmd_start + replacement.len();
        } else {
            search_from = cmd_end + 1;
        }
    }
}

pub fn compute_backoff_delay(base_ms: u64, attempt_zero_based: u32) -> Duration {
    let shift = attempt_zero_based.min(4);
    let max_ms = MAX_BACKOFF_SECS * 1000;
    let raw = base_ms.saturating_mul(1_u64 << shift).min(max_ms);
    let jitter = (now_nanos() % 250).min(raw / 4);
    Duration::from_millis(raw.saturating_add(jitter))
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{BoxFuture, DynVpnBackend};
    use cat_vpn_core::{
        ConnectPayload, ConnectionPolicy, WireGuardConfig, CONNECT_REQUEST_SCHEMA_VERSION,
    };
    use std::sync::atomic::AtomicUsize;

    struct RecordingSink {
        states: Mutex<Vec<StatusSnapshot>>,
        sessions: Mutex<Vec<Vec<StatusSnapshot>>>,
    }

    impl RecordingSink {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                states: Mutex::new(Vec::new()),
                sessions: Mutex::new(Vec::new()),
            })
        }
    }

    impl SessionEventSink for RecordingSink {
        fn on_status_changed(&self, snapshot: StatusSnapshot) {
            if let Ok(mut guard) = self.states.try_lock() {
                guard.push(snapshot);
            }
        }
        fn on_sessions_changed(&self, snapshots: Vec<StatusSnapshot>) {
            if let Ok(mut guard) = self.sessions.try_lock() {
                guard.push(snapshots);
            }
        }
        fn on_web_auth_required(
            &self,
            _session_id: u64,
            _url: String,
            _target_sender: Option<String>,
        ) {
        }
        fn on_auth_prompt_required(
            &self,
            _prompt: AuthPromptRequest,
            _target_sender: Option<String>,
        ) {
        }
        fn on_log(&self, _entry: LogEntry) {}
    }

    type MockTxMap = Arc<Mutex<HashMap<u64, mpsc::UnboundedSender<SessionEvent>>>>;

    struct MockBackend {
        proto: VpnProtocol,
        starts: Arc<AtomicUsize>,
        stops: Arc<AtomicUsize>,
        net_changes: Arc<AtomicUsize>,
        resumes: Arc<AtomicUsize>,
        txs: MockTxMap,
        fail_attempts: Arc<Mutex<Vec<usize>>>,
        emit_connecting_on_start: bool,
    }

    impl MockBackend {
        fn new(proto: VpnProtocol) -> Arc<Self> {
            Arc::new(Self {
                proto,
                starts: Arc::new(AtomicUsize::new(0)),
                stops: Arc::new(AtomicUsize::new(0)),
                net_changes: Arc::new(AtomicUsize::new(0)),
                resumes: Arc::new(AtomicUsize::new(0)),
                txs: Arc::new(Mutex::new(HashMap::new())),
                fail_attempts: Arc::new(Mutex::new(Vec::new())),
                emit_connecting_on_start: false,
            })
        }

        fn failing_on(proto: VpnProtocol, attempts: Vec<usize>) -> Arc<Self> {
            Arc::new(Self {
                proto,
                starts: Arc::new(AtomicUsize::new(0)),
                stops: Arc::new(AtomicUsize::new(0)),
                net_changes: Arc::new(AtomicUsize::new(0)),
                resumes: Arc::new(AtomicUsize::new(0)),
                txs: Arc::new(Mutex::new(HashMap::new())),
                fail_attempts: Arc::new(Mutex::new(attempts)),
                emit_connecting_on_start: true,
            })
        }
    }

    impl DynVpnBackend for MockBackend {
        fn protocol(&self) -> VpnProtocol {
            self.proto
        }

        fn start(
            &self,
            session_id: u64,
            _request: ConnectRequest,
            events: mpsc::UnboundedSender<SessionEvent>,
            _dns: Arc<DnsManager>,
        ) -> BoxFuture<'_, Result<(), BackendError>> {
            let count = self.starts.fetch_add(1, Ordering::SeqCst) + 1;
            let fail_attempts = Arc::clone(&self.fail_attempts);
            let emit_connecting = self.emit_connecting_on_start;
            let txs = Arc::clone(&self.txs);
            Box::pin(async move {
                txs.lock().await.insert(session_id, events.clone());
                if emit_connecting {
                    let _ = events.send(SessionEvent {
                        session_id,
                        event: BackendEvent::StateChanged {
                            state: ConnectionState::Connecting,
                            vpn_ip: None,
                            interface_name: None,
                            error_message: None,
                        },
                    });
                }
                let should_fail = fail_attempts.lock().await.contains(&count);
                if should_fail {
                    let _ = events.send(SessionEvent {
                        session_id,
                        event: BackendEvent::SessionEnded {
                            reason: SessionEndReason::UnexpectedExit("dropped".into()),
                        },
                    });
                } else {
                    let _ = events.send(SessionEvent {
                        session_id,
                        event: BackendEvent::StateChanged {
                            state: ConnectionState::Connected,
                            vpn_ip: Some("10.0.0.2".into()),
                            interface_name: Some("mock0".into()),
                            error_message: None,
                        },
                    });
                }
                Ok(())
            })
        }

        fn submit_auth(
            &self,
            _session_id: u64,
            _request_id: String,
            _username: String,
            _secret: String,
        ) -> BoxFuture<'_, Result<(), BackendError>> {
            Box::pin(async { Ok(()) })
        }

        fn on_network_change(&self, _session_id: u64) -> BoxFuture<'_, Result<(), BackendError>> {
            self.net_changes.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        }

        fn on_system_resume(&self, _session_id: u64) -> BoxFuture<'_, Result<(), BackendError>> {
            self.resumes.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        }

        fn stop(&self, _session_id: u64) -> BoxFuture<'_, Result<(), BackendError>> {
            self.stops.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        }

        fn cleanup_orphan(
            &self,
            _state: &PersistedSessionState,
            _dns: Arc<DnsManager>,
        ) -> BoxFuture<'_, Result<(), BackendError>> {
            Box::pin(async { Ok(()) })
        }
    }

    fn make_req_for(profile_id: &str, proto: VpnProtocol, auto_reconnect: bool) -> ConnectRequest {
        let payload = match proto {
            VpnProtocol::OpenVpn => ConnectPayload::OpenVpn {
                raw_ovpn: "client\nremote 1.2.3.4 1194\n".into(),
                sso_skip_initial_auth: false,
                saved_username: None,
            },
            VpnProtocol::WireGuard => ConnectPayload::WireGuard {
                config: WireGuardConfig {
                    allowed_ips: vec!["10.0.0.0/8".into()],
                    ..WireGuardConfig::default()
                },
            },
            VpnProtocol::IkeV2 => ConnectPayload::IkeV2 {
                config: cat_vpn_core::IkeV2Config {
                    remote_host: "ike.test".into(),
                    remote_subnets: vec!["10.88.0.0/24".into()],
                    ..cat_vpn_core::IkeV2Config::default()
                },
            },
        };
        ConnectRequest {
            schema_version: CONNECT_REQUEST_SCHEMA_VERSION,
            profile_id: profile_id.into(),
            profile_name: format!("Test {profile_id}"),
            protocol: proto,
            payload,
            secrets: HashMap::new(),
            policy: ConnectionPolicy {
                auto_reconnect,
                reconnect_on_resume: true,
                max_reconnect_attempts: 3,
                ..ConnectionPolicy::default()
            },
            is_startup_auto_connect: false,
        }
    }

    fn make_req(proto: VpnProtocol, auto_reconnect: bool) -> ConnectRequest {
        make_req_for("p1", proto, auto_reconnect)
    }

    fn temp_state_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "cat_vpn_sm_{name}_{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn ignores_stale_session_events_and_dispatches_hooks() {
        let dir = temp_state_dir("stale");
        let mock = MockBackend::new(VpnProtocol::OpenVpn);
        let mut reg = BackendRegistry::new();
        reg.register(Arc::clone(&mock) as Arc<dyn DynVpnBackend>);
        let mgr = SessionManager::new_for_test(
            Arc::new(reg),
            Arc::new(DnsManager::new_with_dir(dir.clone())),
            dir.join("state.json"),
            20,
        );
        let sink = RecordingSink::new();
        mgr.set_event_sink(Arc::clone(&sink) as Arc<dyn SessionEventSink>)
            .await;

        mgr.connect(make_req(VpnProtocol::OpenVpn, true))
            .await
            .unwrap();
        let (old_id, old_tx) = {
            let txs = mock.txs.lock().await;
            let (&sid, tx) = txs.iter().next().unwrap();
            (sid, tx.clone())
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(mgr.get_status().await.state, ConnectionState::Connected);

        // Reconnecting the same profile replaces its session and rejects stale events.
        mgr.connect(make_req(VpnProtocol::OpenVpn, true))
            .await
            .unwrap();
        let _ = old_tx.send(SessionEvent {
            session_id: old_id,
            event: BackendEvent::StateChanged {
                state: ConnectionState::Error,
                vpn_ip: None,
                interface_name: None,
                error_message: Some("stale error".into()),
            },
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(mgr.get_status().await.state, ConnectionState::Connected);

        mgr.on_network_change().await;
        mgr.on_system_resume().await;
        assert_eq!(mock.net_changes.load(Ordering::SeqCst), 1);
        assert_eq!(mock.resumes.load(Ordering::SeqCst), 1);

        mgr.disconnect_if_protocol(VpnProtocol::WireGuard).await;
        assert_eq!(mgr.get_status().await.state, ConnectionState::Connected);

        mgr.disconnect().await.unwrap();
        assert_eq!(mgr.get_status().await.state, ConnectionState::Disconnected);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn redacts_credentials_and_auth_tokens_from_log_output() {
        let lines = [
            r#"MANAGEMENT: CMD 'username "Auth" "vpn_lifetex"'"#,
            r#"MANAGEMENT: CMD 'password [...]'"#,
            "Info command was pushed by server ('WEB_AUTH::https://vpn.example/saml?RelayState=vpnauth~~SECRET')",
            "PUSH_REPLY,topology subnet,auth-tokenSESS_ID,auth-token-user dXNlcg==,ifconfig 10.0.0.2",
        ];
        let redacted: Vec<String> = lines
            .iter()
            .map(|line| redact_sensitive_log_text(line))
            .collect();
        assert!(!redacted[0].contains("vpn_lifetex"));
        assert!(redacted[0].contains("[redacted]"));
        assert!(redacted[1].contains("[redacted]"));
        assert!(!redacted[2].contains("SECRET"));
        assert!(redacted[2].contains("WEB_AUTH::<redacted>"));
        assert!(!redacted[3].contains("dXNlcg=="));
        assert!(redacted[3].contains("auth-token-user <redacted>"));
        assert!(redacted[3].contains("auth-tokenSESS_ID"));
    }

    #[tokio::test]
    async fn keeps_multiple_sessions_connected_and_disconnects_one() {
        let dir = temp_state_dir("multi");
        let mock = MockBackend::new(VpnProtocol::WireGuard);
        let mut reg = BackendRegistry::new();
        reg.register(Arc::clone(&mock) as Arc<dyn DynVpnBackend>);
        let mgr = SessionManager::new_for_test(
            Arc::new(reg),
            Arc::new(DnsManager::new_with_dir(dir.clone())),
            dir.join("state.json"),
            20,
        );

        mgr.connect(make_req_for("p1", VpnProtocol::WireGuard, true))
            .await
            .unwrap();
        mgr.connect(make_req_for("p2", VpnProtocol::WireGuard, true))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        let sessions = mgr.get_sessions().await;
        assert_eq!(sessions.len(), 2);
        assert!(sessions
            .iter()
            .all(|s| s.state == ConnectionState::Connected));
        let first_sid = sessions[0].session_id;

        mgr.disconnect_session(first_sid).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        let sessions = mgr.get_sessions().await;
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].profile_id.as_deref(), Some("p2"));
        assert_eq!(sessions[0].state, ConnectionState::Connected);
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn rejects_a_second_full_tunnel_session() {
        let dir = temp_state_dir("full_tunnel");
        let mock = MockBackend::new(VpnProtocol::WireGuard);
        let mut reg = BackendRegistry::new();
        reg.register(Arc::clone(&mock) as Arc<dyn DynVpnBackend>);
        let mgr = SessionManager::new_for_test(
            Arc::new(reg),
            Arc::new(DnsManager::new_with_dir(dir.clone())),
            dir.join("state.json"),
            20,
        );
        let mut full_req = make_req_for("p1", VpnProtocol::WireGuard, true);
        if let ConnectPayload::WireGuard { config } = &mut full_req.payload {
            config.allowed_ips = vec!["0.0.0.0/0".into(), "::/0".into()];
        }
        mgr.connect(full_req.clone()).await.unwrap();
        let mut second = full_req.clone();
        second.profile_id = "p2".into();
        second.profile_name = "Test p2".into();
        let err = mgr.connect(second).await.unwrap_err().to_string();
        assert!(err.contains("full-tunnel"), "{err}");
        assert_eq!(mgr.get_sessions().await.len(), 1);
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn does_not_auto_reconnect_when_initial_connect_fails_before_connected() {
        let dir = temp_state_dir("no_initial_retry");
        // Attempt 1 fails immediately; attempt 2 connects; attempt 3 (new session after disconnect) fails immediately.
        let mock = MockBackend::failing_on(VpnProtocol::IkeV2, vec![1, 3]);
        let mut reg = BackendRegistry::new();
        reg.register(Arc::clone(&mock) as Arc<dyn DynVpnBackend>);
        let mgr = SessionManager::new_for_test(
            Arc::new(reg),
            Arc::new(DnsManager::new_with_dir(dir.clone())),
            dir.join("state.json"),
            20,
        );

        // Fresh manual connect fails before reaching Connected -> stops at Error without retry.
        mgr.connect(make_req(VpnProtocol::IkeV2, true))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(mock.starts.load(Ordering::SeqCst), 1);
        assert_eq!(mgr.get_status().await.state, ConnectionState::Error);

        // Connect succeeds in session #2, then user disconnects.
        mgr.connect(make_req(VpnProtocol::IkeV2, true))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(mock.starts.load(Ordering::SeqCst), 2);
        assert_eq!(mgr.get_status().await.state, ConnectionState::Connected);
        mgr.disconnect().await.unwrap();

        // A brand new manual session on the same profile starts with has_connected = false:
        // failing before Connected must again stop at Error without retrying.
        mgr.connect(make_req(VpnProtocol::IkeV2, true))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(mock.starts.load(Ordering::SeqCst), 3);
        assert_eq!(mgr.get_status().await.state, ConnectionState::Error);
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn startup_auto_connect_retries_initial_failure_and_keeps_reconnecting_state() {
        let dir = temp_state_dir("startup_retry");
        let mock = MockBackend::failing_on(VpnProtocol::OpenVpn, vec![1]);
        let mut reg = BackendRegistry::new();
        reg.register(Arc::clone(&mock) as Arc<dyn DynVpnBackend>);
        let mgr = SessionManager::new_for_test(
            Arc::new(reg),
            Arc::new(DnsManager::new_with_dir(dir.clone())),
            dir.join("state.json"),
            20,
        );
        let sink = RecordingSink::new();
        mgr.set_event_sink(Arc::clone(&sink) as Arc<dyn SessionEventSink>)
            .await;

        let mut req = make_req(VpnProtocol::OpenVpn, false);
        req.policy.reconnect_on_resume = false;
        req.is_startup_auto_connect = true;
        req.secrets.insert("password".into(), "secret".into());

        mgr.connect(req).await.unwrap();
        tokio::time::sleep(Duration::from_millis(140)).await;
        assert_eq!(mock.starts.load(Ordering::SeqCst), 2);
        assert_eq!(mgr.get_status().await.state, ConnectionState::Connected);

        // Once Reconnecting starts, backend's Connecting emission must not downgrade state back to Connecting.
        let states: Vec<ConnectionState> =
            sink.states.lock().await.iter().map(|s| s.state).collect();
        let first_reconnecting = states
            .iter()
            .position(|s| *s == ConnectionState::Reconnecting)
            .expect("expected Reconnecting state");
        let first_connected = states
            .iter()
            .position(|s| *s == ConnectionState::Connected)
            .expect("expected Connected state");
        assert!(
            !states[first_reconnecting..first_connected].contains(&ConnectionState::Connecting),
            "unexpected Connecting state during Reconnecting cycle: {states:?}"
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn auto_reconnects_after_drop_across_multiple_attempts_but_not_on_auth_failure() {
        let dir = temp_state_dir("reconnect");
        // Attempt 1 connects; after drop, attempt 2 fails while network is still down; attempt 3 reconnects.
        let mock = MockBackend::failing_on(VpnProtocol::OpenVpn, vec![2]);
        let mut reg = BackendRegistry::new();
        reg.register(Arc::clone(&mock) as Arc<dyn DynVpnBackend>);
        let mgr = SessionManager::new_for_test(
            Arc::new(reg),
            Arc::new(DnsManager::new_with_dir(dir.clone())),
            dir.join("state.json"),
            20,
        );

        mgr.connect(make_req(VpnProtocol::OpenVpn, true))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(mock.starts.load(Ordering::SeqCst), 1);
        assert_eq!(mgr.get_status().await.state, ConnectionState::Connected);

        // Simulate an unexpected drop after the session reached Connected.
        let (sid, tx) = {
            let txs = mock.txs.lock().await;
            let (&sid, tx) = txs.iter().next().unwrap();
            (sid, tx.clone())
        };
        let _ = tx.send(SessionEvent {
            session_id: sid,
            event: BackendEvent::SessionEnded {
                reason: SessionEndReason::UnexpectedExit("network lost".into()),
            },
        });
        tokio::time::sleep(Duration::from_millis(260)).await;
        assert_eq!(mock.starts.load(Ordering::SeqCst), 3);
        assert_eq!(mgr.get_status().await.state, ConnectionState::Connected);

        let (sid, tx) = {
            let txs = mock.txs.lock().await;
            let (&sid, tx) = txs.iter().next().unwrap();
            (sid, tx.clone())
        };
        let _ = tx.send(SessionEvent {
            session_id: sid,
            event: BackendEvent::SessionEnded {
                reason: SessionEndReason::AuthFailed("bad password".into()),
            },
        });
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(mock.starts.load(Ordering::SeqCst), 3);
        assert_eq!(mgr.get_status().await.state, ConnectionState::Error);
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn clears_stored_secrets_when_reconnect_policies_are_disabled() {
        let dir = temp_state_dir("clear_secrets");
        let mock = MockBackend::new(VpnProtocol::OpenVpn);
        let mut reg = BackendRegistry::new();
        reg.register(Arc::clone(&mock) as Arc<dyn DynVpnBackend>);
        let mgr = SessionManager::new_for_test(
            Arc::new(reg),
            Arc::new(DnsManager::new_with_dir(dir.clone())),
            dir.join("state.json"),
            20,
        );

        let mut req = make_req(VpnProtocol::OpenVpn, false);
        req.policy.reconnect_on_resume = false;
        req.secrets
            .insert("password".into(), "super-secret-password".into());

        mgr.connect(req).await.unwrap();
        let sessions = mgr.sessions.lock().await;
        let entry = sessions.values().next().unwrap();
        assert!(entry.meta.as_ref().unwrap().request.secrets.is_empty());
        drop(sessions);

        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn enforces_full_tunnel_conflict_between_ikev2_and_wireguard() {
        let dir = temp_state_dir("ikev2_conflict");
        let ike_mock = MockBackend::new(VpnProtocol::IkeV2);
        let wg_mock = MockBackend::new(VpnProtocol::WireGuard);
        let mut reg = BackendRegistry::new();
        reg.register(Arc::clone(&ike_mock) as Arc<dyn DynVpnBackend>);
        reg.register(Arc::clone(&wg_mock) as Arc<dyn DynVpnBackend>);
        let mgr = SessionManager::new_for_test(
            Arc::new(reg),
            Arc::new(DnsManager::new_with_dir(dir.clone())),
            dir.join("state.json"),
            20,
        );

        let mut ike_full = make_req_for("ike1", VpnProtocol::IkeV2, false);
        ike_full.payload = ConnectPayload::IkeV2 {
            config: cat_vpn_core::IkeV2Config {
                remote_host: "vpn.corp.test".into(),
                remote_subnets: vec!["0.0.0.0/0".into()],
                ..Default::default()
            },
        };
        mgr.connect(ike_full).await.unwrap();

        let wg_split = make_req_for("wg_split", VpnProtocol::WireGuard, false);
        mgr.connect(wg_split).await.unwrap();
        assert_eq!(mgr.get_sessions().await.len(), 2);

        let mut wg_full = make_req_for("wg_full", VpnProtocol::WireGuard, false);
        wg_full.payload = ConnectPayload::WireGuard {
            config: WireGuardConfig {
                allowed_ips: vec!["0.0.0.0/0".into()],
                ..Default::default()
            },
        };
        let err = mgr.connect(wg_full).await.unwrap_err();
        assert!(matches!(err, BackendError::FatalConfig(_)));
        let _ = fs::remove_dir_all(dir);
    }
}
