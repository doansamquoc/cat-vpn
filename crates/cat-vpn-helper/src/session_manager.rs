use crate::backend::{
    BackendError, BackendEvent, BackendRegistry, PersistedSessionState, SessionEndReason,
    SessionEvent,
};
use crate::dns_manager::{ensure_run_dir, write_private_file, DnsManager};
use cat_vpn_core::{
    AuthPromptRequest, ConnectRequest, ConnectionState, LogEntry, StatusSnapshot, VpnProtocol,
};
use std::collections::VecDeque;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, oneshot, Mutex, Notify};

const MAX_LOG_LINES: usize = 500;
const STATE_FILE_NAME: &str = "active-session.json";
const MAX_BACKOFF_SECS: u64 = 30;

pub trait SessionEventSink: Send + Sync {
    fn on_status_changed(&self, snapshot: StatusSnapshot);
    fn on_web_auth_required(&self, url: String);
    fn on_auth_prompt_required(&self, prompt: AuthPromptRequest);
    fn on_log(&self, entry: LogEntry);
}

struct ActiveSessionMeta {
    session_id: u64,
    protocol: VpnProtocol,
    request: ConnectRequest,
    reconnect_cancel_tx: Option<oneshot::Sender<()>>,
    reconnect_wake: Arc<Notify>,
    waiting_reconnect: bool,
    reconnect_attempt: u32,
}

pub struct SessionManager {
    registry: Arc<BackendRegistry>,
    dns: Arc<DnsManager>,
    status: Arc<Mutex<StatusSnapshot>>,
    logs: Arc<Mutex<VecDeque<LogEntry>>>,
    op_lock: Arc<Mutex<()>>,
    active_session: Arc<Mutex<Option<ActiveSessionMeta>>>,
    next_session_id: Arc<AtomicU64>,
    last_activity_epoch: Arc<AtomicU64>,
    sink: Arc<Mutex<Option<Arc<dyn SessionEventSink>>>>,
    state_path: PathBuf,
    backoff_base_ms: u64,
}

impl SessionManager {
    pub fn new(
        registry: Arc<BackendRegistry>,
        dns: Arc<DnsManager>,
        last_activity_epoch: Arc<AtomicU64>,
    ) -> Arc<Self> {
        let state_path = ensure_run_dir().join(STATE_FILE_NAME);
        Arc::new(Self {
            registry,
            dns,
            status: Arc::new(Mutex::new(StatusSnapshot::default())),
            logs: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_LOG_LINES))),
            op_lock: Arc::new(Mutex::new(())),
            active_session: Arc::new(Mutex::new(None)),
            next_session_id: Arc::new(AtomicU64::new(0)),
            last_activity_epoch,
            sink: Arc::new(Mutex::new(None)),
            state_path,
            backoff_base_ms: 2_000,
        })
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
            status: Arc::new(Mutex::new(StatusSnapshot::default())),
            logs: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_LOG_LINES))),
            op_lock: Arc::new(Mutex::new(())),
            active_session: Arc::new(Mutex::new(None)),
            next_session_id: Arc::new(AtomicU64::new(0)),
            last_activity_epoch: Arc::new(AtomicU64::new(now_epoch())),
            sink: Arc::new(Mutex::new(None)),
            state_path,
            backoff_base_ms,
        })
    }

    pub async fn set_event_sink(&self, sink: Arc<dyn SessionEventSink>) {
        *self.sink.lock().await = Some(sink);
    }

    pub fn status_arc(&self) -> Arc<Mutex<StatusSnapshot>> {
        Arc::clone(&self.status)
    }

    pub async fn get_status(&self) -> StatusSnapshot {
        self.status.lock().await.clone()
    }

    pub async fn get_logs(&self) -> Vec<LogEntry> {
        self.logs.lock().await.iter().cloned().collect()
    }

    pub async fn connect(self: &Arc<Self>, request: ConnectRequest) -> Result<(), BackendError> {
        let _op = self.op_lock.lock().await;
        self.stop_active_locked(false).await;
        self.logs.lock().await.clear();
        self.start_attempt_locked(request, 0).await
    }

    pub async fn disconnect(&self) -> Result<(), BackendError> {
        let _op = self.op_lock.lock().await;
        self.stop_active_locked(true).await;
        Ok(())
    }

    pub async fn disconnect_if_protocol(&self, proto: VpnProtocol) {
        let _op = self.op_lock.lock().await;
        let matches = self
            .active_session
            .lock()
            .await
            .as_ref()
            .is_some_and(|s| s.protocol == proto);
        if matches {
            self.stop_active_locked(true).await;
        }
    }

    pub async fn submit_auth(
        &self,
        request_id: String,
        username: String,
        secret: String,
    ) -> Result<(), BackendError> {
        self.touch();
        let proto = self
            .active_session
            .lock()
            .await
            .as_ref()
            .map(|s| s.protocol)
            .ok_or_else(|| BackendError::Management("No active VPN session".into()))?;
        let backend = self
            .registry
            .get(proto)
            .ok_or(BackendError::UnsupportedProtocol(proto))?;
        backend.submit_auth(request_id, username, secret).await
    }

    pub async fn on_network_change(&self) {
        let (proto, waiting_reconnect, wake) = {
            let guard = self.active_session.lock().await;
            let Some(s) = guard.as_ref() else {
                return;
            };
            (
                s.protocol,
                s.waiting_reconnect,
                Arc::clone(&s.reconnect_wake),
            )
        };
        if waiting_reconnect {
            wake.notify_one();
            return;
        }
        if let Some(backend) = self.registry.get(proto) {
            self.record_log(LogEntry {
                timestamp_secs: now_epoch(),
                level: "INFO".into(),
                message: "Network change detected; refreshing VPN tunnel".into(),
            })
            .await;
            let _ = backend.on_network_change().await;
        }
    }

    pub async fn on_system_resume(&self) {
        let (proto, should_resume, waiting_reconnect, wake) = {
            let guard = self.active_session.lock().await;
            let Some(s) = guard.as_ref() else {
                return;
            };
            (
                s.protocol,
                s.request.policy.reconnect_on_resume,
                s.waiting_reconnect,
                Arc::clone(&s.reconnect_wake),
            )
        };
        if !should_resume {
            return;
        }
        if waiting_reconnect {
            wake.notify_one();
            return;
        }
        if let Some(backend) = self.registry.get(proto) {
            self.record_log(LogEntry {
                timestamp_secs: now_epoch(),
                level: "INFO".into(),
                message: "System resumed from sleep; refreshing VPN tunnel".into(),
            })
            .await;
            let _ = backend.on_system_resume().await;
        }
    }

    pub async fn recover_orphans_on_startup(&self) {
        if self.state_path.exists() {
            if let Ok(data) = fs::read_to_string(&self.state_path) {
                if let Ok(state) = serde_json::from_str::<PersistedSessionState>(&data) {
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

    async fn stop_active_locked(&self, emit_disconnected: bool) {
        let existing = {
            let mut guard = self.active_session.lock().await;
            guard.take()
        };

        if let Some(mut meta) = existing {
            if let Some(tx) = meta.reconnect_cancel_tx.take() {
                let _ = tx.send(());
            }
            if emit_disconnected {
                let mut st = self.status.lock().await;
                st.state = ConnectionState::Disconnecting;
                let snap = st.clone();
                drop(st);
                self.emit_status(snap).await;
            }
            if let Some(backend) = self.registry.get(meta.protocol) {
                let _ = backend.stop().await;
            }
        }

        self.clear_persisted_state();

        if emit_disconnected {
            let snap = StatusSnapshot::default();
            *self.status.lock().await = snap.clone();
            self.emit_status(snap).await;
        }
    }

    fn start_attempt_locked<'a>(
        self: &'a Arc<Self>,
        request: ConnectRequest,
        reconnect_attempt: u32,
    ) -> crate::backend::BoxFuture<'a, Result<(), BackendError>> {
        Box::pin(async move {
            let backend = self
                .registry
                .get(request.protocol)
                .ok_or(BackendError::UnsupportedProtocol(request.protocol))?;

            let session_id = self.next_session_id.fetch_add(1, Ordering::SeqCst) + 1;
            let wake = Arc::new(Notify::new());

            {
                let mut guard = self.active_session.lock().await;
                *guard = Some(ActiveSessionMeta {
                    session_id,
                    protocol: request.protocol,
                    request: request.clone(),
                    reconnect_cancel_tx: None,
                    reconnect_wake: Arc::clone(&wake),
                    waiting_reconnect: false,
                    reconnect_attempt,
                });
            }

            {
                let mut st = self.status.lock().await;
                *st = StatusSnapshot {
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
                let snap = st.clone();
                drop(st);
                self.emit_status(snap).await;
            }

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
                        let mut guard = self.active_session.lock().await;
                        if guard.as_ref().is_some_and(|s| s.session_id == session_id) {
                            *guard = None;
                        }
                    }
                    self.clear_persisted_state();
                    let mut st = self.status.lock().await;
                    st.state = ConnectionState::Error;
                    st.error_message = Some(e.to_string());
                    let snap = st.clone();
                    drop(st);
                    self.emit_status(snap).await;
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
            let is_current = self
                .active_session
                .lock()
                .await
                .as_ref()
                .is_some_and(|s| s.session_id == session_id);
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
                    if state == ConnectionState::Connected {
                        let mut guard = self.active_session.lock().await;
                        if let Some(meta) = guard.as_mut() {
                            if meta.session_id == session_id {
                                meta.reconnect_attempt = 0;
                            }
                        }
                    }
                    let mut st = self.status.lock().await;
                    st.state = state;
                    if vpn_ip.is_some() {
                        st.vpn_ip = vpn_ip;
                    }
                    if interface_name.is_some() {
                        st.interface_name = interface_name;
                    }
                    if state == ConnectionState::Connected {
                        if st.connected_since_epoch.is_none() {
                            st.connected_since_epoch = Some(now_epoch());
                        }
                        st.auth_url = None;
                        st.reconnect_attempt = 0;
                    }
                    if !state.is_active() {
                        st.connected_since_epoch = None;
                        st.auth_url = None;
                    }
                    st.error_message = error_message;
                    let snap = st.clone();
                    drop(st);
                    self.emit_status(snap).await;
                }
                BackendEvent::WebAuthRequired { url } => {
                    {
                        let mut st = self.status.lock().await;
                        st.auth_url = Some(url.clone());
                        let snap = st.clone();
                        drop(st);
                        self.emit_status(snap).await;
                    }
                    if let Some(sink) = self.sink.lock().await.clone() {
                        sink.on_web_auth_required(url);
                    }
                }
                BackendEvent::AuthPromptRequired(req) => {
                    if let Some(sink) = self.sink.lock().await.clone() {
                        sink.on_auth_prompt_required(req);
                    }
                }
                BackendEvent::StatsUpdated {
                    bytes_in,
                    bytes_out,
                    last_handshake_epoch,
                } => {
                    let mut st = self.status.lock().await;
                    st.bytes_in = bytes_in;
                    st.bytes_out = bytes_out;
                    if last_handshake_epoch.is_some() {
                        st.last_handshake_epoch = last_handshake_epoch;
                    }
                    let snap = st.clone();
                    drop(st);
                    self.emit_status(snap).await;
                }
                BackendEvent::ProcessStarted {
                    pid,
                    interface_name,
                } => {
                    self.persist_state(&PersistedSessionState {
                        session_id,
                        protocol,
                        profile_id: profile_id.clone(),
                        pid,
                        interface_name,
                        started_at: now_epoch(),
                    });
                }
                BackendEvent::Log(entry) => {
                    self.record_log(entry).await;
                }
                BackendEvent::SessionEnded { reason } => {
                    self.clear_persisted_state();
                    self.handle_session_ended(session_id, reason).await;
                    return;
                }
            }
        }
    }

    async fn handle_session_ended(self: &Arc<Self>, session_id: u64, reason: SessionEndReason) {
        match reason {
            SessionEndReason::UserStopped => {
                let mut guard = self.active_session.lock().await;
                if guard.as_ref().is_some_and(|s| s.session_id == session_id) {
                    *guard = None;
                }
                drop(guard);
                let snap = StatusSnapshot {
                    disconnect_reason: Some("Disconnected by user".into()),
                    ..Default::default()
                };
                *self.status.lock().await = snap.clone();
                self.emit_status(snap).await;
            }
            SessionEndReason::FatalError(msg) | SessionEndReason::AuthFailed(msg) => {
                let mut guard = self.active_session.lock().await;
                if guard.as_ref().is_some_and(|s| s.session_id == session_id) {
                    *guard = None;
                }
                drop(guard);
                let mut st = self.status.lock().await;
                st.state = ConnectionState::Error;
                st.connected_since_epoch = None;
                st.auth_url = None;
                st.error_message = Some(msg.clone());
                st.disconnect_reason = Some(msg);
                let snap = st.clone();
                drop(st);
                self.emit_status(snap).await;
            }
            SessionEndReason::UnexpectedExit(msg) => {
                let next_plan = {
                    let mut guard = self.active_session.lock().await;
                    let Some(meta) = guard.as_mut() else {
                        return;
                    };
                    if meta.session_id != session_id {
                        return;
                    }
                    let policy = &meta.request.policy;
                    let can_retry = policy.auto_reconnect
                        && (policy.max_reconnect_attempts == 0
                            || meta.reconnect_attempt < policy.max_reconnect_attempts);
                    if can_retry {
                        let attempt = meta.reconnect_attempt + 1;
                        let (cancel_tx, cancel_rx) = oneshot::channel();
                        meta.reconnect_attempt = attempt;
                        meta.reconnect_cancel_tx = Some(cancel_tx);
                        meta.waiting_reconnect = true;
                        let wake = Arc::clone(&meta.reconnect_wake);
                        let req = meta.request.clone();
                        Some((attempt, req, cancel_rx, wake))
                    } else {
                        *guard = None;
                        None
                    }
                };

                let Some((attempt, req, cancel_rx, wake)) = next_plan else {
                    let mut st = self.status.lock().await;
                    st.state = ConnectionState::Error;
                    st.connected_since_epoch = None;
                    st.auth_url = None;
                    st.error_message = Some(msg.clone());
                    st.disconnect_reason = Some(msg);
                    let snap = st.clone();
                    drop(st);
                    self.emit_status(snap).await;
                    return;
                };

                let delay = compute_backoff_delay(self.backoff_base_ms, attempt - 1);
                {
                    let mut st = self.status.lock().await;
                    st.state = ConnectionState::Reconnecting;
                    st.connected_since_epoch = None;
                    st.auth_url = None;
                    st.reconnect_attempt = attempt;
                    st.error_message = Some(msg.clone());
                    let snap = st.clone();
                    drop(st);
                    self.emit_status(snap).await;
                }
                self.record_log(LogEntry {
                    timestamp_secs: now_epoch(),
                    level: "WARN".into(),
                    message: format!(
                        "{msg} — retrying in {}ms (attempt {attempt})",
                        delay.as_millis()
                    ),
                })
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
                    let mut guard = self.active_session.lock().await;
                    if let Some(meta) = guard.as_mut() {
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
                };
                if still_same {
                    let _ = self.start_attempt_locked(req, attempt).await;
                }
            }
        }
    }

    async fn emit_status(&self, snapshot: StatusSnapshot) {
        if let Some(sink) = self.sink.lock().await.clone() {
            sink.on_status_changed(snapshot);
        }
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

    fn persist_state(&self, state: &PersistedSessionState) {
        if let Ok(json) = serde_json::to_string(state) {
            let _ = write_private_file(&self.state_path, &json);
        }
    }

    fn clear_persisted_state(&self) {
        let _ = fs::remove_file(&self.state_path);
    }

    fn touch(&self) {
        self.last_activity_epoch
            .store(now_epoch(), Ordering::Relaxed);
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
    use std::collections::HashMap;
    use std::sync::atomic::AtomicUsize;

    struct RecordingSink {
        states: Mutex<Vec<StatusSnapshot>>,
    }

    impl RecordingSink {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                states: Mutex::new(Vec::new()),
            })
        }
    }

    impl SessionEventSink for RecordingSink {
        fn on_status_changed(&self, snapshot: StatusSnapshot) {
            if let Ok(mut guard) = self.states.try_lock() {
                guard.push(snapshot);
            }
        }
        fn on_web_auth_required(&self, _url: String) {}
        fn on_auth_prompt_required(&self, _prompt: AuthPromptRequest) {}
        fn on_log(&self, _entry: LogEntry) {}
    }

    type MockSessionSender = Arc<Mutex<Option<(u64, mpsc::UnboundedSender<SessionEvent>)>>>;

    struct MockBackend {
        proto: VpnProtocol,
        starts: Arc<AtomicUsize>,
        stops: Arc<AtomicUsize>,
        net_changes: Arc<AtomicUsize>,
        resumes: Arc<AtomicUsize>,
        last_tx: MockSessionSender,
        fail_first_unexpected: bool,
    }

    impl MockBackend {
        fn new(proto: VpnProtocol) -> Arc<Self> {
            Arc::new(Self {
                proto,
                starts: Arc::new(AtomicUsize::new(0)),
                stops: Arc::new(AtomicUsize::new(0)),
                net_changes: Arc::new(AtomicUsize::new(0)),
                resumes: Arc::new(AtomicUsize::new(0)),
                last_tx: Arc::new(Mutex::new(None)),
                fail_first_unexpected: false,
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
            let fail_first = self.fail_first_unexpected;
            let last_tx = Arc::clone(&self.last_tx);
            Box::pin(async move {
                *last_tx.lock().await = Some((session_id, events.clone()));
                if fail_first && count == 1 {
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
            _request_id: String,
            _username: String,
            _secret: String,
        ) -> BoxFuture<'_, Result<(), BackendError>> {
            Box::pin(async { Ok(()) })
        }

        fn on_network_change(&self) -> BoxFuture<'_, Result<(), BackendError>> {
            self.net_changes.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        }

        fn on_system_resume(&self) -> BoxFuture<'_, Result<(), BackendError>> {
            self.resumes.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        }

        fn stop(&self) -> BoxFuture<'_, Result<(), BackendError>> {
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

    fn make_req(proto: VpnProtocol, auto_reconnect: bool) -> ConnectRequest {
        let payload = match proto {
            VpnProtocol::OpenVpn => ConnectPayload::OpenVpn {
                raw_ovpn: "client\nremote 1.2.3.4 1194\n".into(),
                sso_skip_initial_auth: false,
                saved_username: None,
            },
            VpnProtocol::WireGuard => ConnectPayload::WireGuard {
                config: WireGuardConfig::default(),
            },
        };
        ConnectRequest {
            schema_version: CONNECT_REQUEST_SCHEMA_VERSION,
            profile_id: "p1".into(),
            profile_name: "Test".into(),
            protocol: proto,
            payload,
            secrets: HashMap::new(),
            policy: ConnectionPolicy {
                auto_reconnect,
                reconnect_on_resume: true,
                max_reconnect_attempts: 3,
            },
        }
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
        let (old_id, old_tx) = mock.last_tx.lock().await.clone().unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(mgr.get_status().await.state, ConnectionState::Connected);

        // Start a second session and inject a stale Error event for session 1.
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

        // Unrelated protocol uninstall hook must not stop active OpenVPN session.
        mgr.disconnect_if_protocol(VpnProtocol::WireGuard).await;
        assert_eq!(mgr.get_status().await.state, ConnectionState::Connected);

        mgr.disconnect().await.unwrap();
        assert_eq!(mgr.get_status().await.state, ConnectionState::Disconnected);
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn auto_reconnects_on_unexpected_exit_but_not_on_auth_failure() {
        let dir = temp_state_dir("reconnect");
        let mock = Arc::new(MockBackend {
            proto: VpnProtocol::OpenVpn,
            starts: Arc::new(AtomicUsize::new(0)),
            stops: Arc::new(AtomicUsize::new(0)),
            net_changes: Arc::new(AtomicUsize::new(0)),
            resumes: Arc::new(AtomicUsize::new(0)),
            last_tx: Arc::new(Mutex::new(None)),
            fail_first_unexpected: true,
        });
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
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(mock.starts.load(Ordering::SeqCst), 2);
        assert_eq!(mgr.get_status().await.state, ConnectionState::Connected);

        // Auth failure must stop immediately without retrying.
        let (sid, tx) = mock.last_tx.lock().await.clone().unwrap();
        let _ = tx.send(SessionEvent {
            session_id: sid,
            event: BackendEvent::SessionEnded {
                reason: SessionEndReason::AuthFailed("bad password".into()),
            },
        });
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(mock.starts.load(Ordering::SeqCst), 2);
        assert_eq!(mgr.get_status().await.state, ConnectionState::Error);
        let _ = fs::remove_dir_all(dir);
    }
}
