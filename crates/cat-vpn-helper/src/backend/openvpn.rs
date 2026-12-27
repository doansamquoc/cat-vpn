use crate::backend::aws_saml::await_saml_callback;
use crate::backend::mgmt_protocol::{format_mgmt_arg, parse_mgmt_line, MgmtEvent};
use crate::backend::{
    BackendError, BackendEvent, BoxFuture, DynVpnBackend, PersistedSessionState, SessionEndReason,
    SessionEvent,
};
use crate::dns_manager::{ensure_run_dir, write_private_file, DnsManager};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use cat_vpn_core::{
    reinject_ovpn_secrets, sanitize_for_helper, validate_auth_url, AuthPromptKind,
    AuthPromptRequest, ConnectPayload, ConnectRequest, ConnectionState, LogEntry, VpnProtocol,
    SECRET_KEY_OVPN_KEY_PASSPHRASE, SECRET_KEY_OVPN_PASSWORD,
};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, oneshot, Mutex};
use uuid::Uuid;
use zeroize::Zeroize;

const DNS_HOOK_PATH: &str = "/usr/lib/cat-vpn/cat-vpn-dns-hook.sh";
const AWS_SAML_CALLBACK_ADDR: &str = "127.0.0.1:35001";

#[derive(Debug, Clone)]
struct OpenVpnStartParams {
    profile_id: String,
    profile_name: String,
    sso_skip_initial_auth: bool,
    saved_username: Option<String>,
    saved_password: Option<String>,
    saved_key_passphrase: Option<String>,
}

impl Drop for OpenVpnStartParams {
    fn drop(&mut self) {
        if let Some(ref mut pw) = self.saved_password {
            pw.zeroize();
        }
        if let Some(ref mut kp) = self.saved_key_passphrase {
            kp.zeroize();
        }
    }
}

struct SessionFilesGuard {
    config_path: PathBuf,
    mgmt_sock_path: PathBuf,
}

impl Drop for SessionFilesGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.config_path);
        let _ = fs::remove_file(&self.mgmt_sock_path);
    }
}

#[derive(Debug, Clone)]
enum PendingPrompt {
    UserPass { kind: String },
    PrivateKeyPassphrase,
    CrText,
    Crv1Otp { state_id: String, username: String },
}

struct SessionRuntime {
    session_id: u64,
    cancel_tx: Option<oneshot::Sender<()>>,
    mgmt_cmd_tx: mpsc::UnboundedSender<String>,
    pending_prompts: Arc<Mutex<HashMap<String, PendingPrompt>>>,
    waiting_browser_auth: Arc<AtomicBool>,
    task_handle: tokio::task::JoinHandle<()>,
}

pub struct OpenVpnBackend {
    active: Arc<Mutex<HashMap<u64, SessionRuntime>>>,
}

impl OpenVpnBackend {
    pub fn new() -> Self {
        Self {
            active: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl Default for OpenVpnBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl DynVpnBackend for OpenVpnBackend {
    fn protocol(&self) -> VpnProtocol {
        VpnProtocol::OpenVpn
    }

    fn start(
        &self,
        session_id: u64,
        request: ConnectRequest,
        events: mpsc::UnboundedSender<SessionEvent>,
        _dns: Arc<DnsManager>,
    ) -> BoxFuture<'_, Result<(), BackendError>> {
        Box::pin(async move {
            let (raw_ovpn, sso_skip_initial_auth, saved_username) = match &request.payload {
                ConnectPayload::OpenVpn {
                    raw_ovpn,
                    sso_skip_initial_auth,
                    saved_username,
                } => (
                    raw_ovpn.clone(),
                    *sso_skip_initial_auth,
                    saved_username.clone(),
                ),
                _ => {
                    return Err(BackendError::UnsupportedProtocol(request.protocol));
                }
            };

            let sanitized = sanitize_for_helper(&raw_ovpn);
            if sanitized.content.trim().is_empty() {
                return Err(BackendError::FatalConfig(
                    "Configuration is empty after sanitization".into(),
                ));
            }
            let mut config_text = reinject_ovpn_secrets(&sanitized, &request.secrets)
                .map_err(|e| BackendError::FatalConfig(e.to_string()))?;

            let params = OpenVpnStartParams {
                profile_id: request.profile_id.clone(),
                profile_name: request.profile_name.clone(),
                sso_skip_initial_auth,
                saved_username: saved_username.filter(|s| !s.trim().is_empty()),
                saved_password: request
                    .secrets
                    .get(SECRET_KEY_OVPN_PASSWORD)
                    .cloned()
                    .filter(|s| !s.is_empty()),
                saved_key_passphrase: request
                    .secrets
                    .get(SECRET_KEY_OVPN_KEY_PASSPHRASE)
                    .cloned()
                    .filter(|s| !s.is_empty()),
            };

            let run_dir = ensure_run_dir()?;
            let session_uuid = Uuid::new_v4();
            let config_path = run_dir.join(format!("session-{session_uuid}.ovpn"));
            let mgmt_sock_path = run_dir.join(format!("mgmt-{session_uuid}.sock"));

            let write_res = write_private_file(&config_path, &config_text);
            config_text.zeroize();
            write_res?;

            let files_guard = SessionFilesGuard {
                config_path: config_path.clone(),
                mgmt_sock_path: mgmt_sock_path.clone(),
            };

            let (cancel_tx, cancel_rx) = oneshot::channel();
            let (mgmt_cmd_tx, mgmt_cmd_rx) = mpsc::unbounded_channel();
            let pending_prompts = Arc::new(Mutex::new(HashMap::new()));
            let waiting_browser_auth = Arc::new(AtomicBool::new(false));
            let prompts_clone = Arc::clone(&pending_prompts);
            let waiting_clone = Arc::clone(&waiting_browser_auth);
            let active_ref = Arc::clone(&self.active);

            let emit = move |event: BackendEvent| {
                let _ = events.send(SessionEvent { session_id, event });
            };

            emit(BackendEvent::StateChanged {
                state: ConnectionState::Connecting,
                vpn_ip: None,
                interface_name: None,
                error_message: None,
            });

            if !sanitized.stripped_directives.is_empty() {
                emit(BackendEvent::Log(LogEntry {
                    timestamp_secs: now_epoch_secs(),
                    level: "INFO".into(),
                    message: format!(
                        "Sanitized directives: {}",
                        sanitized.stripped_directives.join(", ")
                    ),
                }));
            }

            let task_handle = tokio::spawn(async move {
                let _files_guard = files_guard;
                tracing::info!(
                    session_id,
                    profile_id = %params.profile_id,
                    profile_name = %params.profile_name,
                    "Starting OpenVPN session"
                );
                let end_reason = run_openvpn_session(
                    params,
                    sanitized.is_aws_saml,
                    config_path.clone(),
                    mgmt_sock_path.clone(),
                    mgmt_cmd_rx,
                    prompts_clone,
                    waiting_clone,
                    emit.clone(),
                    cancel_rx,
                )
                .await;

                drop(_files_guard);

                // Only clear this session's slot; other profiles keep running.
                {
                    let mut guard = active_ref.lock().await;
                    if guard
                        .get(&session_id)
                        .is_some_and(|s| s.session_id == session_id)
                    {
                        guard.remove(&session_id);
                    }
                }

                emit(BackendEvent::SessionEnded { reason: end_reason });
            });

            let mut guard = self.active.lock().await;
            guard.insert(
                session_id,
                SessionRuntime {
                    session_id,
                    cancel_tx: Some(cancel_tx),
                    mgmt_cmd_tx,
                    pending_prompts,
                    waiting_browser_auth,
                    task_handle,
                },
            );

            Ok(())
        })
    }

    fn submit_auth(
        &self,
        session_id: u64,
        request_id: String,
        username: String,
        mut secret: String,
    ) -> BoxFuture<'_, Result<(), BackendError>> {
        Box::pin(async move {
            let guard = self.active.lock().await;
            let Some(session) = guard.get(&session_id) else {
                secret.zeroize();
                return Err(BackendError::Management(
                    "No active VPN connection waiting for authentication".into(),
                ));
            };

            let prompt = {
                let mut map = session.pending_prompts.lock().await;
                map.remove(&request_id)
            };
            let Some(prompt) = prompt else {
                secret.zeroize();
                return Err(BackendError::Management(format!(
                    "Unknown or expired auth request '{request_id}'"
                )));
            };

            let send_res: Result<(), BackendError> = match prompt {
                PendingPrompt::UserPass { kind } => {
                    let u_cmd = format!(
                        "username {} {}",
                        format_mgmt_arg(&kind),
                        format_mgmt_arg(&username)
                    );
                    let p_cmd = format!(
                        "password {} {}",
                        format_mgmt_arg(&kind),
                        format_mgmt_arg(&secret)
                    );
                    session
                        .mgmt_cmd_tx
                        .send(u_cmd)
                        .map_err(|_| BackendError::Management("Management writer closed".into()))
                        .and_then(|()| {
                            session.mgmt_cmd_tx.send(p_cmd).map_err(|_| {
                                BackendError::Management("Management writer closed".into())
                            })
                        })
                }
                PendingPrompt::PrivateKeyPassphrase => {
                    let p_cmd = format!("password \"Private Key\" {}", format_mgmt_arg(&secret));
                    session
                        .mgmt_cmd_tx
                        .send(p_cmd)
                        .map_err(|_| BackendError::Management("Management writer closed".into()))
                }
                PendingPrompt::CrText => {
                    let mut encoded = B64.encode(secret.as_bytes());
                    let cmd = format!("cr-response {encoded}");
                    encoded.zeroize();
                    session
                        .mgmt_cmd_tx
                        .send(cmd)
                        .map_err(|_| BackendError::Management("Management writer closed".into()))
                }
                PendingPrompt::Crv1Otp {
                    state_id,
                    username: cr_user,
                } => {
                    let final_user = if username.trim().is_empty() {
                        cr_user
                    } else {
                        username
                    };
                    let mut cr_password = format!("CRV1::{state_id}::{secret}");
                    let u_cmd = format!("username \"Auth\" {}", format_mgmt_arg(&final_user));
                    let p_cmd = format!("password \"Auth\" {}", format_mgmt_arg(&cr_password));
                    cr_password.zeroize();
                    session
                        .mgmt_cmd_tx
                        .send(u_cmd)
                        .map_err(|_| BackendError::Management("Management writer closed".into()))
                        .and_then(|()| {
                            session.mgmt_cmd_tx.send(p_cmd).map_err(|_| {
                                BackendError::Management("Management writer closed".into())
                            })
                        })
                }
            };

            secret.zeroize();
            send_res
        })
    }

    fn on_network_change(&self, session_id: u64) -> BoxFuture<'_, Result<(), BackendError>> {
        Box::pin(async move {
            let guard = self.active.lock().await;
            if let Some(session) = guard.get(&session_id) {
                if !session.waiting_browser_auth.load(Ordering::Relaxed) {
                    let _ = session.mgmt_cmd_tx.send("signal SIGUSR1".to_string());
                }
            }
            Ok(())
        })
    }

    fn on_system_resume(&self, session_id: u64) -> BoxFuture<'_, Result<(), BackendError>> {
        self.on_network_change(session_id)
    }

    fn stop(&self, session_id: u64) -> BoxFuture<'_, Result<(), BackendError>> {
        Box::pin(async move {
            let existing = {
                let mut guard = self.active.lock().await;
                guard.remove(&session_id)
            };
            if let Some(mut session) = existing {
                let _ = session.mgmt_cmd_tx.send("signal SIGTERM".to_string());
                if let Some(tx) = session.cancel_tx.take() {
                    let _ = tx.send(());
                }
                let _ = tokio::time::timeout(Duration::from_secs(5), session.task_handle).await;
            }
            Ok(())
        })
    }

    fn cleanup_orphan(
        &self,
        state: &PersistedSessionState,
        _dns: Arc<DnsManager>,
    ) -> BoxFuture<'_, Result<(), BackendError>> {
        let pid = state.pid;
        Box::pin(async move {
            if let Some(p) = pid {
                kill_orphan_openvpn_pid(p).await;
            }
            if let Ok(run_dir) = ensure_run_dir() {
                if let Ok(entries) = fs::read_dir(&run_dir) {
                    for entry in entries.flatten() {
                        let name = entry.file_name().to_string_lossy().to_string();
                        if (name.starts_with("session-") && name.ends_with(".ovpn"))
                            || (name.starts_with("mgmt-") && name.ends_with(".sock"))
                        {
                            let _ = fs::remove_file(entry.path());
                        }
                    }
                }
            }
            Ok(())
        })
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_openvpn_session<F>(
    params: OpenVpnStartParams,
    is_aws_saml: bool,
    config_path: PathBuf,
    mgmt_sock_path: PathBuf,
    mut mgmt_cmd_rx: mpsc::UnboundedReceiver<String>,
    pending_prompts: Arc<Mutex<HashMap<String, PendingPrompt>>>,
    waiting_browser_auth: Arc<AtomicBool>,
    emit: F,
    mut cancel_rx: oneshot::Receiver<()>,
) -> SessionEndReason
where
    F: Fn(BackendEvent) + Send + Sync + Clone + 'static,
{
    let mut phase_override_creds: Option<(String, String)> = None;
    let mut saml_rx_pending: Option<oneshot::Receiver<Result<String, BackendError>>> = None;
    let mut saml_cancel_tx: Option<oneshot::Sender<()>> = None;
    let mut saml_state_id: Option<String> = None;

    loop {
        let _ = fs::remove_file(&mgmt_sock_path);
        let mut child = match spawn_openvpn(&config_path, &mgmt_sock_path) {
            Ok(c) => c,
            Err(e) => return SessionEndReason::FatalError(e.to_string()),
        };

        emit(BackendEvent::ProcessStarted {
            pid: child.id(),
            interface_name: None,
        });

        let recent_output: Arc<Mutex<VecDeque<String>>> =
            Arc::new(Mutex::new(VecDeque::with_capacity(30)));
        let mgmt_attached = Arc::new(AtomicBool::new(false));

        let mut output_tasks = Vec::new();
        if let Some(stdout) = child.stdout.take() {
            output_tasks.push(spawn_output_reader(
                stdout,
                "INFO",
                emit.clone(),
                Arc::clone(&recent_output),
                Arc::clone(&mgmt_attached),
            ));
        }
        if let Some(stderr) = child.stderr.take() {
            output_tasks.push(spawn_output_reader(
                stderr,
                "WARN",
                emit.clone(),
                Arc::clone(&recent_output),
                Arc::clone(&mgmt_attached),
            ));
        }

        let stream = match connect_mgmt_socket(&mgmt_sock_path, &mut child, &recent_output).await {
            Ok(s) => s,
            Err(e) => {
                terminate_child(&mut child).await;
                for h in output_tasks {
                    h.abort();
                }
                if let Some(tx) = saml_cancel_tx.take() {
                    let _ = tx.send(());
                }
                return SessionEndReason::UnexpectedExit(e.to_string());
            }
        };

        let (reader, mut writer) = stream.into_split();
        let mut lines = BufReader::new(reader).lines();

        mgmt_attached.store(true, Ordering::Relaxed);
        if let Err(e) = writer
            .write_all(b"state on\nlog on\nbytecount 2\necho on\nhold release\n")
            .await
        {
            terminate_child(&mut child).await;
            for h in output_tasks {
                h.abort();
            }
            return SessionEndReason::UnexpectedExit(format!("Management handshake failed: {e}"));
        }

        let mut tried_saved_userpass = false;
        let mut tried_sso_skip = false;
        let mut tried_saved_keypass = false;
        let mut auth_failed_once = false;
        let mut key_failed_once = false;
        let mut consecutive_resets: u32 = 0;
        let mut ever_connected_or_pending = false;
        let mut need_phase2_reconnect = false;
        let mut user_cancelled = false;
        let mut fatal_reason: Option<SessionEndReason> = None;

        loop {
            tokio::select! {
                _ = &mut cancel_rx => {
                    user_cancelled = true;
                    if let Some(tx) = saml_cancel_tx.take() {
                        let _ = tx.send(());
                    }
                    let _ = writer.write_all(b"signal SIGTERM\n").await;
                    break;
                }
                Some(cmd) = mgmt_cmd_rx.recv() => {
                    let mut line = cmd;
                    if !line.ends_with('\n') {
                        line.push('\n');
                    }
                    let write_err = writer.write_all(line.as_bytes()).await.is_err();
                    line.zeroize();
                    if write_err {
                        break;
                    }
                }
                saml_res = async {
                    match &mut saml_rx_pending {
                        Some(rx) => rx.await,
                        None => std::future::pending().await,
                    }
                } => {
                    saml_rx_pending = None;
                    saml_cancel_tx = None;
                    waiting_browser_auth.store(false, Ordering::Relaxed);
                    match saml_res {
                        Ok(Ok(saml_response)) => {
                            let sid = saml_state_id.take().unwrap_or_default();
                            phase_override_creds = Some((
                                "N/A".to_string(),
                                format!("CRV1::{sid}::{saml_response}"),
                            ));
                            need_phase2_reconnect = true;
                            let _ = writer.write_all(b"signal SIGTERM\n").await;
                            emit(BackendEvent::StateChanged {
                                state: ConnectionState::Connecting,
                                vpn_ip: None,
                                interface_name: None,
                                error_message: None,
                            });
                            break;
                        }
                        Ok(Err(e)) => {
                            fatal_reason = Some(SessionEndReason::AuthFailed(e.to_string()));
                            let _ = writer.write_all(b"signal SIGTERM\n").await;
                            break;
                        }
                        Err(_) => {
                            fatal_reason = Some(SessionEndReason::AuthFailed(
                                "SAML callback channel closed".into(),
                            ));
                            let _ = writer.write_all(b"signal SIGTERM\n").await;
                            break;
                        }
                    }
                }
                line_res = lines.next_line() => {
                    match line_res {
                        Ok(Some(line)) => {
                            if let Some(evt) = parse_mgmt_line(&line) {
                                match evt {
                                    MgmtEvent::HoldWaiting => {
                                        let _ = writer.write_all(b"hold release\n").await;
                                    }
                                    MgmtEvent::State { mapped, local_ip, description, raw_state } => {
                                        if raw_state == "EXITING"
                                            && description.contains("server-pushed-halt")
                                        {
                                            if fatal_reason.is_none() {
                                                fatal_reason = Some(SessionEndReason::AuthFailed(
                                                    "Disconnected by VPN server (server-pushed-halt)".into(),
                                                ));
                                            }
                                            break;
                                        }
                                        if matches!(
                                            raw_state.as_str(),
                                            "GET_CONFIG" | "ASSIGN_IP" | "ADD_ROUTES" | "CONNECTED"
                                        ) {
                                            pending_prompts.lock().await.clear();
                                            waiting_browser_auth.store(false, Ordering::Relaxed);
                                        }
                                        if raw_state == "CONNECTED" {
                                            auth_failed_once = false;
                                            key_failed_once = false;
                                        }
                                        if matches!(raw_state.as_str(), "CONNECTED" | "AUTH_PENDING") {
                                            ever_connected_or_pending = true;
                                            consecutive_resets = 0;
                                        } else if raw_state == "RECONNECTING"
                                            && description.contains("connection-reset")
                                            && !ever_connected_or_pending
                                        {
                                            consecutive_resets = consecutive_resets.saturating_add(1);
                                            if consecutive_resets >= 5 {
                                                let msg = "Connection reset repeatedly by server after TLS verify — verify credentials, auth mode, or server configuration.".to_string();
                                                emit(BackendEvent::Log(LogEntry {
                                                    timestamp_secs: now_epoch_secs(),
                                                    level: "ERR".into(),
                                                    message: msg.clone(),
                                                }));
                                                fatal_reason = Some(SessionEndReason::AuthFailed(msg));
                                                let _ = writer.write_all(b"signal SIGTERM\n").await;
                                                break;
                                            }
                                        }
                                        if raw_state != "EXITING" {
                                            let err_msg = if mapped == ConnectionState::Error {
                                                Some(description)
                                            } else {
                                                None
                                            };
                                            emit(BackendEvent::StateChanged {
                                                state: mapped,
                                                vpn_ip: local_ip,
                                                interface_name: None,
                                                error_message: err_msg,
                                            });
                                        }
                                    }
                                    MgmtEvent::ByteCount { bytes_in, bytes_out } => {
                                        emit(BackendEvent::StatsUpdated {
                                            bytes_in,
                                            bytes_out,
                                            last_handshake_epoch: None,
                                        });
                                    }
                                    MgmtEvent::WebAuthUrl(raw_url) => {
                                        match validate_auth_url(&raw_url) {
                                            Ok(safe_url) => {
                                                pending_prompts.lock().await.clear();
                                                waiting_browser_auth.store(true, Ordering::Relaxed);
                                                emit(BackendEvent::StateChanged {
                                                    state: ConnectionState::WaitingForBrowserAuth,
                                                    vpn_ip: None,
                                                    interface_name: None,
                                                    error_message: None,
                                                });
                                                emit(BackendEvent::WebAuthRequired { url: safe_url });
                                            }
                                            Err(e) => {
                                                emit(BackendEvent::Log(LogEntry {
                                                    timestamp_secs: now_epoch_secs(),
                                                    level: "WARN".into(),
                                                    message: format!("Blocked unsafe auth URL: {e}"),
                                                }));
                                            }
                                        }
                                    }
                                    MgmtEvent::CrTextPrompt { echo, prompt } => {
                                        let req_id = Uuid::new_v4().to_string();
                                        pending_prompts.lock().await.insert(
                                            req_id.clone(),
                                            PendingPrompt::CrText,
                                        );
                                        emit(BackendEvent::AuthPromptRequired(AuthPromptRequest {
                                            session_id: 0,
                                            request_id: req_id,
                                            kind: AuthPromptKind::OtpChallenge,
                                            prompt,
                                            echo,
                                            username_prefill: None,
                                            state_id: None,
                                            can_skip_for_sso: false,
                                            failed_previous: false,
                                        }));
                                    }
                                    MgmtEvent::DynamicChallenge { flags, state_id, username, challenge_text } => {
                                        if (is_aws_saml || flags.contains('R'))
                                            && challenge_text.starts_with("http")
                                        {
                                            if let Ok(safe_url) = validate_auth_url(&challenge_text) {
                                                // Cancel any previous SAML callback before starting a new one.
                                                if let Some(prev_tx) = saml_cancel_tx.take() {
                                                    let _ = prev_tx.send(());
                                                }
                                                saml_state_id = Some(state_id);
                                                let (saml_done_tx, saml_done_rx) = oneshot::channel();
                                                let (cb_cancel_tx, cb_cancel_rx) = oneshot::channel();
                                                tokio::spawn(async move {
                                                    let res = await_saml_callback(AWS_SAML_CALLBACK_ADDR, cb_cancel_rx).await;
                                                    let _ = saml_done_tx.send(res);
                                                });
                                                saml_cancel_tx = Some(cb_cancel_tx);
                                                saml_rx_pending = Some(saml_done_rx);
                                                waiting_browser_auth.store(true, Ordering::Relaxed);

                                                emit(BackendEvent::StateChanged {
                                                    state: ConnectionState::WaitingForBrowserAuth,
                                                    vpn_ip: None,
                                                    interface_name: None,
                                                    error_message: None,
                                                });
                                                emit(BackendEvent::WebAuthRequired { url: safe_url });
                                            }
                                        } else {
                                            let req_id = Uuid::new_v4().to_string();
                                            pending_prompts.lock().await.insert(
                                                req_id.clone(),
                                                PendingPrompt::Crv1Otp {
                                                    state_id: state_id.clone(),
                                                    username: username.clone(),
                                                },
                                            );
                                            emit(BackendEvent::AuthPromptRequired(AuthPromptRequest {
                                                session_id: 0,
                                                request_id: req_id,
                                                kind: AuthPromptKind::OtpChallenge,
                                                prompt: if challenge_text.is_empty() {
                                                    "Enter verification code".into()
                                                } else {
                                                    challenge_text
                                                },
                                                echo: flags.contains('E'),
                                                username_prefill: Some(username),
                                                state_id: Some(state_id),
                                                can_skip_for_sso: false,
                                                failed_previous: false,
                                            }));
                                        }
                                    }
                                    MgmtEvent::PasswordVerificationFailed { kind, reason } => {
                                        emit(BackendEvent::Log(LogEntry {
                                            timestamp_secs: now_epoch_secs(),
                                            level: "WARN".into(),
                                            message: format!("Authentication failed ({kind}): {reason}"),
                                        }));
                                        if kind == "Private Key" {
                                            key_failed_once = true;
                                        } else {
                                            auth_failed_once = true;
                                        }
                                    }
                                    MgmtEvent::PasswordNeeded { kind } => {
                                        if kind == "Private Key" {
                                            if !key_failed_once && !tried_saved_keypass {
                                                if let Some(ref kp) = params.saved_key_passphrase {
                                                    tried_saved_keypass = true;
                                                    let mut cmd = format!("password \"Private Key\" {}\n", format_mgmt_arg(kp));
                                                    let _ = writer.write_all(cmd.as_bytes()).await;
                                                    cmd.zeroize();
                                                    continue;
                                                }
                                            }
                                            let req_id = Uuid::new_v4().to_string();
                                            pending_prompts.lock().await.insert(req_id.clone(), PendingPrompt::PrivateKeyPassphrase);
                                            emit(BackendEvent::AuthPromptRequired(AuthPromptRequest {
                                                session_id: 0,
                                                request_id: req_id,
                                                kind: AuthPromptKind::PrivateKeyPassphrase,
                                                prompt: if key_failed_once {
                                                    "Incorrect passphrase. Enter private key passphrase:".into()
                                                } else {
                                                    "Enter private key passphrase:".into()
                                                },
                                                echo: false,
                                                username_prefill: None,
                                                state_id: None,
                                                can_skip_for_sso: false,
                                                failed_previous: key_failed_once,
                                            }));
                                        } else if let Some((ref u, ref p)) = phase_override_creds {
                                            let mut cmd = format!(
                                                "username {} {}\npassword {} {}\n",
                                                format_mgmt_arg(&kind),
                                                format_mgmt_arg(u),
                                                format_mgmt_arg(&kind),
                                                format_mgmt_arg(p)
                                            );
                                            let _ = writer.write_all(cmd.as_bytes()).await;
                                            cmd.zeroize();
                                        } else if is_aws_saml && !auth_failed_once {
                                            let cmd = format!(
                                                "username {} \"N/A\"\npassword {} \"ACS::35001\"\n",
                                                format_mgmt_arg(&kind),
                                                format_mgmt_arg(&kind),
                                            );
                                            let _ = writer.write_all(cmd.as_bytes()).await;
                                        } else if !auth_failed_once {
                                            if !tried_saved_userpass {
                                                if let (Some(u), Some(p)) = (&params.saved_username, &params.saved_password) {
                                                    if !u.trim().is_empty() && !p.is_empty() {
                                                        tried_saved_userpass = true;
                                                        let mut cmd = format!(
                                                            "username {} {}\npassword {} {}\n",
                                                            format_mgmt_arg(&kind),
                                                            format_mgmt_arg(u),
                                                            format_mgmt_arg(&kind),
                                                            format_mgmt_arg(p)
                                                        );
                                                        let _ = writer.write_all(cmd.as_bytes()).await;
                                                        cmd.zeroize();
                                                        continue;
                                                    }
                                                }
                                            }
                                            if params.sso_skip_initial_auth && !tried_sso_skip {
                                                tried_sso_skip = true;
                                                let cmd = format!(
                                                    "username {} \"\"\npassword {} \"\"\n",
                                                    format_mgmt_arg(&kind),
                                                    format_mgmt_arg(&kind),
                                                );
                                                let _ = writer.write_all(cmd.as_bytes()).await;
                                                continue;
                                            }
                                            let req_id = Uuid::new_v4().to_string();
                                            pending_prompts.lock().await.insert(
                                                req_id.clone(),
                                                PendingPrompt::UserPass { kind },
                                            );
                                            emit(BackendEvent::AuthPromptRequired(AuthPromptRequest {
                                                session_id: 0,
                                                request_id: req_id,
                                                kind: AuthPromptKind::UserPass,
                                                prompt: "Enter VPN credentials".into(),
                                                echo: true,
                                                username_prefill: params.saved_username.clone(),
                                                state_id: None,
                                                can_skip_for_sso: true,
                                                failed_previous: false,
                                            }));
                                        } else {
                                            let req_id = Uuid::new_v4().to_string();
                                            pending_prompts.lock().await.insert(
                                                req_id.clone(),
                                                PendingPrompt::UserPass { kind },
                                            );
                                            emit(BackendEvent::AuthPromptRequired(AuthPromptRequest {
                                                session_id: 0,
                                                request_id: req_id,
                                                kind: AuthPromptKind::UserPass,
                                                prompt: "Authentication failed. Re-enter credentials:".into(),
                                                echo: true,
                                                username_prefill: params.saved_username.clone(),
                                                state_id: None,
                                                can_skip_for_sso: true,
                                                failed_previous: true,
                                            }));
                                        }
                                    }
                                    MgmtEvent::Log { timestamp_secs, level, message } => {
                                        let halt_message = server_halt_message(&message);
                                        emit(BackendEvent::Log(LogEntry {
                                            timestamp_secs,
                                            level,
                                            message,
                                        }));
                                        if let Some(halt_message) = halt_message {
                                            fatal_reason = Some(SessionEndReason::AuthFailed(
                                                halt_message,
                                            ));
                                            let _ = writer.write_all(b"signal SIGTERM\n").await;
                                            break;
                                        }
                                    }
                                    MgmtEvent::FatalError(msg) => {
                                        emit(BackendEvent::Log(LogEntry {
                                            timestamp_secs: now_epoch_secs(),
                                            level: "ERR".into(),
                                            message: msg.clone(),
                                        }));
                                        fatal_reason = Some(SessionEndReason::FatalError(msg));
                                        let _ = writer.write_all(b"signal SIGTERM\n").await;
                                        break;
                                    }
                                }
                            }
                        }
                        Ok(None) | Err(_) => break,
                    }
                }
            }
        }

        let exit_status = terminate_child(&mut child).await;
        for h in output_tasks {
            h.abort();
        }

        if user_cancelled {
            if let Some(tx) = saml_cancel_tx.take() {
                let _ = tx.send(());
            }
            waiting_browser_auth.store(false, Ordering::Relaxed);
            return SessionEndReason::UserStopped;
        }
        if let Some(reason) = fatal_reason {
            if let Some(tx) = saml_cancel_tx.take() {
                let _ = tx.send(());
            }
            waiting_browser_auth.store(false, Ordering::Relaxed);
            return reason;
        }
        if need_phase2_reconnect {
            continue;
        }
        if let Some(rx) = saml_rx_pending.take() {
            // OpenVPN exited after AUTH_FAILED,CRV1:R:...; wait for browser SAML POST or cancel.
            tokio::select! {
                _ = &mut cancel_rx => {
                    if let Some(tx) = saml_cancel_tx.take() {
                        let _ = tx.send(());
                    }
                    waiting_browser_auth.store(false, Ordering::Relaxed);
                    return SessionEndReason::UserStopped;
                }
                saml_res = rx => {
                    saml_cancel_tx = None;
                    waiting_browser_auth.store(false, Ordering::Relaxed);
                    match saml_res {
                        Ok(Ok(saml_response)) => {
                            let sid = saml_state_id.take().unwrap_or_default();
                            phase_override_creds =
                                Some(("N/A".to_string(), format!("CRV1::{sid}::{saml_response}")));
                            emit(BackendEvent::StateChanged {
                                state: ConnectionState::Connecting,
                                vpn_ip: None,
                                interface_name: None,
                                error_message: None,
                            });
                            continue;
                        }
                        Ok(Err(e)) => return SessionEndReason::AuthFailed(e.to_string()),
                        Err(_) => {
                            return SessionEndReason::AuthFailed("SAML callback cancelled".into());
                        }
                    }
                }
            }
        }

        // Unexpected exit: let SessionManager decide whether to auto-reconnect or display error.
        let detail = recent_output.lock().await.back().cloned();
        let msg = match (exit_status, detail) {
            (Some(status), Some(last_line)) => {
                format!("OpenVPN exited unexpectedly ({status}): {last_line}")
            }
            (Some(status), None) => format!("OpenVPN exited unexpectedly ({status})"),
            (None, Some(last_line)) => format!("OpenVPN disconnected unexpectedly: {last_line}"),
            (None, None) => "OpenVPN process terminated unexpectedly".to_string(),
        };
        return SessionEndReason::UnexpectedExit(msg);
    }
}

fn server_halt_message(text: &str) -> Option<String> {
    let marker = "Halt command was pushed by server (";
    let start = text.find(marker)? + marker.len();
    let reason = text[start..]
        .split(')')
        .next()
        .unwrap_or("")
        .trim()
        .trim_matches('\'')
        .trim();
    if reason.is_empty() {
        Some("Disconnected by VPN server".into())
    } else {
        Some(format!("Disconnected by VPN server: {reason}"))
    }
}

fn resolve_openvpn_binary() -> &'static str {
    for candidate in ["/usr/sbin/openvpn", "/usr/bin/openvpn"] {
        if Path::new(candidate).exists() {
            return candidate;
        }
    }
    "openvpn"
}

fn spawn_output_reader<R, F>(
    reader: R,
    default_level: &'static str,
    emit: F,
    recent_output: Arc<Mutex<VecDeque<String>>>,
    mgmt_attached: Arc<AtomicBool>,
) -> tokio::task::JoinHandle<()>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
    F: Fn(BackendEvent) + Send + Sync + 'static,
{
    tokio::spawn(async move {
        let mut lines = BufReader::new(reader).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            {
                let mut buf = recent_output.lock().await;
                if buf.len() >= 30 {
                    buf.pop_front();
                }
                buf.push_back(trimmed.to_string());
            }
            if !mgmt_attached.load(Ordering::Relaxed) {
                let level = if trimmed.contains("error")
                    || trimmed.contains("ERROR")
                    || trimmed.contains("FATAL")
                    || trimmed.contains("Options error")
                {
                    "ERR"
                } else {
                    default_level
                };
                emit(BackendEvent::Log(LogEntry {
                    timestamp_secs: now_epoch_secs(),
                    level: level.into(),
                    message: trimmed.to_string(),
                }));
            }
        }
    })
}

fn spawn_openvpn(config_path: &Path, mgmt_sock_path: &Path) -> Result<Child, BackendError> {
    let bin = resolve_openvpn_binary();
    let mut cmd = Command::new(bin);
    cmd.arg("--config")
        .arg(config_path)
        .arg("--management")
        .arg(mgmt_sock_path)
        .arg("unix")
        .arg("--management-hold")
        .arg("--management-query-passwords")
        .arg("--management-forget-disconnect")
        .arg("--auth-retry")
        .arg("interact")
        .arg("--setenv")
        .arg("IV_SSO")
        .arg("webauth,openurl,crtext")
        .arg("--setenv")
        .arg("IV_GUI_VER")
        .arg(concat!("CatVPN_", env!("CARGO_PKG_VERSION")))
        .arg("--verb")
        .arg("3");

    if Path::new(DNS_HOOK_PATH).exists() {
        cmd.arg("--script-security")
            .arg("2")
            .arg("--up")
            .arg(DNS_HOOK_PATH)
            .arg("--down")
            .arg(DNS_HOOK_PATH)
            .arg("--down-pre");
    }

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    cmd.spawn()
        .map_err(|e| BackendError::Transient(format!("Failed to launch {bin}: {e}")))
}

async fn connect_mgmt_socket(
    sock_path: &Path,
    child: &mut Child,
    recent_output: &Arc<Mutex<VecDeque<String>>>,
) -> Result<UnixStream, BackendError> {
    for _ in 0..200 {
        if let Ok(Some(status)) = child.try_wait() {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let buf = recent_output.lock().await;
            let detail = buf
                .iter()
                .rev()
                .find(|l| {
                    let lower = l.to_ascii_lowercase();
                    lower.contains("error")
                        || lower.contains("fatal")
                        || lower.contains("failed")
                        || lower.contains("cannot")
                })
                .or_else(|| buf.back())
                .cloned();
            let msg = match detail {
                Some(d) => format!("openvpn exited ({status}): {d}"),
                None => format!("openvpn exited prematurely with status {status}"),
            };
            return Err(BackendError::Transient(msg));
        }
        if sock_path.exists() {
            if let Ok(stream) = UnixStream::connect(sock_path).await {
                return Ok(stream);
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    Err(BackendError::Management(
        "Timed out waiting for OpenVPN management socket".into(),
    ))
}

async fn terminate_child(child: &mut Child) -> Option<std::process::ExitStatus> {
    if let Ok(Some(status)) = child.try_wait() {
        return Some(status);
    }
    match tokio::time::timeout(Duration::from_secs(3), child.wait()).await {
        Ok(Ok(status)) => Some(status),
        _ => {
            let _ = child.kill().await;
            child.wait().await.ok()
        }
    }
}

async fn kill_orphan_openvpn_pid(pid: u32) {
    let cmdline_path = format!("/proc/{pid}/cmdline");
    let Ok(bytes) = fs::read(&cmdline_path) else {
        return;
    };
    let text = String::from_utf8_lossy(&bytes);
    if !text.contains("openvpn") {
        return;
    }
    let pid_str = pid.to_string();
    let _ = Command::new("kill")
        .args(["-TERM", &pid_str])
        .status()
        .await;
    for _ in 0..10 {
        if !Path::new(&cmdline_path).exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let _ = Command::new("kill")
        .args(["-KILL", &pid_str])
        .status()
        .await;
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_server_pushed_halt_as_non_retryable() {
        let message = server_halt_message(
            "2026-12-26 10:21:20 Halt command was pushed by server ('disconnected due to new connection by same user')",
        )
        .unwrap();
        assert!(message.contains("new connection by same user"));
        assert!(server_halt_message("Initialization Sequence Completed").is_none());
    }
}
