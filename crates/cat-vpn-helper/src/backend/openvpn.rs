use crate::backend::aws_saml::await_saml_callback;
use crate::backend::mgmt_protocol::{format_mgmt_arg, parse_mgmt_line, MgmtEvent};
use crate::backend::{BackendError, BackendEvent, StartParams, VpnBackend};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use cat_vpn_core::{sanitize_for_helper, validate_auth_url, AuthPromptKind, AuthPromptRequest, ConnectionState, LogEntry};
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

const DNS_HOOK_PATH: &str = "/usr/lib/cat-vpn/cat-vpn-dns-hook.sh";
const AWS_SAML_CALLBACK_ADDR: &str = "127.0.0.1:35001";

#[derive(Debug, Clone)]
enum PendingPrompt {
    UserPass {
        kind: String,
    },
    PrivateKeyPassphrase,
    CrText,
    Crv1Otp {
        state_id: String,
        username: String,
    },
}

struct SessionRuntime {
    cancel_tx: Option<oneshot::Sender<()>>,
    mgmt_cmd_tx: mpsc::UnboundedSender<String>,
    pending_prompts: Arc<Mutex<HashMap<String, PendingPrompt>>>,
    task_handle: tokio::task::JoinHandle<()>,
}

pub struct OpenVpnBackend {
    active: Arc<Mutex<Option<SessionRuntime>>>,
}

impl OpenVpnBackend {
    pub fn new() -> Self {
        Self {
            active: Arc::new(Mutex::new(None)),
        }
    }
}

impl Default for OpenVpnBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl VpnBackend for OpenVpnBackend {
    async fn start(
        &self,
        params: StartParams,
        events: mpsc::UnboundedSender<BackendEvent>,
    ) -> Result<(), BackendError> {
        self.stop().await?;

        let sanitized = sanitize_for_helper(&params.raw_ovpn);
        if sanitized.content.trim().is_empty() {
            return Err(BackendError::InvalidConfig(
                "Configuration is empty after sanitization".into(),
            ));
        }

        let run_dir = ensure_run_dir()?;
        let session_uuid = Uuid::new_v4();
        let config_path = run_dir.join(format!("session-{session_uuid}.ovpn"));
        let mgmt_sock_path = run_dir.join(format!("mgmt-{session_uuid}.sock"));

        write_private_file(&config_path, &sanitized.content)?;

        let (cancel_tx, cancel_rx) = oneshot::channel();
        let (mgmt_cmd_tx, mgmt_cmd_rx) = mpsc::unbounded_channel();
        let pending_prompts = Arc::new(Mutex::new(HashMap::new()));
        let prompts_clone = Arc::clone(&pending_prompts);
        let active_ref = Arc::clone(&self.active);

        let _ = events.send(BackendEvent::StateChanged {
            state: ConnectionState::Connecting,
            vpn_ip: None,
            error_message: None,
        });

        if !sanitized.stripped_directives.is_empty() {
            let _ = events.send(BackendEvent::Log(LogEntry {
                timestamp_secs: now_epoch_secs(),
                level: "INFO".into(),
                message: format!(
                    "Sanitized directives: {}",
                    sanitized.stripped_directives.join(", ")
                ),
            }));
        }

        let task_handle = tokio::spawn(async move {
            tracing::info!(
                profile_id = %params.profile_id,
                profile_name = %params.profile_name,
                "Starting OpenVPN session"
            );
            let outcome = run_openvpn_session(
                params,
                sanitized.is_aws_saml,
                config_path.clone(),
                mgmt_sock_path.clone(),
                mgmt_cmd_rx,
                prompts_clone,
                events.clone(),
                cancel_rx,
            )
            .await;

            let _ = fs::remove_file(&config_path);
            let _ = fs::remove_file(&mgmt_sock_path);

            match outcome {
                Ok(()) => {
                    let _ = events.send(BackendEvent::StateChanged {
                        state: ConnectionState::Disconnected,
                        vpn_ip: None,
                        error_message: None,
                    });
                }
                Err(err) => {
                    let _ = events.send(BackendEvent::StateChanged {
                        state: ConnectionState::Error,
                        vpn_ip: None,
                        error_message: Some(err.to_string()),
                    });
                }
            }

            let mut guard = active_ref.lock().await;
            *guard = None;
        });

        let mut guard = self.active.lock().await;
        *guard = Some(SessionRuntime {
            cancel_tx: Some(cancel_tx),
            mgmt_cmd_tx,
            pending_prompts,
            task_handle,
        });

        Ok(())
    }

    async fn submit_auth(
        &self,
        request_id: String,
        username: String,
        secret: String,
    ) -> Result<(), BackendError> {
        let guard = self.active.lock().await;
        let session = guard.as_ref().ok_or_else(|| {
            BackendError::Management("No active VPN connection waiting for authentication".into())
        })?;

        let prompt = {
            let mut map = session.pending_prompts.lock().await;
            map.remove(&request_id)
        }
        .ok_or_else(|| {
            BackendError::Management(format!("Unknown or expired auth request '{request_id}'"))
        })?;

        match prompt {
            PendingPrompt::UserPass { kind } => {
                let u_cmd = format!("username {} {}", format_mgmt_arg(&kind), format_mgmt_arg(&username));
                let p_cmd = format!("password {} {}", format_mgmt_arg(&kind), format_mgmt_arg(&secret));
                session
                    .mgmt_cmd_tx
                    .send(u_cmd)
                    .map_err(|_| BackendError::Management("Management writer closed".into()))?;
                session
                    .mgmt_cmd_tx
                    .send(p_cmd)
                    .map_err(|_| BackendError::Management("Management writer closed".into()))?;
            }
            PendingPrompt::PrivateKeyPassphrase => {
                let p_cmd = format!(
                    "password \"Private Key\" {}",
                    format_mgmt_arg(&secret)
                );
                session
                    .mgmt_cmd_tx
                    .send(p_cmd)
                    .map_err(|_| BackendError::Management("Management writer closed".into()))?;
            }
            PendingPrompt::CrText => {
                let encoded = B64.encode(secret.as_bytes());
                let cmd = format!("cr-response {encoded}");
                session
                    .mgmt_cmd_tx
                    .send(cmd)
                    .map_err(|_| BackendError::Management("Management writer closed".into()))?;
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
                let cr_password = format!("CRV1::{state_id}::{secret}");
                let u_cmd = format!(
                    "username \"Auth\" {}",
                    format_mgmt_arg(&final_user)
                );
                let p_cmd = format!(
                    "password \"Auth\" {}",
                    format_mgmt_arg(&cr_password)
                );
                session
                    .mgmt_cmd_tx
                    .send(u_cmd)
                    .map_err(|_| BackendError::Management("Management writer closed".into()))?;
                session
                    .mgmt_cmd_tx
                    .send(p_cmd)
                    .map_err(|_| BackendError::Management("Management writer closed".into()))?;
            }
        }

        Ok(())
    }

    async fn stop(&self) -> Result<(), BackendError> {
        let existing = {
            let mut guard = self.active.lock().await;
            guard.take()
        };
        if let Some(mut session) = existing {
            let _ = session.mgmt_cmd_tx.send("signal SIGTERM".to_string());
            if let Some(tx) = session.cancel_tx.take() {
                let _ = tx.send(());
            }
            let _ = tokio::time::timeout(Duration::from_secs(5), session.task_handle).await;
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_openvpn_session(
    params: StartParams,
    is_aws_saml: bool,
    config_path: PathBuf,
    mgmt_sock_path: PathBuf,
    mut mgmt_cmd_rx: mpsc::UnboundedReceiver<String>,
    pending_prompts: Arc<Mutex<HashMap<String, PendingPrompt>>>,
    events: mpsc::UnboundedSender<BackendEvent>,
    mut cancel_rx: oneshot::Receiver<()>,
) -> Result<(), BackendError> {
    let mut phase_override_creds: Option<(String, String)> = None;
    let mut saml_rx_pending: Option<oneshot::Receiver<Result<String, BackendError>>> = None;
    let mut saml_state_id: Option<String> = None;

    loop {
        let _ = fs::remove_file(&mgmt_sock_path);
        let mut child = spawn_openvpn(&config_path, &mgmt_sock_path)?;
        let recent_output: Arc<Mutex<VecDeque<String>>> =
            Arc::new(Mutex::new(VecDeque::with_capacity(30)));
        let mgmt_attached = Arc::new(AtomicBool::new(false));

        let mut output_tasks = Vec::new();
        if let Some(stdout) = child.stdout.take() {
            output_tasks.push(spawn_output_reader(
                stdout,
                "INFO",
                events.clone(),
                Arc::clone(&recent_output),
                Arc::clone(&mgmt_attached),
            ));
        }
        if let Some(stderr) = child.stderr.take() {
            output_tasks.push(spawn_output_reader(
                stderr,
                "WARN",
                events.clone(),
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
                return Err(e);
            }
        };

        let (reader, mut writer) = stream.into_split();
        let mut lines = BufReader::new(reader).lines();

        mgmt_attached.store(true, Ordering::Relaxed);
        writer
            .write_all(b"state on\nlog on\nbytecount 2\necho on\nhold release\n")
            .await?;

        let mut tried_saved_userpass = false;
        let mut tried_sso_skip = false;
        let mut tried_saved_keypass = false;
        let mut auth_failed_once = false;
        let mut key_failed_once = false;
        let mut consecutive_resets: u32 = 0;
        let mut ever_connected_or_pending = false;
        let mut need_phase2_reconnect = false;
        let mut user_cancelled = false;

        loop {
            tokio::select! {
                _ = &mut cancel_rx => {
                    user_cancelled = true;
                    let _ = writer.write_all(b"signal SIGTERM\n").await;
                    break;
                }
                Some(cmd) = mgmt_cmd_rx.recv() => {
                    let mut line = cmd;
                    if !line.ends_with('\n') {
                        line.push('\n');
                    }
                    if writer.write_all(line.as_bytes()).await.is_err() {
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
                    match saml_res {
                        Ok(Ok(saml_response)) => {
                            let sid = saml_state_id.take().unwrap_or_default();
                            phase_override_creds = Some((
                                "N/A".to_string(),
                                format!("CRV1::{sid}::{saml_response}"),
                            ));
                            need_phase2_reconnect = true;
                            let _ = writer.write_all(b"signal SIGTERM\n").await;
                            let _ = events.send(BackendEvent::StateChanged {
                                state: ConnectionState::Connecting,
                                vpn_ip: None,
                                error_message: None,
                            });
                            break;
                        }
                        Ok(Err(e)) => {
                            terminate_child(&mut child).await;
                            return Err(e);
                        }
                        Err(_) => {
                            terminate_child(&mut child).await;
                            return Err(BackendError::Saml("SAML callback channel closed".into()));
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
                                        if matches!(
                                            raw_state.as_str(),
                                            "GET_CONFIG" | "ASSIGN_IP" | "ADD_ROUTES" | "CONNECTED"
                                        ) {
                                            pending_prompts.lock().await.clear();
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
                                                let _ = events.send(BackendEvent::Log(LogEntry {
                                                    timestamp_secs: now_epoch_secs(),
                                                    level: "ERR".into(),
                                                    message: msg.clone(),
                                                }));
                                                let _ = writer.write_all(b"signal SIGTERM\n").await;
                                                terminate_child(&mut child).await;
                                                for h in output_tasks {
                                                    h.abort();
                                                }
                                                return Err(BackendError::Management(msg));
                                            }
                                        }
                                        if raw_state != "EXITING" {
                                            let err_msg = if mapped == ConnectionState::Error {
                                                Some(description)
                                            } else {
                                                None
                                            };
                                            let _ = events.send(BackendEvent::StateChanged {
                                                state: mapped,
                                                vpn_ip: local_ip,
                                                error_message: err_msg,
                                            });
                                        }
                                    }
                                    MgmtEvent::ByteCount { bytes_in, bytes_out } => {
                                        let _ = events.send(BackendEvent::StatsUpdated { bytes_in, bytes_out });
                                    }
                                    MgmtEvent::WebAuthUrl(raw_url) => {
                                        match validate_auth_url(&raw_url) {
                                            Ok(safe_url) => {
                                                pending_prompts.lock().await.clear();
                                                let _ = events.send(BackendEvent::StateChanged {
                                                    state: ConnectionState::WaitingForBrowserAuth,
                                                    vpn_ip: None,
                                                    error_message: None,
                                                });
                                                let _ = events.send(BackendEvent::WebAuthRequired { url: safe_url });
                                            }
                                            Err(e) => {
                                                let _ = events.send(BackendEvent::Log(LogEntry {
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
                                        let _ = events.send(BackendEvent::AuthPromptRequired(AuthPromptRequest {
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
                                                saml_state_id = Some(state_id);
                                                let (saml_done_tx, saml_done_rx) = oneshot::channel();
                                                let (_cb_cancel_tx, cb_cancel_rx) = oneshot::channel();
                                                tokio::spawn(async move {
                                                    let res = await_saml_callback(AWS_SAML_CALLBACK_ADDR, cb_cancel_rx).await;
                                                    let _ = saml_done_tx.send(res);
                                                });
                                                saml_rx_pending = Some(saml_done_rx);

                                                let _ = events.send(BackendEvent::StateChanged {
                                                    state: ConnectionState::WaitingForBrowserAuth,
                                                    vpn_ip: None,
                                                    error_message: None,
                                                });
                                                let _ = events.send(BackendEvent::WebAuthRequired { url: safe_url });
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
                                            let _ = events.send(BackendEvent::AuthPromptRequired(AuthPromptRequest {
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
                                        let _ = events.send(BackendEvent::Log(LogEntry {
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
                                                    let cmd = format!("password \"Private Key\" {}\n", format_mgmt_arg(kp));
                                                    let _ = writer.write_all(cmd.as_bytes()).await;
                                                    continue;
                                                }
                                            }
                                            let req_id = Uuid::new_v4().to_string();
                                            pending_prompts.lock().await.insert(req_id.clone(), PendingPrompt::PrivateKeyPassphrase);
                                            let _ = events.send(BackendEvent::AuthPromptRequired(AuthPromptRequest {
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
                                            let cmd = format!(
                                                "username {} {}\npassword {} {}\n",
                                                format_mgmt_arg(&kind),
                                                format_mgmt_arg(u),
                                                format_mgmt_arg(&kind),
                                                format_mgmt_arg(p)
                                            );
                                            let _ = writer.write_all(cmd.as_bytes()).await;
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
                                                        let cmd = format!(
                                                            "username {} {}\npassword {} {}\n",
                                                            format_mgmt_arg(&kind),
                                                            format_mgmt_arg(u),
                                                            format_mgmt_arg(&kind),
                                                            format_mgmt_arg(p)
                                                        );
                                                        let _ = writer.write_all(cmd.as_bytes()).await;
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
                                            let _ = events.send(BackendEvent::AuthPromptRequired(AuthPromptRequest {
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
                                            let _ = events.send(BackendEvent::AuthPromptRequired(AuthPromptRequest {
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
                                        let _ = events.send(BackendEvent::Log(LogEntry {
                                            timestamp_secs,
                                            level,
                                            message,
                                        }));
                                    }
                                    MgmtEvent::FatalError(msg) => {
                                        let _ = events.send(BackendEvent::Log(LogEntry {
                                            timestamp_secs: now_epoch_secs(),
                                            level: "ERR".into(),
                                            message: msg.clone(),
                                        }));
                                        terminate_child(&mut child).await;
                                        return Err(BackendError::Management(msg));
                                    }
                                }
                            }
                        }
                        Ok(None) | Err(_) => break,
                    }
                }
            }
        }

        terminate_child(&mut child).await;
        for h in output_tasks {
            h.abort();
        }

        if user_cancelled {
            return Ok(());
        }
        if need_phase2_reconnect {
            continue;
        }
        if saml_rx_pending.is_some() {
            // OpenVPN exited after AUTH_FAILED,CRV1:R:...; wait for browser SAML POST before Phase 2.
            if let Some(rx) = saml_rx_pending.take() {
                match rx.await {
                    Ok(Ok(saml_response)) => {
                        let sid = saml_state_id.take().unwrap_or_default();
                        phase_override_creds = Some((
                            "N/A".to_string(),
                            format!("CRV1::{sid}::{saml_response}"),
                        ));
                        let _ = events.send(BackendEvent::StateChanged {
                            state: ConnectionState::Connecting,
                            vpn_ip: None,
                            error_message: None,
                        });
                        continue;
                    }
                    Ok(Err(e)) => return Err(e),
                    Err(_) => return Err(BackendError::Saml("SAML callback cancelled".into())),
                }
            }
        }

        return Ok(());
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

fn spawn_output_reader<R: tokio::io::AsyncRead + Unpin + Send + 'static>(
    reader: R,
    default_level: &'static str,
    events: mpsc::UnboundedSender<BackendEvent>,
    recent_output: Arc<Mutex<VecDeque<String>>>,
    mgmt_attached: Arc<AtomicBool>,
) -> tokio::task::JoinHandle<()> {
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
                let _ = events.send(BackendEvent::Log(LogEntry {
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
        .stderr(Stdio::piped());

    cmd.spawn()
        .map_err(|e| BackendError::SpawnFailed(format!("Failed to launch {bin}: {e}")))
}

async fn connect_mgmt_socket(
    sock_path: &Path,
    child: &mut Child,
    recent_output: &Arc<Mutex<VecDeque<String>>>,
) -> Result<UnixStream, BackendError> {
    for _ in 0..200 {
        if let Ok(Some(status)) = child.try_wait() {
            // Give stdout/stderr readers a moment to flush remaining lines.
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
            return Err(BackendError::SpawnFailed(msg));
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

async fn terminate_child(child: &mut Child) {
    if let Ok(Some(_)) = child.try_wait() {
        return;
    }
    if tokio::time::timeout(Duration::from_secs(3), child.wait())
        .await
        .is_err()
    {
        let _ = child.kill().await;
        let _ = child.wait().await;
    }
}

fn ensure_run_dir() -> Result<PathBuf, BackendError> {
    let primary = PathBuf::from("/run/cat-vpn");
    if create_private_dir(&primary).is_ok() {
        return Ok(primary);
    }
    let fallback = std::env::temp_dir().join("cat-vpn-run");
    create_private_dir(&fallback)?;
    Ok(fallback)
}

fn create_private_dir(path: &Path) -> Result<(), std::io::Error> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn write_private_file(path: &Path, content: &str) -> Result<(), std::io::Error> {
    fs::write(path, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
