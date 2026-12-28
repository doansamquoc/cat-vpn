use crate::backend::vici::{discover_vici_socket, IkeSaInfo, ViciClient, ViciSection};
use crate::backend::{
    BackendError, BackendEvent, BoxFuture, DynVpnBackend, PersistedSessionState, SessionEndReason,
    SessionEvent,
};
use crate::dns_manager::{DnsConfig, DnsManager};
use cat_vpn_core::{
    is_full_tunnel_ikev2, validate_ikev2_host, AuthPromptKind, AuthPromptRequest, ConnectPayload,
    ConnectRequest, ConnectionState, IkeV2AuthMode, IkeV2Config, LogEntry, VpnProtocol,
    SECRET_KEY_IKEV2_CLIENT_KEY, SECRET_KEY_IKEV2_KEY_PASSPHRASE, SECRET_KEY_IKEV2_PASSWORD,
    SECRET_KEY_IKEV2_PSK,
};
use std::collections::HashMap;
use std::net::IpAddr;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::net::lookup_host;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot, Mutex};
use uuid::Uuid;
use zeroize::Zeroize;

const IPSEC_IFACE_PREFIX: &str = "catipsec";
const IPSEC_POLICY_BASE: u32 = 53000;
const IPSEC_RULE_BYPASS_PREF_BASE: u32 = 11000;
const IPSEC_RULE_TUNNEL_PREF_BASE: u32 = 21000;
const CHARON_UNITS: &[&str] = &[
    "strongswan.service",
    "strongswan-swanctl.service",
    "charon-systemd.service",
];
const SYSTEM_CA_BUNDLE_PATHS: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

fn ipsec_iface(session_id: u64) -> String {
    // Linux interface names are capped at 15 bytes ("catipsec" + up to 4 digits = 12 bytes).
    format!("{IPSEC_IFACE_PREFIX}{}", session_id % 10_000)
}

fn ipsec_if_id(session_id: u64) -> u32 {
    IPSEC_POLICY_BASE + (session_id % 10_000) as u32
}

fn ipsec_table(session_id: u64) -> u32 {
    ipsec_if_id(session_id)
}

fn vici_conn_name(session_id: u64) -> String {
    format!("catvpn-s{session_id}")
}

fn vici_child_name(session_id: u64) -> String {
    format!("catvpn-c{session_id}")
}

fn vici_shared_id(session_id: u64) -> String {
    format!("catvpn-sec-{session_id}")
}

struct PendingAuth {
    request_id: String,
    tx: oneshot::Sender<(String, String)>,
}

struct IkeV2Secrets {
    password: Option<String>,
    psk: Option<String>,
    client_key_pem: Option<String>,
    key_passphrase: Option<String>,
}

impl Drop for IkeV2Secrets {
    fn drop(&mut self) {
        if let Some(ref mut s) = self.password {
            s.zeroize();
        }
        if let Some(ref mut s) = self.psk {
            s.zeroize();
        }
        if let Some(ref mut s) = self.client_key_pem {
            s.zeroize();
        }
        if let Some(ref mut s) = self.key_passphrase {
            s.zeroize();
        }
    }
}

#[derive(Clone)]
struct IkeV2CleanupState {
    session_id: u64,
    iface: String,
    table: u32,
    bypass_ips: Vec<IpAddr>,
    loaded_shared: bool,
    loaded_key_id: Option<String>,
    loaded_conn: bool,
    dns_applied: bool,
    dns: Arc<DnsManager>,
}

struct IkeV2SessionRuntime {
    cancel_tx: Option<oneshot::Sender<()>>,
    network_wake_tx: mpsc::UnboundedSender<()>,
    pending_auth: Arc<Mutex<Option<PendingAuth>>>,
    cleanup_state: Arc<Mutex<IkeV2CleanupState>>,
    task_handle: tokio::task::JoinHandle<()>,
}

pub struct IkeV2Backend {
    active: Arc<Mutex<HashMap<u64, IkeV2SessionRuntime>>>,
}

impl IkeV2Backend {
    pub fn new() -> Self {
        Self {
            active: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl Default for IkeV2Backend {
    fn default() -> Self {
        Self::new()
    }
}

impl DynVpnBackend for IkeV2Backend {
    fn protocol(&self) -> VpnProtocol {
        VpnProtocol::IkeV2
    }

    fn start(
        &self,
        session_id: u64,
        request: ConnectRequest,
        events: mpsc::UnboundedSender<SessionEvent>,
        dns: Arc<DnsManager>,
    ) -> BoxFuture<'_, Result<(), BackendError>> {
        Box::pin(async move {
            let cfg = match &request.payload {
                ConnectPayload::IkeV2 { config } => config.clone(),
                _ => return Err(BackendError::UnsupportedProtocol(request.protocol)),
            };

            if !validate_ikev2_host(&cfg.remote_host) {
                return Err(BackendError::FatalConfig(
                    "Invalid IKEv2 server address".into(),
                ));
            }
            if cfg.remote_port == 0 {
                return Err(BackendError::FatalConfig(
                    "IKEv2 port must be between 1 and 65535".into(),
                ));
            }

            let secrets = IkeV2Secrets {
                password: request
                    .secrets
                    .get(SECRET_KEY_IKEV2_PASSWORD)
                    .cloned()
                    .filter(|s| !s.is_empty()),
                psk: request
                    .secrets
                    .get(SECRET_KEY_IKEV2_PSK)
                    .cloned()
                    .filter(|s| !s.is_empty()),
                client_key_pem: request
                    .secrets
                    .get(SECRET_KEY_IKEV2_CLIENT_KEY)
                    .cloned()
                    .filter(|s| !s.trim().is_empty()),
                key_passphrase: request
                    .secrets
                    .get(SECRET_KEY_IKEV2_KEY_PASSPHRASE)
                    .cloned()
                    .filter(|s| !s.is_empty()),
            };

            if cfg.auth_mode.needs_client_cert() {
                if cfg
                    .client_cert_pem
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .is_empty()
                {
                    return Err(BackendError::FatalConfig(
                        "IKEv2 client certificate is missing".into(),
                    ));
                }
                if secrets.client_key_pem.is_none() {
                    return Err(BackendError::FatalConfig(
                        "IKEv2 client private key is missing (save it in Edit Profile)".into(),
                    ));
                }
            }

            let iface = ipsec_iface(session_id);
            let table = ipsec_table(session_id);
            let (cancel_tx, cancel_rx) = oneshot::channel();
            let (network_wake_tx, network_wake_rx) = mpsc::unbounded_channel();
            let pending_auth: Arc<Mutex<Option<PendingAuth>>> = Arc::new(Mutex::new(None));
            let cleanup_state = Arc::new(Mutex::new(IkeV2CleanupState {
                session_id,
                iface: iface.clone(),
                table,
                bypass_ips: Vec::new(),
                loaded_shared: false,
                loaded_key_id: None,
                loaded_conn: false,
                dns_applied: false,
                dns: Arc::clone(&dns),
            }));

            let _ = events.send(SessionEvent {
                session_id,
                event: BackendEvent::StateChanged {
                    state: ConnectionState::Connecting,
                    vpn_ip: None,
                    interface_name: Some(iface.clone()),
                    error_message: None,
                },
            });

            let active_ref = Arc::clone(&self.active);
            let pending_clone = Arc::clone(&pending_auth);
            let cleanup_clone = Arc::clone(&cleanup_state);

            let task_handle = tokio::spawn(async move {
                let outcome = run_ikev2_session(
                    session_id,
                    cfg,
                    secrets,
                    events.clone(),
                    dns,
                    pending_clone,
                    Arc::clone(&cleanup_clone),
                    cancel_rx,
                    network_wake_rx,
                )
                .await;

                let state_snapshot = cleanup_clone.lock().await.clone();
                teardown_ikev2_session(&state_snapshot).await;
                active_ref.lock().await.remove(&session_id);

                if let Some(reason) = outcome {
                    let _ = events.send(SessionEvent {
                        session_id,
                        event: BackendEvent::SessionEnded { reason },
                    });
                }
            });

            self.active.lock().await.insert(
                session_id,
                IkeV2SessionRuntime {
                    cancel_tx: Some(cancel_tx),
                    network_wake_tx,
                    pending_auth,
                    cleanup_state,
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
        secret: String,
    ) -> BoxFuture<'_, Result<(), BackendError>> {
        Box::pin(async move {
            let pending = {
                let guard = self.active.lock().await;
                guard
                    .get(&session_id)
                    .map(|rt| Arc::clone(&rt.pending_auth))
            };
            let Some(pending_arc) = pending else {
                return Err(BackendError::Transient(
                    "No active IKEv2 session awaiting authentication".into(),
                ));
            };
            let mut guard = pending_arc.lock().await;
            let Some(entry) = guard.take() else {
                return Err(BackendError::Transient(
                    "IKEv2 session is not waiting for credentials".into(),
                ));
            };
            if entry.request_id != request_id {
                *guard = Some(entry);
                return Err(BackendError::Transient(
                    "Authentication request ID mismatch".into(),
                ));
            }
            let _ = entry.tx.send((username, secret));
            Ok(())
        })
    }

    fn on_network_change(&self, session_id: u64) -> BoxFuture<'_, Result<(), BackendError>> {
        Box::pin(async move {
            if let Some(rt) = self.active.lock().await.get(&session_id) {
                let _ = rt.network_wake_tx.send(());
            }
            Ok(())
        })
    }

    fn on_system_resume(&self, session_id: u64) -> BoxFuture<'_, Result<(), BackendError>> {
        Box::pin(async move {
            if let Some(rt) = self.active.lock().await.get(&session_id) {
                let _ = rt.network_wake_tx.send(());
            }
            Ok(())
        })
    }

    fn stop(&self, session_id: u64) -> BoxFuture<'_, Result<(), BackendError>> {
        Box::pin(async move {
            let runtime = self.active.lock().await.remove(&session_id);
            if let Some(mut rt) = runtime {
                if let Some(tx) = rt.cancel_tx.take() {
                    let _ = tx.send(());
                }
                let _ = rt.pending_auth.lock().await.take();
                let cleanup_snapshot = rt.cleanup_state.lock().await.clone();
                if tokio::time::timeout(Duration::from_secs(6), &mut rt.task_handle)
                    .await
                    .is_err()
                {
                    rt.task_handle.abort();
                    teardown_ikev2_session(&cleanup_snapshot).await;
                }
            }
            Ok(())
        })
    }

    fn cleanup_orphan(
        &self,
        state: &PersistedSessionState,
        dns: Arc<DnsManager>,
    ) -> BoxFuture<'_, Result<(), BackendError>> {
        let session_id = state.session_id;
        let iface = state
            .interface_name
            .clone()
            .unwrap_or_else(|| ipsec_iface(session_id));
        Box::pin(async move {
            let table = ipsec_table(session_id);
            let cleanup = IkeV2CleanupState {
                session_id,
                iface,
                table,
                bypass_ips: Vec::new(),
                loaded_shared: true,
                loaded_key_id: None,
                loaded_conn: true,
                dns_applied: true,
                dns,
            };
            teardown_ikev2_session(&cleanup).await;
            Ok(())
        })
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_ikev2_session(
    session_id: u64,
    mut cfg: IkeV2Config,
    mut secrets: IkeV2Secrets,
    events: mpsc::UnboundedSender<SessionEvent>,
    dns: Arc<DnsManager>,
    pending_auth: Arc<Mutex<Option<PendingAuth>>>,
    cleanup_state: Arc<Mutex<IkeV2CleanupState>>,
    mut cancel_rx: oneshot::Receiver<()>,
    mut network_wake_rx: mpsc::UnboundedReceiver<()>,
) -> Option<SessionEndReason> {
    let emit = |event: BackendEvent| {
        let _ = events.send(SessionEvent { session_id, event });
    };
    let log = |level: &str, message: String| {
        emit(BackendEvent::Log(LogEntry {
            timestamp_secs: now_epoch_secs(),
            level: level.into(),
            message: redact_ikev2_log(&message),
        }));
    };

    // 1. Ensure charon-systemd VICI socket is available.
    if let Err(reason) = ensure_charon_vici_ready(&log).await {
        return Some(reason);
    }

    // 2. Prompt interactively if required credentials were not pre-saved in keyring.
    if let Err(outcome) = resolve_interactive_secrets(
        session_id,
        &mut cfg,
        &mut secrets,
        &pending_auth,
        &emit,
        &mut cancel_rx,
    )
    .await
    {
        return outcome;
    }

    let iface = ipsec_iface(session_id);
    let if_id = ipsec_if_id(session_id);
    let table = ipsec_table(session_id);
    let conn_name = vici_conn_name(session_id);
    let child_name = vici_child_name(session_id);
    let shared_id = vici_shared_id(session_id);

    // 3. Resolve gateway IPs upfront for bypass rules on full-tunnel.
    let gateway_ips = resolve_gateway_ips(&cfg.remote_host, cfg.remote_port).await;
    if gateway_ips.is_empty() {
        return Some(SessionEndReason::UnexpectedExit(format!(
            "Failed to resolve IKEv2 server '{}'",
            cfg.remote_host
        )));
    }

    // 4. Create the per-session Linux XFRM interface.
    if let Err(err) = create_xfrm_interface(&iface, if_id, cfg.mtu).await {
        return Some(SessionEndReason::FatalError(err));
    }
    emit(BackendEvent::ProcessStarted {
        pid: None,
        interface_name: Some(iface.clone()),
    });
    log(
        "INFO",
        format!("Created XFRM interface {iface} (if_id={if_id})"),
    );

    // 5. Connect to VICI and load system CAs / key / shared secret / connection in memory.
    let mut vici = match ViciClient::connect_default().await {
        Ok(c) => c,
        Err(e) => {
            return Some(SessionEndReason::FatalError(format!(
                "Failed to connect to strongSwan VICI socket: {e}"
            )));
        }
    };

    if cfg.auth_mode != IkeV2AuthMode::Psk
        && cfg
            .ca_cert_pem
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
    {
        ensure_system_cas_loaded(&mut vici, &log).await;
    }

    if cfg.auth_mode.needs_client_cert() {
        let mut raw_key = match secrets.client_key_pem.as_deref() {
            Some(k) => k.to_string(),
            None => {
                return Some(SessionEndReason::FatalError(
                    "IKEv2 client private key is missing".into(),
                ));
            }
        };
        if key_pem_is_encrypted(&raw_key) {
            let pass = secrets.key_passphrase.as_deref().unwrap_or("");
            match decrypt_pem_key_via_openssl(&raw_key, pass).await {
                Ok(decrypted) => {
                    raw_key.zeroize();
                    raw_key = decrypted;
                }
                Err(e) => {
                    raw_key.zeroize();
                    return Some(SessionEndReason::AuthFailed(e));
                }
            }
        }
        let key_type = detect_vici_key_type(&raw_key);
        let key_req = ViciSection::new()
            .kv_str("type", key_type)
            .kv("data", raw_key.as_bytes().to_vec());
        raw_key.zeroize();
        match vici.request_expect_success("load-key", key_req).await {
            Ok(resp) => {
                if let Some(kid) = resp.get_str("id") {
                    cleanup_state.lock().await.loaded_key_id = Some(kid.to_string());
                }
            }
            Err(e) => {
                return Some(SessionEndReason::FatalError(format!(
                    "Failed to load IKEv2 private key into charon: {e}"
                )));
            }
        }
    }

    match cfg.auth_mode {
        IkeV2AuthMode::EapMschapv2 => {
            let user = cfg.username.as_deref().unwrap_or("").trim().to_string();
            let pass = secrets.password.as_deref().unwrap_or("");
            let req = ViciSection::new()
                .kv_str("id", &shared_id)
                .kv_str("type", "eap")
                .kv("data", pass.as_bytes().to_vec())
                .list_strs("owners", &[user]);
            if let Err(e) = vici.request_expect_success("load-shared", req).await {
                return Some(SessionEndReason::FatalError(format!(
                    "Failed to load EAP credentials into charon: {e}"
                )));
            }
            cleanup_state.lock().await.loaded_shared = true;
        }
        IkeV2AuthMode::Psk => {
            let psk = secrets.psk.as_deref().unwrap_or("");
            let owners = psk_shared_owners(&cfg, &gateway_ips);
            let req = ViciSection::new()
                .kv_str("id", &shared_id)
                .kv_str("type", "ike")
                .kv("data", psk.as_bytes().to_vec())
                .list_strs("owners", &owners);
            if let Err(e) = vici.request_expect_success("load-shared", req).await {
                return Some(SessionEndReason::FatalError(format!(
                    "Failed to load IKEv2 pre-shared key into charon: {e}"
                )));
            }
            cleanup_state.lock().await.loaded_shared = true;
        }
        IkeV2AuthMode::Certificate | IkeV2AuthMode::EapTls => {}
    }

    let load_conn_req = build_load_conn_section(&conn_name, &child_name, if_id, &cfg);
    if let Err(e) = vici
        .request_expect_success("load-conn", load_conn_req)
        .await
    {
        return Some(SessionEndReason::FatalError(format!(
            "Failed to load IKEv2 connection into charon: {e}"
        )));
    }
    cleanup_state.lock().await.loaded_conn = true;

    log(
        "INFO",
        format!(
            "Initiating IKEv2 tunnel to {}:{} ({})",
            cfg.remote_host,
            cfg.remote_port,
            cfg.auth_mode.short_label()
        ),
    );

    // 6. Initiate CHILD_SA (cancellable while dialing).
    let init_req = ViciSection::new()
        .kv_str("child", &child_name)
        .kv_str("ike", &conn_name)
        .kv_str("timeout", "30000")
        .kv_str("loglevel", "1");

    let init_logs = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let init_logs_cb = Arc::clone(&init_logs);
    let init_fut = vici.request_with_events("initiate", "control-log", init_req, |ev| {
        if let Some(msg) = ev.get_str("msg") {
            let clean = redact_ikev2_log(msg);
            if let Ok(mut buf) = init_logs_cb.lock() {
                buf.push(clean.clone());
            }
            emit(BackendEvent::Log(LogEntry {
                timestamp_secs: now_epoch_secs(),
                level: "INFO".into(),
                message: clean,
            }));
        }
    });

    let init_res = tokio::select! {
        _ = &mut cancel_rx => return None,
        res = init_fut => res,
    };

    match init_res {
        Ok(resp) => {
            if resp.get_str("success") == Some("no") {
                let errmsg = resp
                    .get_str("errmsg")
                    .unwrap_or("IKEv2 negotiation failed")
                    .to_string();
                let logs_joined = init_logs.lock().map(|v| v.join(" | ")).unwrap_or_default();
                return Some(classify_initiate_failure(
                    &cfg.remote_host,
                    cfg.remote_port,
                    &errmsg,
                    &logs_joined,
                ));
            }
        }
        Err(e) => {
            return Some(SessionEndReason::UnexpectedExit(format!(
                "IKEv2 initiate failed: {e}"
            )));
        }
    }

    // 7. Query established SA for virtual IP and negotiated remote subnets.
    let sas = match vici.list_sas(Some(&conn_name)).await {
        Ok(sas) => sas,
        Err(e) => {
            return Some(SessionEndReason::UnexpectedExit(format!(
                "Failed to query established IKEv2 SA: {e}"
            )));
        }
    };
    let Some(sa) = find_active_sa(&sas, &conn_name) else {
        return Some(SessionEndReason::UnexpectedExit(
            "IKEv2 SA did not reach ESTABLISHED state".into(),
        ));
    };

    let vpn_ip = sa.local_vips.first().cloned();
    let negotiated_subnets = extract_effective_remote_ts(sa, &cfg);
    let full_tunnel = is_full_tunnel_ikev2(&cfg)
        || negotiated_subnets
            .iter()
            .any(|c| matches!(c.trim(), "0.0.0.0/0" | "::/0"));

    // 8. Configure per-session routing and DNS.
    if let Err(err) = configure_xfrm_routing(
        session_id,
        &iface,
        table,
        &sa.local_vips,
        &negotiated_subnets,
        full_tunnel,
        &gateway_ips,
    )
    .await
    {
        return Some(SessionEndReason::FatalError(err));
    }
    cleanup_state.lock().await.bypass_ips = gateway_ips.clone();

    if !cfg.dns_servers.is_empty() || !cfg.dns_search_domains.is_empty() {
        let dns_cfg = DnsConfig {
            interface: iface.clone(),
            dns_servers: cfg.dns_servers.clone(),
            search_domains: cfg.dns_search_domains.clone(),
            default_route: full_tunnel,
        };
        if let Err(err) = dns.apply(&dns_cfg).await {
            log("WARN", format!("Failed to apply IKEv2 DNS settings: {err}"));
        } else {
            cleanup_state.lock().await.dns_applied = true;
        }
    }

    emit(BackendEvent::StateChanged {
        state: ConnectionState::Connected,
        vpn_ip: vpn_ip.clone(),
        interface_name: Some(iface.clone()),
        error_message: None,
    });
    log(
        "INFO",
        format!(
            "IKEv2 tunnel established on {iface}{}",
            vpn_ip
                .as_deref()
                .map(|ip| format!(" (VIP {ip})"))
                .unwrap_or_default()
        ),
    );

    // 9. Monitor live SA health and traffic counters until stopped or SA drops.
    let mut ticker = tokio::time::interval(Duration::from_secs(2));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = &mut cancel_rx => return None,
            Some(()) = network_wake_rx.recv() => {
                let refreshed = resolve_gateway_ips(&cfg.remote_host, cfg.remote_port).await;
                if !refreshed.is_empty() {
                    let old_ips = cleanup_state.lock().await.bypass_ips.clone();
                    if refreshed != old_ips && full_tunnel {
                        remove_gateway_bypass_rules(session_id, &old_ips).await;
                        let _ = install_gateway_bypass_rules(session_id, &refreshed).await;
                        cleanup_state.lock().await.bypass_ips = refreshed;
                    }
                }
            }
            _ = ticker.tick() => {
                match vici.list_sas(Some(&conn_name)).await {
                    Ok(sas) => {
                        if let Some(active_sa) = find_active_sa(&sas, &conn_name) {
                            let (bytes_in, bytes_out) = aggregate_sa_bytes(active_sa);
                            emit(BackendEvent::StatsUpdated {
                                bytes_in,
                                bytes_out,
                                last_handshake_epoch: None,
                            });
                        } else {
                            return Some(SessionEndReason::UnexpectedExit(
                                "IKEv2 security association terminated".into(),
                            ));
                        }
                    }
                    Err(e) => {
                        return Some(SessionEndReason::UnexpectedExit(format!(
                            "Lost connection to strongSwan VICI daemon: {e}"
                        )));
                    }
                }
            }
        }
    }
}

async fn ensure_charon_vici_ready(log: &impl Fn(&str, String)) -> Result<(), SessionEndReason> {
    if discover_vici_socket().is_some() {
        return Ok(());
    }

    log(
        "INFO",
        "strongSwan VICI socket not found; starting charon-systemd service...".into(),
    );
    let mut started_any = false;
    for unit in CHARON_UNITS {
        let status = Command::new("systemctl")
            .args(["start", unit])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
        if matches!(status, Ok(s) if s.success()) {
            started_any = true;
            break;
        }
    }

    for _ in 0..25 {
        if discover_vici_socket().is_some() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    let starter_active = Command::new("systemctl")
        .args(["is-active", "--quiet", "strongswan-starter.service"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|s| s.success());

    if starter_active {
        return Err(SessionEndReason::FatalError(
            "Legacy strongswan-starter is active and does not expose the VICI socket. Install charon-systemd + strongswan-swanctl (and remove strongswan-starter) in Settings → VPN Engines.".into(),
        ));
    }

    if started_any {
        Err(SessionEndReason::FatalError(
            "strongSwan service started, but /run/charon.vici did not appear. Verify strongswan-swanctl / VICI plugin is installed.".into(),
        ))
    } else {
        Err(SessionEndReason::FatalError(
            "strongSwan IKEv2 engine is not installed or charon-systemd failed to start. Install 'IKEv2 / IPsec' in Settings → VPN Engines.".into(),
        ))
    }
}

async fn resolve_interactive_secrets(
    session_id: u64,
    cfg: &mut IkeV2Config,
    secrets: &mut IkeV2Secrets,
    pending_auth: &Arc<Mutex<Option<PendingAuth>>>,
    emit: &impl Fn(BackendEvent),
    cancel_rx: &mut oneshot::Receiver<()>,
) -> Result<(), Option<SessionEndReason>> {
    match cfg.auth_mode {
        IkeV2AuthMode::EapMschapv2 => {
            if secrets.password.is_none() || cfg.username.as_deref().unwrap_or("").trim().is_empty()
            {
                let req_id = Uuid::new_v4().to_string();
                let (tx, rx) = oneshot::channel();
                *pending_auth.lock().await = Some(PendingAuth {
                    request_id: req_id.clone(),
                    tx,
                });
                emit(BackendEvent::AuthPromptRequired(AuthPromptRequest {
                    session_id,
                    request_id: req_id,
                    kind: AuthPromptKind::UserPass,
                    prompt: "Enter IKEv2 EAP-MSCHAPv2 username and password".into(),
                    echo: false,
                    username_prefill: cfg.username.clone(),
                    state_id: None,
                    can_skip_for_sso: false,
                    failed_previous: false,
                }));
                let (user, pass) = tokio::select! {
                    _ = &mut *cancel_rx => return Err(None),
                    res = rx => match res {
                        Ok(pair) => pair,
                        Err(_) => return Err(None),
                    }
                };
                if !user.trim().is_empty() {
                    cfg.username = Some(user.trim().to_string());
                }
                secrets.password = Some(pass);
            }
        }
        IkeV2AuthMode::Psk => {
            if secrets.psk.is_none() {
                let req_id = Uuid::new_v4().to_string();
                let (tx, rx) = oneshot::channel();
                *pending_auth.lock().await = Some(PendingAuth {
                    request_id: req_id.clone(),
                    tx,
                });
                emit(BackendEvent::AuthPromptRequired(AuthPromptRequest {
                    session_id,
                    request_id: req_id,
                    kind: AuthPromptKind::PrivateKeyPassphrase,
                    prompt: "Enter IKEv2 Pre-Shared Key (PSK)".into(),
                    echo: false,
                    username_prefill: None,
                    state_id: None,
                    can_skip_for_sso: false,
                    failed_previous: false,
                }));
                let (_u, psk) = tokio::select! {
                    _ = &mut *cancel_rx => return Err(None),
                    res = rx => match res {
                        Ok(pair) => pair,
                        Err(_) => return Err(None),
                    }
                };
                secrets.psk = Some(psk);
            }
        }
        IkeV2AuthMode::Certificate | IkeV2AuthMode::EapTls => {
            if secrets
                .client_key_pem
                .as_deref()
                .is_some_and(key_pem_is_encrypted)
                && secrets.key_passphrase.is_none()
            {
                let req_id = Uuid::new_v4().to_string();
                let (tx, rx) = oneshot::channel();
                *pending_auth.lock().await = Some(PendingAuth {
                    request_id: req_id.clone(),
                    tx,
                });
                emit(BackendEvent::AuthPromptRequired(AuthPromptRequest {
                    session_id,
                    request_id: req_id,
                    kind: AuthPromptKind::PrivateKeyPassphrase,
                    prompt: "Enter passphrase for IKEv2 client private key".into(),
                    echo: false,
                    username_prefill: None,
                    state_id: None,
                    can_skip_for_sso: false,
                    failed_previous: false,
                }));
                let (_u, pass) = tokio::select! {
                    _ = &mut *cancel_rx => return Err(None),
                    res = rx => match res {
                        Ok(pair) => pair,
                        Err(_) => return Err(None),
                    }
                };
                secrets.key_passphrase = Some(pass);
            }
        }
    }
    Ok(())
}

pub fn build_load_conn_section(
    conn_name: &str,
    child_name: &str,
    if_id: u32,
    cfg: &IkeV2Config,
) -> ViciSection {
    let mut vips = vec!["0.0.0.0".to_string()];
    if cfg.request_ipv6 {
        vips.push("::".to_string());
    }

    let mut local = ViciSection::new();
    match cfg.auth_mode {
        IkeV2AuthMode::EapMschapv2 => {
            local = local.kv_str("auth", "eap-mschapv2");
            let user = cfg.username.as_deref().unwrap_or("").trim();
            if !user.is_empty() {
                local = local.kv_str("eap_id", user);
            }
            let lid = cfg
                .local_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(user);
            if !lid.is_empty() {
                local = local.kv_str("id", lid);
            }
        }
        IkeV2AuthMode::Psk => {
            local = local.kv_str("auth", "psk");
            if let Some(lid) = cfg
                .local_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                local = local.kv_str("id", lid);
            }
        }
        IkeV2AuthMode::Certificate => {
            local = local.kv_str("auth", "pubkey");
            if let Some(lid) = cfg
                .local_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                local = local.kv_str("id", lid);
            }
            if let Some(cert) = cfg
                .client_cert_pem
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                local = local.list("certs", vec![cert.as_bytes().to_vec()]);
            }
        }
        IkeV2AuthMode::EapTls => {
            local = local.kv_str("auth", "eap-tls");
            if let Some(lid) = cfg
                .local_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                local = local.kv_str("id", lid).kv_str("eap_id", lid);
            }
            if let Some(cert) = cfg
                .client_cert_pem
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                local = local.list("certs", vec![cert.as_bytes().to_vec()]);
            }
        }
    }

    let mut remote = ViciSection::new();
    match cfg.auth_mode {
        IkeV2AuthMode::Psk => {
            remote = remote.kv_str("auth", "psk");
        }
        IkeV2AuthMode::EapMschapv2 | IkeV2AuthMode::Certificate | IkeV2AuthMode::EapTls => {
            remote = remote.kv_str("auth", "pubkey");
            if let Some(ca) = cfg
                .ca_cert_pem
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                remote = remote.list("cacerts", vec![ca.as_bytes().to_vec()]);
            }
        }
    }
    if let Some(rid) = cfg
        .remote_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        remote = remote.kv_str("id", rid);
    } else if cfg.auth_mode != IkeV2AuthMode::Psk {
        let host = cfg.remote_host.trim();
        if !host.is_empty() {
            remote = remote.kv_str("id", host);
        }
    }

    let remote_ts = if cfg.remote_subnets.is_empty() {
        vec!["0.0.0.0/0".to_string()]
    } else {
        cfg.remote_subnets.clone()
    };

    let if_id_str = if_id.to_string();
    let mut child = ViciSection::new()
        .list_strs("local_ts", &["dynamic".to_string()])
        .list_strs("remote_ts", &remote_ts)
        .kv_str("mode", "tunnel")
        .kv_str("if_id_in", &if_id_str)
        .kv_str("if_id_out", &if_id_str)
        .kv_str("start_action", "none")
        .kv_str("dpd_action", "clear");

    if let Some(esp) = cfg
        .esp_proposals
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let list: Vec<String> = esp
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        if !list.is_empty() {
            child = child.list_strs("esp_proposals", &list);
        }
    }

    let mut conn = ViciSection::new()
        .kv_str("version", "2")
        .list_strs("remote_addrs", &[cfg.remote_host.trim().to_string()])
        .kv_str("remote_port", cfg.remote_port.to_string())
        .list_strs("vips", &vips)
        .kv_str("mobike", if cfg.mobike { "yes" } else { "no" })
        .kv_str("dpd_delay", "30s")
        .section("local", local)
        .section("remote", remote)
        .section("children", ViciSection::new().section(child_name, child));

    if let Some(ike) = cfg
        .ike_proposals
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let list: Vec<String> = ike
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        if !list.is_empty() {
            conn = conn.list_strs("proposals", &list);
        }
    }

    ViciSection::new().section(conn_name, conn)
}

fn find_active_sa<'a>(sas: &'a [IkeSaInfo], conn_name: &str) -> Option<&'a IkeSaInfo> {
    sas.iter().find(|sa| {
        sa.name == conn_name
            && sa.state.eq_ignore_ascii_case("ESTABLISHED")
            && !sa.children.is_empty()
    })
}

fn extract_effective_remote_ts(sa: &IkeSaInfo, cfg: &IkeV2Config) -> Vec<String> {
    let mut subnets = Vec::new();
    for child in sa.children.values() {
        for ts in &child.remote_ts {
            let clean = ts.split('[').next().unwrap_or(ts).trim();
            if !clean.is_empty() && !subnets.iter().any(|s| s == clean) {
                subnets.push(clean.to_string());
            }
        }
    }
    if subnets.is_empty() {
        if cfg.remote_subnets.is_empty() {
            vec!["0.0.0.0/0".to_string()]
        } else {
            cfg.remote_subnets.clone()
        }
    } else {
        subnets
    }
}

fn aggregate_sa_bytes(sa: &IkeSaInfo) -> (u64, u64) {
    sa.children.values().fold((0u64, 0u64), |(rx, tx), child| {
        (
            rx.saturating_add(child.bytes_in),
            tx.saturating_add(child.bytes_out),
        )
    })
}

fn psk_shared_owners(cfg: &IkeV2Config, gateway_ips: &[IpAddr]) -> Vec<String> {
    let remote_id = cfg
        .remote_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let local_id = cfg
        .local_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut owners = Vec::new();
    if let Some(rid) = remote_id {
        owners.push(rid.to_string());
        let host = cfg.remote_host.trim();
        if !host.is_empty() && !owners.iter().any(|o| o == host) {
            owners.push(host.to_string());
        }
        for ip in gateway_ips {
            let ip_s = ip.to_string();
            if !owners.contains(&ip_s) {
                owners.push(ip_s);
            }
        }
        if let Some(lid) = local_id {
            if !owners.iter().any(|o| o == lid) {
                owners.push(lid.to_string());
            }
        }
    } else if let Some(lid) = local_id {
        owners.push(lid.to_string());
    }
    // When both remote_id and local_id are unset, returning an empty list instructs
    // strongSwan VICI `load-shared` to register a `%any` wildcard entry scoped to
    // this session's `shared_id` (and unloaded on teardown), preventing mismatches
    // against gateways that present a custom IDr.
    owners
}

fn split_pem_certificates(bundle: &str) -> Vec<String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";

    let mut certs = Vec::new();
    let mut rest = bundle;
    while let Some(start) = rest.find(BEGIN) {
        let after_start = &rest[start..];
        let Some(end_rel) = after_start.find(END) else {
            break;
        };
        let end_idx = end_rel + END.len();
        certs.push(after_start[..end_idx].to_string());
        rest = &after_start[end_idx..];
    }
    certs
}

async fn ensure_system_cas_loaded(vici: &mut ViciClient, log: &impl Fn(&str, String)) {
    let mut existing_cas: usize = 0;
    let list_req = ViciSection::new()
        .kv_str("type", "X509")
        .kv_str("flag", "CA");
    if vici
        .request_with_events("list-certs", "list-cert", list_req, |_| {
            existing_cas += 1;
        })
        .await
        .is_ok()
        && existing_cas > 0
    {
        return;
    }

    let Some(bundle_path) = SYSTEM_CA_BUNDLE_PATHS
        .iter()
        .find(|p| std::path::Path::new(p).exists())
    else {
        log(
            "WARN",
            "No system CA certificate bundle found; server certificate validation may fail unless a CA certificate is configured.".into(),
        );
        return;
    };

    let Ok(bundle_text) = tokio::fs::read_to_string(bundle_path).await else {
        log(
            "WARN",
            format!("Failed to read system CA bundle at {bundle_path}"),
        );
        return;
    };

    let certs = split_pem_certificates(&bundle_text);
    let mut loaded: usize = 0;
    for pem in certs {
        let req = ViciSection::new()
            .kv_str("type", "X509")
            .kv_str("flag", "CA")
            .kv("data", pem.into_bytes());
        if vici.request_expect_success("load-cert", req).await.is_ok() {
            loaded += 1;
        }
    }

    if loaded > 0 {
        log(
            "INFO",
            format!("Loaded {loaded} system CA certificates into strongSwan from {bundle_path}"),
        );
    } else {
        log(
            "WARN",
            format!("No CA certificates could be loaded into strongSwan from {bundle_path}"),
        );
    }
}

fn classify_initiate_failure(
    remote_host: &str,
    remote_port: u16,
    errmsg: &str,
    logs: &str,
) -> SessionEndReason {
    let combined = format!("{errmsg} {logs}").to_ascii_lowercase();
    if (combined.contains("eap method") && combined.contains("not supported"))
        || combined.contains("eap_mschapv2 not supported")
        || combined.contains("no plugin")
    {
        SessionEndReason::FatalError(format!(
            "Required strongSwan authentication plugin is missing ({errmsg}). Run Repair on 'IKEv2 / IPsec' in Settings → VPN Engines."
        ))
    } else if combined.contains("authentication_failed")
        || combined.contains("auth failed")
        || combined.contains("eap_mschapv2 failed")
        || combined.contains("no trusted rsa")
        || combined.contains("no trusted ec")
        || combined.contains("no issuer certificate")
        || combined.contains("constraint check failed")
        || combined.contains("no private key found")
        || combined.contains("no shared key found")
        || combined.contains("invalid_ke_payload")
    {
        SessionEndReason::AuthFailed(format!("IKEv2 authentication failed: {errmsg}"))
    } else if combined.contains("no_proposal_chosen") || combined.contains("ts_unacceptable") {
        SessionEndReason::FatalError(format!(
            "IKEv2 proposal/subnet rejected by server: {errmsg}"
        ))
    } else if combined.contains("not established after")
        && combined.contains("retransmit")
        && !combined.contains("parsed ike_sa_init response")
    {
        SessionEndReason::UnexpectedExit(format!(
            "No IKEv2 response from {remote_host}:{remote_port} after 30s — verify UDP 500/4500 is reachable and that the server supports IKEv2 (L2TP/IPsec / IKEv1 servers such as VPN Gate do not support IKEv2)"
        ))
    } else {
        SessionEndReason::UnexpectedExit(format!("IKEv2 connection failed: {errmsg}"))
    }
}

fn key_pem_is_encrypted(pem: &str) -> bool {
    pem.contains("ENCRYPTED PRIVATE KEY") || pem.contains("Proc-Type: 4,ENCRYPTED")
}

fn detect_vici_key_type(pem: &str) -> &'static str {
    if pem.contains("BEGIN RSA PRIVATE KEY") {
        "rsa"
    } else if pem.contains("BEGIN EC PRIVATE KEY") {
        "ecdsa"
    } else {
        "any"
    }
}

async fn decrypt_pem_key_via_openssl(pem: &str, passphrase: &str) -> Result<String, String> {
    let mut child = Command::new("openssl")
        .args(["pkey", "-passin", "env:CAT_VPN_KEY_PASS"])
        .env("CAT_VPN_KEY_PASS", passphrase)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to run openssl to decrypt private key: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(pem.as_bytes()).await;
    }
    let out = child
        .wait_with_output()
        .await
        .map_err(|e| format!("Failed waiting for openssl: {e}"))?;
    if !out.status.success() {
        return Err("Failed to decrypt IKEv2 private key (incorrect passphrase?)".into());
    }
    String::from_utf8(out.stdout)
        .map_err(|_| "Decrypted IKEv2 private key is not valid UTF-8 PEM".into())
}

async fn resolve_gateway_ips(host: &str, port: u16) -> Vec<IpAddr> {
    let trimmed = host.trim();
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return vec![ip];
    }
    let mut ips = Vec::new();
    if let Ok(addrs) = lookup_host((trimmed, port)).await {
        for addr in addrs {
            let ip = addr.ip();
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
    }
    ips
}

async fn create_xfrm_interface(iface: &str, if_id: u32, mtu: Option<u16>) -> Result<(), String> {
    let _ = run_ip(&["link", "del", "dev", iface]).await;
    let id_str = if_id.to_string();
    run_ip_checked(&["link", "add", iface, "type", "xfrm", "if_id", &id_str]).await?;
    if let Some(mtu_val) = mtu.filter(|&m| m >= 576) {
        let mtu_s = mtu_val.to_string();
        run_ip_checked(&["link", "set", "dev", iface, "mtu", &mtu_s]).await?;
    }
    run_ip_checked(&["link", "set", "dev", iface, "up"]).await?;
    Ok(())
}

async fn configure_xfrm_routing(
    session_id: u64,
    iface: &str,
    table: u32,
    local_vips: &[String],
    remote_subnets: &[String],
    full_tunnel: bool,
    gateway_ips: &[IpAddr],
) -> Result<(), String> {
    let table_s = table.to_string();
    let v4_vip = local_vips
        .iter()
        .find(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok())
        .map(String::as_str);
    let v6_vip = local_vips
        .iter()
        .find(|ip| ip.parse::<std::net::Ipv6Addr>().is_ok())
        .map(String::as_str);

    for vip in local_vips {
        if let Ok(addr) = vip.parse::<IpAddr>() {
            let cidr = match addr {
                IpAddr::V4(_) => format!("{addr}/32"),
                IpAddr::V6(_) => format!("{addr}/128"),
            };
            let _ = run_ip(&["addr", "replace", &cidr, "dev", iface]).await;
        }
    }

    if full_tunnel {
        install_gateway_bypass_rules(session_id, gateway_ips).await?;
    }

    let tunnel_pref = (IPSEC_RULE_TUNNEL_PREF_BASE + (session_id % 10_000) as u32).to_string();
    let mut added_v4 = false;
    let mut added_v6 = false;

    for cidr in remote_subnets {
        let clean = cidr.trim();
        let is_v6 = clean.contains(':');
        if is_v6 {
            let mut args = vec![
                "-6", "route", "replace", clean, "dev", iface, "table", &table_s,
            ];
            if let Some(src) = v6_vip {
                args.extend_from_slice(&["src", src]);
            }
            run_ip_checked(&args).await?;
            added_v6 = true;
        } else {
            let mut args = vec![
                "-4", "route", "replace", clean, "dev", iface, "table", &table_s,
            ];
            if let Some(src) = v4_vip {
                args.extend_from_slice(&["src", src]);
            }
            run_ip_checked(&args).await?;
            added_v4 = true;
        }
    }

    if added_v4 {
        run_ip_checked(&[
            "-4",
            "rule",
            "add",
            "pref",
            &tunnel_pref,
            "lookup",
            &table_s,
        ])
        .await?;
    }
    if added_v6 {
        run_ip_checked(&[
            "-6",
            "rule",
            "add",
            "pref",
            &tunnel_pref,
            "lookup",
            &table_s,
        ])
        .await?;
    }

    Ok(())
}

async fn install_gateway_bypass_rules(
    session_id: u64,
    gateway_ips: &[IpAddr],
) -> Result<(), String> {
    let pref = (IPSEC_RULE_BYPASS_PREF_BASE + (session_id % 10_000) as u32).to_string();
    for ip in gateway_ips {
        match ip {
            IpAddr::V4(v4) => {
                let dst = format!("{v4}/32");
                run_ip_checked(&[
                    "-4", "rule", "add", "pref", &pref, "to", &dst, "lookup", "main",
                ])
                .await?;
            }
            IpAddr::V6(v6) => {
                let dst = format!("{v6}/128");
                run_ip_checked(&[
                    "-6", "rule", "add", "pref", &pref, "to", &dst, "lookup", "main",
                ])
                .await?;
            }
        }
    }
    Ok(())
}

async fn remove_gateway_bypass_rules(session_id: u64, gateway_ips: &[IpAddr]) {
    let pref = (IPSEC_RULE_BYPASS_PREF_BASE + (session_id % 10_000) as u32).to_string();
    for ip in gateway_ips {
        match ip {
            IpAddr::V4(v4) => {
                let dst = format!("{v4}/32");
                let _ = run_ip(&[
                    "-4", "rule", "del", "pref", &pref, "to", &dst, "lookup", "main",
                ])
                .await;
            }
            IpAddr::V6(v6) => {
                let dst = format!("{v6}/128");
                let _ = run_ip(&[
                    "-6", "rule", "del", "pref", &pref, "to", &dst, "lookup", "main",
                ])
                .await;
            }
        }
    }
}

async fn teardown_ikev2_session(state: &IkeV2CleanupState) {
    let conn_name = vici_conn_name(state.session_id);
    let shared_id = vici_shared_id(state.session_id);

    if let Ok(mut vici) = ViciClient::connect_default().await {
        if state.loaded_conn {
            let _ = vici
                .request(
                    "terminate",
                    ViciSection::new()
                        .kv_str("ike", &conn_name)
                        .kv_str("timeout", "3000")
                        .kv_str("force", "yes"),
                )
                .await;
            let _ = vici
                .request("unload-conn", ViciSection::new().kv_str("name", &conn_name))
                .await;
        }
        if state.loaded_shared {
            let _ = vici
                .request("unload-shared", ViciSection::new().kv_str("id", &shared_id))
                .await;
        }
        if let Some(ref kid) = state.loaded_key_id {
            let _ = vici
                .request("unload-key", ViciSection::new().kv_str("id", kid))
                .await;
        }
    }

    if state.dns_applied {
        let _ = state.dns.revert(&state.iface).await;
    }

    let table_s = state.table.to_string();
    let tunnel_pref =
        (IPSEC_RULE_TUNNEL_PREF_BASE + (state.session_id % 10_000) as u32).to_string();
    let bypass_pref =
        (IPSEC_RULE_BYPASS_PREF_BASE + (state.session_id % 10_000) as u32).to_string();

    for family in ["-4", "-6"] {
        let _ = run_ip(&[
            family,
            "rule",
            "del",
            "pref",
            &tunnel_pref,
            "lookup",
            &table_s,
        ])
        .await;
        // Remove up to 8 bypass rules registered under this session's bypass priority.
        for _ in 0..8 {
            if !run_ip(&[family, "rule", "del", "pref", &bypass_pref]).await {
                break;
            }
        }
        let _ = run_ip(&[family, "route", "flush", "table", &table_s]).await;
    }

    let _ = run_ip(&["link", "del", "dev", &state.iface]).await;
}

async fn run_ip(args: &[&str]) -> bool {
    Command::new("ip")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|s| s.success())
}

async fn run_ip_checked(args: &[&str]) -> Result<(), String> {
    let out = Command::new("ip")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|e| format!("Failed to execute `ip {}`: {e}", args.join(" ")))?;
    if out.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(format!("`ip {}` failed: {stderr}", args.join(" ")))
    }
}

fn redact_ikev2_log(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    if lower.contains("shared secret")
        || lower.contains("eap password")
        || lower.contains("private key =>")
    {
        return "[redacted sensitive IKEv2 credential log]".to_string();
    }
    line.to_string()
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
    fn builds_vici_load_conn_for_eap_mschapv2_and_xfrm() {
        let cfg = IkeV2Config {
            remote_host: "vpn.corp.example".into(),
            remote_port: 500,
            remote_id: Some("vpn.corp.example".into()),
            local_id: Some("alice@corp.example".into()),
            auth_mode: IkeV2AuthMode::EapMschapv2,
            username: Some("alice".into()),
            ca_cert_pem: Some("-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----".into()),
            remote_subnets: vec!["10.10.0.0/16".into()],
            ike_proposals: Some("aes256-sha256-modp2048,default".into()),
            esp_proposals: Some("aes256gcm16".into()),
            mobike: true,
            request_ipv6: false,
            ..Default::default()
        };

        let root = build_load_conn_section("catvpn-s5", "catvpn-c5", 53005, &cfg);
        let conn = root.get_section("catvpn-s5").unwrap();
        assert_eq!(conn.get_str("version"), Some("2"));
        assert_eq!(conn.get_str("mobike"), Some("yes"));
        assert_eq!(conn.get_list_strs("remote_addrs"), vec!["vpn.corp.example"]);
        assert_eq!(conn.get_list_strs("vips"), vec!["0.0.0.0"]);
        assert_eq!(
            conn.get_list_strs("proposals"),
            vec!["aes256-sha256-modp2048", "default"]
        );

        let local = conn.get_section("local").unwrap();
        assert_eq!(local.get_str("auth"), Some("eap-mschapv2"));
        assert_eq!(local.get_str("eap_id"), Some("alice"));
        assert_eq!(local.get_str("id"), Some("alice@corp.example"));

        let remote = conn.get_section("remote").unwrap();
        assert_eq!(remote.get_str("auth"), Some("pubkey"));
        assert_eq!(remote.get_str("id"), Some("vpn.corp.example"));
        assert_eq!(remote.get_list_strs("cacerts").len(), 1);

        let child = conn
            .get_section("children")
            .unwrap()
            .get_section("catvpn-c5")
            .unwrap();
        assert_eq!(child.get_str("if_id_in"), Some("53005"));
        assert_eq!(child.get_str("if_id_out"), Some("53005"));
        assert_eq!(child.get_list_strs("remote_ts"), vec!["10.10.0.0/16"]);
        assert_eq!(child.get_list_strs("esp_proposals"), vec!["aes256gcm16"]);
    }

    #[test]
    fn builds_vici_load_conn_for_psk_and_certificate_modes() {
        let psk_cfg = IkeV2Config {
            remote_host: "203.0.113.10".into(),
            auth_mode: IkeV2AuthMode::Psk,
            request_ipv6: true,
            ..Default::default()
        };
        let psk_root = build_load_conn_section("catvpn-s1", "catvpn-c1", 53001, &psk_cfg);
        let psk_conn = psk_root.get_section("catvpn-s1").unwrap();
        assert_eq!(psk_conn.get_list_strs("vips"), vec!["0.0.0.0", "::"]);
        assert_eq!(
            psk_conn.get_section("local").unwrap().get_str("auth"),
            Some("psk")
        );
        assert_eq!(
            psk_conn.get_section("remote").unwrap().get_str("auth"),
            Some("psk")
        );
        assert_eq!(psk_conn.get_section("remote").unwrap().get_str("id"), None);

        let cert_cfg = IkeV2Config {
            remote_host: "vpn.corp.example".into(),
            auth_mode: IkeV2AuthMode::EapTls,
            local_id: Some("device@corp.example".into()),
            client_cert_pem: Some(
                "-----BEGIN CERTIFICATE-----\nCLI\n-----END CERTIFICATE-----".into(),
            ),
            ..Default::default()
        };
        let cert_root = build_load_conn_section("catvpn-s2", "catvpn-c2", 53002, &cert_cfg);
        let local = cert_root
            .get_section("catvpn-s2")
            .unwrap()
            .get_section("local")
            .unwrap();
        assert_eq!(local.get_str("auth"), Some("eap-tls"));
        assert_eq!(local.get_str("eap_id"), Some("device@corp.example"));
        assert_eq!(local.get_list_strs("certs").len(), 1);
        assert_eq!(
            cert_root
                .get_section("catvpn-s2")
                .unwrap()
                .get_section("remote")
                .unwrap()
                .get_str("id"),
            Some("vpn.corp.example")
        );
    }

    #[test]
    fn builds_psk_shared_owners_with_wildcard_fallback() {
        let gw = vec!["203.0.113.10".parse::<IpAddr>().unwrap()];
        let unset = IkeV2Config {
            remote_host: "vpn.example.com".into(),
            auth_mode: IkeV2AuthMode::Psk,
            ..Default::default()
        };
        assert!(psk_shared_owners(&unset, &gw).is_empty());

        let local_only = IkeV2Config {
            remote_host: "vpn.example.com".into(),
            local_id: Some("client@example.com".into()),
            auth_mode: IkeV2AuthMode::Psk,
            ..Default::default()
        };
        assert_eq!(
            psk_shared_owners(&local_only, &gw),
            vec!["client@example.com"]
        );

        let explicit = IkeV2Config {
            remote_host: "vpn.example.com".into(),
            remote_id: Some("gw.example.com".into()),
            local_id: Some("client@example.com".into()),
            auth_mode: IkeV2AuthMode::Psk,
            ..Default::default()
        };
        assert_eq!(
            psk_shared_owners(&explicit, &gw),
            vec![
                "gw.example.com",
                "vpn.example.com",
                "203.0.113.10",
                "client@example.com"
            ]
        );
    }

    #[test]
    fn splits_pem_certificate_bundle() {
        let bundle = "\
# Comment header
-----BEGIN CERTIFICATE-----
AAA
-----END CERTIFICATE-----

-----BEGIN CERTIFICATE-----
BBB
-----END CERTIFICATE-----
";
        let certs = split_pem_certificates(bundle);
        assert_eq!(certs.len(), 2);
        assert!(certs[0].contains("AAA"));
        assert!(certs[1].contains("BBB"));
    }

    #[test]
    fn classifies_auth_and_proposal_failures_accurately() {
        assert!(matches!(
            classify_initiate_failure(
                "vpn.example.com",
                500,
                "establishing CHILD_SA failed",
                "received AUTHENTICATION_FAILED notify"
            ),
            SessionEndReason::AuthFailed(_)
        ));
        assert!(matches!(
            classify_initiate_failure(
                "vpn.example.com",
                500,
                "establishing CHILD_SA failed",
                "no shared key found for '192.168.1.2' - 'gw.internal'"
            ),
            SessionEndReason::AuthFailed(_)
        ));
        assert!(matches!(
            classify_initiate_failure(
                "vpn.example.com",
                500,
                "establishing CHILD_SA failed",
                "server requested EAP_MSCHAPV2 authentication | EAP method EAP_MSCHAPV2 not supported"
            ),
            SessionEndReason::FatalError(_)
        ));
        assert!(matches!(
            classify_initiate_failure(
                "vpn.example.com",
                500,
                "no acceptable proposal",
                "received NO_PROPOSAL_CHOSEN"
            ),
            SessionEndReason::FatalError(_)
        ));
        let no_reply = classify_initiate_failure(
            "public-vpn-152.opengw.net",
            500,
            "CHILD_SA 'catvpn-c2' not established after 30000ms",
            "generating IKE_SA_INIT request 0 | retransmit 1 | retransmit 2 | retransmit 3",
        );
        match no_reply {
            SessionEndReason::UnexpectedExit(msg) => {
                assert!(msg.contains("No IKEv2 response from public-vpn-152.opengw.net:500"));
                assert!(msg.contains("L2TP/IPsec"));
            }
            other => panic!("expected UnexpectedExit, got {other:?}"),
        }
    }

    #[test]
    fn interface_names_fit_linux_15_byte_limit() {
        let iface = ipsec_iface(99_999);
        assert!(iface.len() <= 15);
        assert!(iface.starts_with("catipsec"));
    }
}
