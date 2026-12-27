use crate::backend::{
    BackendError, BackendEvent, BoxFuture, DynVpnBackend, PersistedSessionState, SessionEndReason,
    SessionEvent,
};
use crate::dns_manager::{DnsConfig, DnsManager};
use cat_vpn_core::{
    sanitize_wg_for_helper, ConnectPayload, ConnectRequest, ConnectionState, LogEntry, VpnProtocol,
    SECRET_KEY_WG_PRESHARED, SECRET_KEY_WG_PRIVATE,
};
use std::collections::HashMap;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::net::lookup_host;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot, Mutex};
use zeroize::Zeroize;

const WG_IFACE_PREFIX: &str = "catwg";
const WG_POLICY_BASE: u32 = 52000;
const HANDSHAKE_STALE_SECS: u64 = 180;
const HANDSHAKE_GRACE_SECS: u64 = 30;

fn wg_iface(session_id: u64) -> String {
    // Linux interface names are capped at 15 bytes.
    format!("{WG_IFACE_PREFIX}{}", session_id % 10_000)
}

fn wg_table(session_id: u64) -> u32 {
    WG_POLICY_BASE + (session_id % 10_000) as u32
}

struct WgSessionRuntime {
    iface: String,
    table: u32,
    full_tunnel: bool,
    endpoint: String,
    peer_public_key: String,
    has_keepalive: bool,
    cancel_tx: Option<oneshot::Sender<()>>,
    monitor_handle: tokio::task::JoinHandle<()>,
    dns: Arc<DnsManager>,
}

pub struct WireGuardBackend {
    active: Arc<Mutex<HashMap<u64, WgSessionRuntime>>>,
}

impl WireGuardBackend {
    pub fn new() -> Self {
        Self {
            active: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl Default for WireGuardBackend {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WgDumpStats {
    pub latest_handshake: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

impl DynVpnBackend for WireGuardBackend {
    fn protocol(&self) -> VpnProtocol {
        VpnProtocol::WireGuard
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
                ConnectPayload::WireGuard { config } => config.clone(),
                _ => return Err(BackendError::UnsupportedProtocol(request.protocol)),
            };

            let private_key = request
                .secrets
                .get(SECRET_KEY_WG_PRIVATE)
                .map(String::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    BackendError::FatalConfig(
                        "WireGuard private key is missing (save it in Edit Profile or re-import .conf)"
                            .into(),
                    )
                })?;
            let preshared_key = request
                .secrets
                .get(SECRET_KEY_WG_PRESHARED)
                .map(String::as_str)
                .filter(|s| !s.trim().is_empty());

            let fwmark = wg_table(session_id);
            let table = wg_table(session_id);
            let iface = wg_iface(session_id);
            let sanitized = sanitize_wg_for_helper(&cfg, private_key, preshared_key, Some(fwmark))
                .map_err(|e| BackendError::FatalConfig(e.to_string()))?;
            let full_tunnel = is_full_tunnel_v4(&sanitized.allowed_ips)
                || is_full_tunnel_v6(&sanitized.allowed_ips);
            let has_other_full_tunnel = self.active.lock().await.values().any(|s| s.full_tunnel);

            let emit = move |event: BackendEvent| {
                let _ = events.send(SessionEvent { session_id, event });
            };

            emit(BackendEvent::StateChanged {
                state: ConnectionState::Connecting,
                vpn_ip: None,
                interface_name: Some(iface.clone()),
                error_message: None,
            });

            let manage_shared_rule = !has_other_full_tunnel;
            let setup_res = setup_wg_interface(
                &iface,
                table,
                &sanitized,
                &dns,
                manage_shared_rule,
                emit.clone(),
            )
            .await;

            if let Err(e) = setup_res {
                teardown_wg_interface(&iface, table, &dns, manage_shared_rule).await;
                return Err(e);
            }

            let vpn_ip = sanitized
                .addresses
                .first()
                .map(|a| a.split('/').next().unwrap_or(a).to_string());

            emit(BackendEvent::ProcessStarted {
                pid: None,
                interface_name: Some(iface.clone()),
            });
            emit(BackendEvent::StateChanged {
                state: ConnectionState::Connected,
                vpn_ip,
                interface_name: Some(iface.clone()),
                error_message: None,
            });
            emit(BackendEvent::Log(LogEntry {
                timestamp_secs: now_epoch_secs(),
                level: "INFO".into(),
                message: format!("WireGuard interface {iface} is up"),
            }));

            let (cancel_tx, mut cancel_rx) = oneshot::channel();
            let endpoint_clone = sanitized.endpoint.clone();
            let pubkey_clone = sanitized.peer_public_key.clone();
            let has_keepalive = cfg.persistent_keepalive.is_some_and(|k| k > 0);
            let active_ref = Arc::clone(&self.active);
            let dns_clone = Arc::clone(&dns);
            let emit_mon = emit.clone();
            let iface_mon = iface.clone();
            let iface_state = iface.clone();

            let monitor_handle = tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(2));
                let started_at = now_epoch_secs();
                let mut last_tx: u64 = 0;
                let mut stale_reported = false;

                loop {
                    tokio::select! {
                        _ = &mut cancel_rx => {
                            break;
                        }
                        _ = ticker.tick() => {
                            let dump = match run_wg_dump(&iface_mon).await {
                                Ok(output) => output,
                                Err(e) => {
                                    emit_mon(BackendEvent::Log(LogEntry {
                                        timestamp_secs: now_epoch_secs(),
                                        level: "WARN".into(),
                                        message: format!("WireGuard interface check failed: {e}"),
                                    }));
                                    let remove_shared = {
                                        let mut guard = active_ref.lock().await;
                                        guard.remove(&session_id);
                                        guard.values().all(|s| !s.full_tunnel)
                                    };
                                    teardown_wg_interface(
                                        &iface_mon,
                                        table,
                                        &dns_clone,
                                        remove_shared,
                                    )
                                    .await;
                                    emit_mon(BackendEvent::SessionEnded {
                                        reason: SessionEndReason::UnexpectedExit(format!(
                                            "WireGuard interface {iface_mon} disappeared: {e}"
                                        )),
                                    });
                                    return;
                                }
                            };

                            if let Some(stats) = parse_wg_dump(&dump) {
                                let hs = (stats.latest_handshake > 0).then_some(stats.latest_handshake);
                                emit_mon(BackendEvent::StatsUpdated {
                                    bytes_in: stats.rx_bytes,
                                    bytes_out: stats.tx_bytes,
                                    last_handshake_epoch: hs,
                                });

                                let now = now_epoch_secs();
                                let uptime = now.saturating_sub(started_at);
                                let tx_grew = stats.tx_bytes > last_tx;
                                last_tx = stats.tx_bytes;

                                let handshake_age = if stats.latest_handshake > 0 {
                                    now.saturating_sub(stats.latest_handshake)
                                } else {
                                    uptime
                                };

                                if uptime >= HANDSHAKE_GRACE_SECS
                                    && handshake_age >= HANDSHAKE_STALE_SECS
                                    && (has_keepalive || tx_grew)
                                {
                                    if !stale_reported {
                                        stale_reported = true;
                                        emit_mon(BackendEvent::StateChanged {
                                            state: ConnectionState::Reconnecting,
                                            vpn_ip: None,
                                            interface_name: Some(iface_state.clone()),
                                            error_message: Some("Refreshing stale WireGuard handshake…".into()),
                                        });
                                    }
                                    if !endpoint_clone.is_empty() {
                                        let _ = refresh_peer_endpoint(
                                            &iface_mon,
                                            &pubkey_clone,
                                            &endpoint_clone,
                                        )
                                        .await;
                                    }
                                } else if stale_reported && stats.latest_handshake > 0 && handshake_age < HANDSHAKE_STALE_SECS {
                                    stale_reported = false;
                                    emit_mon(BackendEvent::StateChanged {
                                        state: ConnectionState::Connected,
                                        vpn_ip: None,
                                        interface_name: Some(iface_state.clone()),
                                        error_message: None,
                                    });
                                }
                            }
                        }
                    }
                }
            });

            let mut guard = self.active.lock().await;
            guard.insert(
                session_id,
                WgSessionRuntime {
                    iface,
                    table,
                    full_tunnel,
                    endpoint: sanitized.endpoint,
                    peer_public_key: sanitized.peer_public_key,
                    has_keepalive,
                    cancel_tx: Some(cancel_tx),
                    monitor_handle,
                    dns,
                },
            );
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
        Box::pin(async move {
            Err(BackendError::FatalConfig(
                "WireGuard does not use interactive authentication prompts".into(),
            ))
        })
    }

    fn on_network_change(&self, session_id: u64) -> BoxFuture<'_, Result<(), BackendError>> {
        Box::pin(async move {
            let (iface, endpoint, pubkey, has_ka) = {
                let guard = self.active.lock().await;
                let Some(s) = guard.get(&session_id) else {
                    return Ok(());
                };
                (
                    s.iface.clone(),
                    s.endpoint.clone(),
                    s.peer_public_key.clone(),
                    s.has_keepalive,
                )
            };
            if !endpoint.is_empty() {
                let _ = refresh_peer_endpoint(&iface, &pubkey, &endpoint).await;
            }
            if has_ka {
                let _ = run_checked(
                    "wg",
                    &["set", &iface, "peer", &pubkey, "persistent-keepalive", "25"],
                )
                .await;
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
                if let Some(tx) = session.cancel_tx.take() {
                    let _ = tx.send(());
                }
                let _ = tokio::time::timeout(Duration::from_secs(3), session.monitor_handle).await;
                let remove_shared = self.active.lock().await.values().all(|s| !s.full_tunnel);
                teardown_wg_interface(&session.iface, session.table, &session.dns, remove_shared)
                    .await;
            }
            Ok(())
        })
    }

    fn cleanup_orphan(
        &self,
        state: &PersistedSessionState,
        dns: Arc<DnsManager>,
    ) -> BoxFuture<'_, Result<(), BackendError>> {
        let iface = state
            .interface_name
            .clone()
            .unwrap_or_else(|| wg_iface(state.session_id));
        let table = wg_table(state.session_id);
        Box::pin(async move {
            teardown_wg_interface(&iface, table, &dns, true).await;
            Ok(())
        })
    }
}

async fn setup_wg_interface<F>(
    iface: &str,
    table: u32,
    sanitized: &cat_vpn_core::SanitizedWireGuard,
    dns: &Arc<DnsManager>,
    manage_shared_rule: bool,
    emit: F,
) -> Result<(), BackendError>
where
    F: Fn(BackendEvent) + Send + Sync,
{
    let mut setconf_text = sanitized.wg_setconf.clone();
    // Resolve hostname endpoint cleanly before invoking `wg setconf` to avoid DNS loops.
    if !sanitized.endpoint.is_empty() {
        if let Ok(resolved) = resolve_endpoint_ip(&sanitized.endpoint).await {
            let replaced = replace_endpoint_line(&setconf_text, &resolved);
            setconf_text.zeroize();
            setconf_text = replaced;
        }
    }

    let add_res = run_checked("ip", &["link", "add", "dev", iface, "type", "wireguard"])
        .await
        .map_err(BackendError::Transient);
    if let Err(e) = add_res {
        setconf_text.zeroize();
        return Err(e);
    }

    let setconf_res = run_checked_with_stdin(
        "wg",
        &["setconf", iface, "/dev/stdin"],
        setconf_text.as_bytes(),
    )
    .await
    .map_err(BackendError::FatalConfig);
    setconf_text.zeroize();
    setconf_res?;

    if let Some(mtu) = sanitized.mtu {
        let mtu_str = mtu.to_string();
        run_checked("ip", &["link", "set", "dev", iface, "mtu", &mtu_str])
            .await
            .map_err(BackendError::Transient)?;
    }

    for addr in &sanitized.addresses {
        run_checked("ip", &["addr", "replace", addr, "dev", iface])
            .await
            .map_err(BackendError::FatalConfig)?;
    }

    run_checked("ip", &["link", "set", "up", "dev", iface])
        .await
        .map_err(BackendError::Transient)?;

    let full_v4 = is_full_tunnel_v4(&sanitized.allowed_ips);
    let full_v6 = is_full_tunnel_v6(&sanitized.allowed_ips);
    let table_str = table.to_string();
    let mark_str = table.to_string();

    if full_v4 {
        run_checked(
            "ip",
            &[
                "-4", "route", "replace", "default", "dev", iface, "table", &table_str,
            ],
        )
        .await
        .map_err(BackendError::Transient)?;
        let _ = run_cmd(
            "ip",
            &[
                "-4", "rule", "add", "not", "fwmark", &mark_str, "table", &table_str,
            ],
        )
        .await;
        if manage_shared_rule {
            let _ = run_cmd(
                "ip",
                &[
                    "-4",
                    "rule",
                    "add",
                    "table",
                    "main",
                    "suppress_prefixlength",
                    "0",
                ],
            )
            .await;
        }
    }

    if full_v6 {
        let _ = run_cmd(
            "ip",
            &[
                "-6", "route", "replace", "default", "dev", iface, "table", &table_str,
            ],
        )
        .await;
        let _ = run_cmd(
            "ip",
            &[
                "-6", "rule", "add", "not", "fwmark", &mark_str, "table", &table_str,
            ],
        )
        .await;
        if manage_shared_rule {
            let _ = run_cmd(
                "ip",
                &[
                    "-6",
                    "rule",
                    "add",
                    "table",
                    "main",
                    "suppress_prefixlength",
                    "0",
                ],
            )
            .await;
        }
    }

    for cidr in &sanitized.allowed_ips {
        if cidr == "0.0.0.0/0" || cidr == "::/0" {
            continue;
        }
        let flag = if cidr.contains(':') { "-6" } else { "-4" };
        let _ = run_cmd("ip", &[flag, "route", "replace", cidr, "dev", iface]).await;
    }

    if !sanitized.dns_servers.is_empty() || !sanitized.dns_search_domains.is_empty() {
        if let Err(e) = dns
            .apply(&DnsConfig {
                interface: iface.to_string(),
                dns_servers: sanitized.dns_servers.clone(),
                search_domains: sanitized.dns_search_domains.clone(),
                default_route: full_v4 || full_v6,
            })
            .await
        {
            emit(BackendEvent::Log(LogEntry {
                timestamp_secs: now_epoch_secs(),
                level: "WARN".into(),
                message: format!("DNS configuration warning: {e}"),
            }));
        }
    }

    Ok(())
}

async fn teardown_wg_interface(
    iface: &str,
    table: u32,
    dns: &DnsManager,
    remove_shared_rule: bool,
) {
    let _ = dns.revert(iface).await;
    let table_str = table.to_string();
    let mark_str = table.to_string();
    for flag in ["-4", "-6"] {
        let _ = run_cmd(
            "ip",
            &[
                flag, "rule", "del", "not", "fwmark", &mark_str, "table", &table_str,
            ],
        )
        .await;
        if remove_shared_rule {
            let _ = run_cmd(
                "ip",
                &[
                    flag,
                    "rule",
                    "del",
                    "table",
                    "main",
                    "suppress_prefixlength",
                    "0",
                ],
            )
            .await;
        }
        let _ = run_cmd("ip", &[flag, "route", "flush", "table", &table_str]).await;
    }
    let _ = run_cmd("ip", &["link", "del", "dev", iface]).await;
}

async fn refresh_peer_endpoint(iface: &str, pubkey: &str, endpoint: &str) -> Result<(), String> {
    let resolved = resolve_endpoint_ip(endpoint).await?;
    run_checked("wg", &["set", iface, "peer", pubkey, "endpoint", &resolved]).await
}

async fn resolve_endpoint_ip(endpoint: &str) -> Result<String, String> {
    let mut addrs = lookup_host(endpoint)
        .await
        .map_err(|e| format!("Failed to resolve endpoint '{endpoint}': {e}"))?;
    addrs
        .next()
        .map(|a| a.to_string())
        .ok_or_else(|| format!("Endpoint '{endpoint}' resolved to no addresses"))
}

fn replace_endpoint_line(conf: &str, new_endpoint: &str) -> String {
    conf.lines()
        .map(|line| {
            if line.trim_start().starts_with("Endpoint =") {
                format!("Endpoint = {new_endpoint}")
            } else {
                line.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n"
}

pub fn is_full_tunnel_v4(allowed_ips: &[String]) -> bool {
    allowed_ips.iter().any(|c| c.trim() == "0.0.0.0/0")
}

pub fn is_full_tunnel_v6(allowed_ips: &[String]) -> bool {
    allowed_ips.iter().any(|c| c.trim() == "::/0")
}

/// Parses `wg show <iface> dump` output and aggregates peer handshake + rx/tx bytes.
pub fn parse_wg_dump(output: &str) -> Option<WgDumpStats> {
    let mut found_peer = false;
    let mut latest_handshake: u64 = 0;
    let mut rx_bytes: u64 = 0;
    let mut tx_bytes: u64 = 0;

    // First line is interface info (4 cols); subsequent lines are peers (8 cols).
    for line in output.lines().skip(1) {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 7 {
            continue;
        }
        found_peer = true;
        let hs = cols[4].trim().parse::<u64>().unwrap_or(0);
        let rx = cols[5].trim().parse::<u64>().unwrap_or(0);
        let tx = cols[6].trim().parse::<u64>().unwrap_or(0);
        latest_handshake = latest_handshake.max(hs);
        rx_bytes = rx_bytes.saturating_add(rx);
        tx_bytes = tx_bytes.saturating_add(tx);
    }

    found_peer.then_some(WgDumpStats {
        latest_handshake,
        rx_bytes,
        tx_bytes,
    })
}

async fn run_wg_dump(iface: &str) -> Result<String, String> {
    let out = Command::new("wg")
        .args(["show", iface, "dump"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|e| format!("Failed to execute wg: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(stderr.trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

async fn run_checked(bin: &str, args: &[&str]) -> Result<(), String> {
    let out = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|e| format!("Failed to run {bin}: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        Err(format!(
            "{bin} {} failed ({}): {}",
            args.join(" "),
            out.status,
            err.trim()
        ))
    }
}

async fn run_checked_with_stdin(bin: &str, args: &[&str], input: &[u8]) -> Result<(), String> {
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to run {bin}: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(input)
            .await
            .map_err(|e| format!("Failed to write stdin to {bin}: {e}"))?;
        stdin
            .shutdown()
            .await
            .map_err(|e| format!("Failed to close stdin for {bin}: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .await
        .map_err(|e| format!("Failed to wait for {bin}: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        Err(format!(
            "{bin} {} failed ({}): {}",
            args.join(" "),
            out.status,
            err.trim()
        ))
    }
}

async fn run_cmd(bin: &str, args: &[&str]) -> bool {
    Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|s| s.success())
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
    fn parses_wg_dump_peer_metrics() {
        let sample = "PRIVKEY\tPUBKEY\t51820\t51820\nPEERPUB\t(none)\t1.2.3.4:51820\t0.0.0.0/0,::/0\t1700000100\t12345\t67890\t25\n";
        let stats = parse_wg_dump(sample).unwrap();
        assert_eq!(stats.latest_handshake, 1_700_000_100);
        assert_eq!(stats.rx_bytes, 12_345);
        assert_eq!(stats.tx_bytes, 67_890);
    }

    #[test]
    fn detects_full_tunnel_cidrs() {
        assert!(is_full_tunnel_v4(&["0.0.0.0/0".into()]));
        assert!(!is_full_tunnel_v4(&["10.0.0.0/8".into()]));
        assert!(is_full_tunnel_v6(&["::/0".into()]));
        assert!(!is_full_tunnel_v6(&["fd00::/8".into()]));
    }

    #[test]
    fn replaces_endpoint_in_setconf() {
        let conf = "[Peer]\nPublicKey = abc\nEndpoint = vpn.example.com:51820\n";
        let updated = replace_endpoint_line(conf, "203.0.113.10:51820");
        assert!(updated.contains("Endpoint = 203.0.113.10:51820"));
        assert!(!updated.contains("vpn.example.com"));
    }
}
