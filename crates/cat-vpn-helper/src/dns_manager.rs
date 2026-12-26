use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::Mutex;

const DEFAULT_RUN_DIR: &str = "/run/cat-vpn";
const DEFAULT_DNS_STATE_FILE: &str = "dns-state.json";
const SHARED_RESOLV_BACKUP: &str = "resolv.conf.catvpn-orig";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsConfig {
    pub interface: String,
    pub dns_servers: Vec<String>,
    pub search_domains: Vec<String>,
    #[serde(default)]
    pub default_route: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct DnsStateRecord {
    interface: String,
    method: String,
    backup_path: Option<PathBuf>,
    #[serde(default)]
    config: Option<DnsConfig>,
}

/// Manages DNS configuration and crash-safe restoration across all VPN backends.
pub struct DnsManager {
    run_dir: PathBuf,
    state_path: PathBuf,
    lock: Mutex<()>,
}

impl DnsManager {
    pub fn new() -> Self {
        let run_dir = ensure_run_dir();
        let state_path = run_dir.join(DEFAULT_DNS_STATE_FILE);
        Self {
            run_dir,
            state_path,
            lock: Mutex::new(()),
        }
    }

    #[cfg(test)]
    pub fn new_with_dir(run_dir: PathBuf) -> Self {
        let _ = create_private_dir(&run_dir);
        let state_path = run_dir.join(DEFAULT_DNS_STATE_FILE);
        Self {
            run_dir,
            state_path,
            lock: Mutex::new(()),
        }
    }

    pub async fn apply(&self, cfg: &DnsConfig) -> Result<(), String> {
        if cfg.dns_servers.is_empty() && cfg.search_domains.is_empty() {
            return Ok(());
        }
        let _guard = self.lock.lock().await;

        if systemd_resolved_active().await {
            if !cfg.dns_servers.is_empty() {
                let mut args = vec!["dns", cfg.interface.as_str()];
                for ns in &cfg.dns_servers {
                    args.push(ns.as_str());
                }
                let _ = run_cmd("resolvectl", &args).await;
            }
            if !cfg.search_domains.is_empty() {
                let mut args = vec!["domain", cfg.interface.as_str()];
                for dom in &cfg.search_domains {
                    args.push(dom.as_str());
                }
                let _ = run_cmd("resolvectl", &args).await;
            } else if cfg.default_route {
                let _ = run_cmd("resolvectl", &["domain", cfg.interface.as_str(), "~."]).await;
            }
            self.save_record(DnsStateRecord {
                interface: cfg.interface.clone(),
                method: "resolvectl".into(),
                backup_path: None,
                config: Some(cfg.clone()),
            })?;
            return Ok(());
        }

        if command_exists("resolvconf") {
            let content = format_resolv_conf(cfg, None);
            let target = format!("{}.catvpn", cfg.interface);
            let mut child = Command::new("resolvconf")
                .args(["-a", &target, "-m", "0", "-x"])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("Failed to execute resolvconf: {e}"))?;
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(content.as_bytes()).await;
            }
            let _ = child.wait().await;
            self.save_record(DnsStateRecord {
                interface: cfg.interface.clone(),
                method: "resolvconf".into(),
                backup_path: None,
                config: Some(cfg.clone()),
            })?;
            return Ok(());
        }

        // Atomic merged /etc/resolv.conf fallback for multiple simultaneous sessions.
        let _ = create_private_dir(&self.run_dir);
        let backup_path = self.run_dir.join(SHARED_RESOLV_BACKUP);
        let prev_content = if Path::new("/etc/resolv.conf").exists() {
            let orig = fs::read_to_string("/etc/resolv.conf").ok();
            if !backup_path.exists() {
                if let Some(ref text) = orig {
                    write_private_file(&backup_path, text)
                        .map_err(|e| format!("Failed to back up /etc/resolv.conf: {e}"))?;
                }
            }
            fs::read_to_string(&backup_path).ok().or(orig)
        } else {
            None
        };
        let mut records = self.load_records();
        records.insert(
            cfg.interface.clone(),
            DnsStateRecord {
                interface: cfg.interface.clone(),
                method: "resolv_conf".into(),
                backup_path: Some(backup_path.clone()),
                config: Some(cfg.clone()),
            },
        );
        let rendered = render_records_resolv_conf(&records, prev_content.as_deref());
        let tmp_path = self.run_dir.join("resolv.catvpn.tmp");
        write_private_file(&tmp_path, &rendered)
            .map_err(|e| format!("Failed to write temp resolv.conf: {e}"))?;
        let copy_res = fs::write("/etc/resolv.conf", rendered);
        let _ = fs::remove_file(&tmp_path);
        copy_res.map_err(|e| format!("Failed to update /etc/resolv.conf: {e}"))?;
        self.write_records(&records)?;
        Ok(())
    }

    pub async fn revert(&self, interface: &str) -> Result<(), String> {
        let _guard = self.lock.lock().await;
        let mut records = self.load_records();
        if let Some(rec) = records.remove(interface) {
            if rec.method == "resolv_conf" {
                let remaining_resolv: Vec<&DnsStateRecord> = records
                    .values()
                    .filter(|r| r.method == "resolv_conf")
                    .collect();
                if remaining_resolv.is_empty() {
                    let backup = rec
                        .backup_path
                        .unwrap_or_else(|| self.run_dir.join(SHARED_RESOLV_BACKUP));
                    if backup.exists() {
                        if let Ok(orig) = fs::read_to_string(&backup) {
                            let _ = fs::write("/etc/resolv.conf", orig);
                        }
                        let _ = fs::remove_file(&backup);
                    }
                } else {
                    let backup = rec
                        .backup_path
                        .unwrap_or_else(|| self.run_dir.join(SHARED_RESOLV_BACKUP));
                    let base = fs::read_to_string(&backup).ok();
                    let rendered = render_records_resolv_conf(&records, base.as_deref());
                    let _ = fs::write("/etc/resolv.conf", rendered);
                }
            } else {
                revert_record(&rec).await;
            }
            self.write_records(&records)?;
        } else {
            // Best-effort cleanup of legacy hook files if present.
            let legacy_backup = self.run_dir.join(format!("resolv.conf.{interface}.bak"));
            if legacy_backup.exists() {
                if let Ok(orig) = fs::read_to_string(&legacy_backup) {
                    let _ = fs::write("/etc/resolv.conf", orig);
                }
                let _ = fs::remove_file(&legacy_backup);
            }
        }
        Ok(())
    }

    pub async fn recover_orphans(&self) -> Vec<String> {
        let _guard = self.lock.lock().await;
        let records = self.load_records();
        let mut messages = Vec::new();
        let mut restored_resolv = false;
        for (iface, rec) in records {
            if rec.method == "resolv_conf" {
                if !restored_resolv {
                    let backup = rec
                        .backup_path
                        .clone()
                        .unwrap_or_else(|| self.run_dir.join(SHARED_RESOLV_BACKUP));
                    if backup.exists() {
                        if let Ok(orig) = fs::read_to_string(&backup) {
                            let _ = fs::write("/etc/resolv.conf", orig);
                        }
                        let _ = fs::remove_file(&backup);
                    }
                    restored_resolv = true;
                }
            } else {
                revert_record(&rec).await;
            }
            messages.push(format!(
                "Restored leftover DNS state for interface '{iface}' (method: {})",
                rec.method
            ));
        }
        let legacy = self.run_dir.join(SHARED_RESOLV_BACKUP);
        let _ = fs::remove_file(legacy);
        let _ = fs::remove_file(&self.state_path);
        messages
    }

    fn save_record(&self, rec: DnsStateRecord) -> Result<(), String> {
        let mut records = self.load_records();
        records.insert(rec.interface.clone(), rec);
        self.write_records(&records)
    }

    fn load_records(&self) -> HashMap<String, DnsStateRecord> {
        let Ok(data) = fs::read_to_string(&self.state_path) else {
            return HashMap::new();
        };
        serde_json::from_str(&data).unwrap_or_default()
    }

    fn write_records(&self, records: &HashMap<String, DnsStateRecord>) -> Result<(), String> {
        let _ = create_private_dir(&self.run_dir);
        if records.is_empty() {
            let _ = fs::remove_file(&self.state_path);
            return Ok(());
        }
        let json = serde_json::to_string_pretty(records)
            .map_err(|e| format!("Failed to serialize DNS state: {e}"))?;
        write_private_file(&self.state_path, &json)
            .map_err(|e| format!("Failed to persist DNS state: {e}"))
    }
}

impl Default for DnsManager {
    fn default() -> Self {
        Self::new()
    }
}

async fn revert_record(rec: &DnsStateRecord) {
    match rec.method.as_str() {
        "resolvectl" => {
            if command_exists("resolvectl") {
                let _ = run_cmd("resolvectl", &["revert", rec.interface.as_str()]).await;
            }
        }
        "resolvconf" => {
            if command_exists("resolvconf") {
                let target = format!("{}.catvpn", rec.interface);
                let _ = run_cmd("resolvconf", &["-d", target.as_str()]).await;
            }
        }
        "resolv_conf" => {
            if let Some(ref backup) = rec.backup_path {
                if backup.exists() {
                    if let Ok(orig) = fs::read_to_string(backup) {
                        let _ = fs::write("/etc/resolv.conf", orig);
                    }
                    let _ = fs::remove_file(backup);
                }
            }
        }
        _ => {}
    }
}

fn render_records_resolv_conf(
    records: &HashMap<String, DnsStateRecord>,
    previous: Option<&str>,
) -> String {
    let mut entries: Vec<&DnsStateRecord> = records
        .values()
        .filter(|r| r.method == "resolv_conf")
        .collect();
    entries.sort_by(|a, b| a.interface.cmp(&b.interface));
    let mut lines = Vec::new();
    for rec in entries {
        let Some(cfg) = rec.config.as_ref() else {
            continue;
        };
        lines.push(format!("# Managed by Cat VPN ({})", rec.interface));
        if !cfg.search_domains.is_empty() {
            lines.push(format!("search {}", cfg.search_domains.join(" ")));
        }
        for ns in &cfg.dns_servers {
            lines.push(format!("nameserver {ns}"));
        }
    }
    if let Some(prev) = previous {
        lines.push("# Previous resolver configuration:".to_string());
        for line in prev.lines() {
            lines.push(line.to_string());
        }
    }
    let mut out = lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    out
}

fn format_resolv_conf(cfg: &DnsConfig, previous: Option<&str>) -> String {
    let mut lines = vec![format!("# Managed by Cat VPN ({})", cfg.interface)];
    if !cfg.search_domains.is_empty() {
        lines.push(format!("search {}", cfg.search_domains.join(" ")));
    }
    for ns in &cfg.dns_servers {
        lines.push(format!("nameserver {ns}"));
    }
    if let Some(prev) = previous {
        lines.push("# Previous resolver configuration:".to_string());
        for line in prev.lines() {
            lines.push(line.to_string());
        }
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

async fn systemd_resolved_active() -> bool {
    if !command_exists("resolvectl") || !command_exists("systemctl") {
        return false;
    }
    Command::new("systemctl")
        .args(["is-active", "--quiet", "systemd-resolved"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|s| s.success())
}

fn command_exists(name: &str) -> bool {
    for dir in ["/usr/bin", "/usr/sbin", "/bin", "/sbin"] {
        if Path::new(dir).join(name).exists() {
            return true;
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in path_var.split(':') {
            if Path::new(dir).join(name).exists() {
                return true;
            }
        }
    }
    false
}

async fn run_cmd(bin: &str, args: &[&str]) -> Result<(), String> {
    let status = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .status()
        .await
        .map_err(|e| format!("Failed to run {bin}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{bin} exited with {status}"))
    }
}

pub fn ensure_run_dir() -> PathBuf {
    let primary = PathBuf::from(DEFAULT_RUN_DIR);
    if create_private_dir(&primary).is_ok() {
        return primary;
    }
    let fallback = std::env::temp_dir().join("cat-vpn-run");
    let _ = create_private_dir(&fallback);
    fallback
}

pub fn create_private_dir(path: &Path) -> Result<(), std::io::Error> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub fn write_private_file(path: &Path, content: &str) -> Result<(), std::io::Error> {
    fs::write(path, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir() -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("cat_vpn_dns_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn formats_resolv_conf_with_previous_contents() {
        let cfg = DnsConfig {
            interface: "catwg0".into(),
            dns_servers: vec!["1.1.1.1".into(), "8.8.8.8".into()],
            search_domains: vec!["corp.local".into()],
            default_route: true,
        };
        let rendered = format_resolv_conf(&cfg, Some("nameserver 192.168.1.1\n"));
        assert!(rendered.contains("search corp.local"));
        assert!(rendered.contains("nameserver 1.1.1.1"));
        assert!(rendered.contains("nameserver 8.8.8.8"));
        assert!(rendered.contains("nameserver 192.168.1.1"));
    }

    #[test]
    fn merges_multiple_resolv_conf_records_and_keeps_original() {
        let mut records = HashMap::new();
        for (iface, ns) in [("catwg1", "1.1.1.1"), ("catwg2", "8.8.8.8")] {
            records.insert(
                iface.to_string(),
                DnsStateRecord {
                    interface: iface.to_string(),
                    method: "resolv_conf".into(),
                    backup_path: None,
                    config: Some(DnsConfig {
                        interface: iface.to_string(),
                        dns_servers: vec![ns.to_string()],
                        search_domains: Vec::new(),
                        default_route: false,
                    }),
                },
            );
        }
        let rendered = render_records_resolv_conf(&records, Some("nameserver 192.168.1.1\n"));
        assert!(rendered.contains("Managed by Cat VPN (catwg1)"));
        assert!(rendered.contains("Managed by Cat VPN (catwg2)"));
        assert!(rendered.contains("nameserver 1.1.1.1"));
        assert!(rendered.contains("nameserver 8.8.8.8"));
        assert!(rendered.contains("nameserver 192.168.1.1"));
    }

    #[tokio::test]
    async fn persists_and_clears_dns_state_records() {
        let dir = temp_dir();
        let mgr = DnsManager::new_with_dir(dir.clone());
        mgr.save_record(DnsStateRecord {
            interface: "catwg0".into(),
            method: "unknown_noop".into(),
            backup_path: None,
            config: None,
        })
        .unwrap();
        assert!(mgr.state_path.exists());
        let msgs = mgr.recover_orphans().await;
        assert_eq!(msgs.len(), 1);
        assert!(msgs[0].contains("catwg0"));
        assert!(!mgr.state_path.exists());
        let _ = fs::remove_dir_all(dir);
    }
}
