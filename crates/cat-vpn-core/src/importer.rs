use crate::ovpn::{import_ovpn_file, sanitize_for_helper, OvpnError};
use crate::profile::{ProtocolConfig, VpnProfile};
use crate::wireguard::{parse_wg_conf, WireGuardError};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use thiserror::Error;

pub const SECRET_KEY_WG_PRIVATE: &str = "wg_private_key";
pub const SECRET_KEY_WG_PRESHARED: &str = "wg_preshared_key";

#[derive(Debug, Error)]
pub enum ImportError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    OpenVpn(#[from] OvpnError),
    #[error(transparent)]
    WireGuard(#[from] WireGuardError),
    #[error("Unsupported profile format: {0}")]
    UnsupportedFormat(String),
}

#[derive(Debug, Clone)]
pub struct ImportedProfile {
    pub profile: VpnProfile,
    pub secrets: HashMap<String, String>,
    pub warnings: Vec<String>,
}

/// Detects VPN protocol format (`.ovpn` or WireGuard `.conf`) and imports the file.
pub fn import_profile_file(path: &Path) -> Result<ImportedProfile, ImportError> {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    let raw_preview = fs::read_to_string(path)?;
    let looks_wg = looks_like_wireguard(&raw_preview);
    let looks_ovpn = looks_like_openvpn(&raw_preview);

    match ext.as_str() {
        "ovpn" => import_openvpn(path),
        "conf" => {
            if looks_wg {
                import_wireguard(path, &raw_preview)
            } else if looks_ovpn {
                import_openvpn(path)
            } else {
                Err(ImportError::UnsupportedFormat(
                    "File does not appear to be a valid WireGuard or OpenVPN configuration".into(),
                ))
            }
        }
        _ => {
            if looks_wg {
                import_wireguard(path, &raw_preview)
            } else if looks_ovpn {
                import_openvpn(path)
            } else {
                Err(ImportError::UnsupportedFormat(format!(
                    "Unsupported file extension '.{ext}' (expected .ovpn or .conf)"
                )))
            }
        }
    }
}

fn import_openvpn(path: &Path) -> Result<ImportedProfile, ImportError> {
    let (profile, inlined) = import_ovpn_file(path)?;
    let sanitized = sanitize_for_helper(&inlined);
    let warnings = if sanitized.stripped_directives.is_empty() {
        Vec::new()
    } else {
        vec![format!(
            "Ignored unsafe directives: {}",
            sanitized.stripped_directives.join(", ")
        )]
    };
    Ok(ImportedProfile {
        profile,
        secrets: HashMap::new(),
        warnings,
    })
}

fn import_wireguard(path: &Path, raw: &str) -> Result<ImportedProfile, ImportError> {
    let parsed = parse_wg_conf(raw)?;
    let default_name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Imported WireGuard".to_string());

    let mut secrets = HashMap::new();
    secrets.insert(SECRET_KEY_WG_PRIVATE.to_string(), parsed.private_key);
    if let Some(psk) = parsed.preshared_key {
        secrets.insert(SECRET_KEY_WG_PRESHARED.to_string(), psk);
    }

    let warnings = if parsed.stripped_directives.is_empty() {
        Vec::new()
    } else {
        vec![format!(
            "Ignored unsupported/unsafe directives: {}",
            parsed.stripped_directives.join(", ")
        )]
    };

    let profile = VpnProfile::new_imported(default_name, ProtocolConfig::WireGuard(parsed.config));
    Ok(ImportedProfile {
        profile,
        secrets,
        warnings,
    })
}

fn looks_like_wireguard(content: &str) -> bool {
    let lower = content.to_ascii_lowercase();
    lower.contains("[interface]") && lower.contains("[peer]")
}

fn looks_like_openvpn(content: &str) -> bool {
    let lower = content.to_ascii_lowercase();
    lower.contains("remote ") || lower.contains("<ca>") || lower.contains("dev tun")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::VpnProtocol;
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("cat_vpn_importer_{name}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn auto_detects_wireguard_conf_and_warns_on_postup() {
        let dir = temp_dir("wg");
        let path = dir.join("work.conf");
        let priv_key = B64.encode([10_u8; 32]);
        let pub_key = B64.encode([11_u8; 32]);
        fs::write(
            &path,
            format!(
                "[Interface]\nPrivateKey = {priv_key}\nAddress = 10.7.0.2/32\nPostUp = echo hi\n\n[Peer]\nPublicKey = {pub_key}\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 0.0.0.0/0\n"
            ),
        )
        .unwrap();

        let imported = import_profile_file(&path).unwrap();
        assert_eq!(imported.profile.protocol, VpnProtocol::WireGuard);
        assert_eq!(imported.profile.name, "work");
        assert_eq!(
            imported
                .secrets
                .get(SECRET_KEY_WG_PRIVATE)
                .map(String::as_str),
            Some(priv_key.as_str())
        );
        assert_eq!(imported.warnings.len(), 1);
        assert!(imported.warnings[0].contains("PostUp"));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn auto_detects_openvpn_file() {
        let dir = temp_dir("ovpn");
        let path = dir.join("corp.ovpn");
        fs::write(
            &path,
            "client\ndev tun\nremote vpn.corp.local 1194\n<ca>\nCA\n</ca>\n",
        )
        .unwrap();

        let imported = import_profile_file(&path).unwrap();
        assert_eq!(imported.profile.protocol, VpnProtocol::OpenVpn);
        assert_eq!(imported.profile.name, "corp");
        assert!(imported.secrets.is_empty());

        let _ = fs::remove_dir_all(dir);
    }
}
