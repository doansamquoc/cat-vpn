use crate::ikev2::{parse_sswan, IkeV2Error};
use crate::ovpn::{
    extract_profile_openvpn_secrets, import_ovpn_file, sanitize_for_helper, OvpnError,
};
use crate::profile::{ProtocolConfig, VpnProfile};
use crate::wireguard::{parse_wg_conf, WireGuardError};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use thiserror::Error;

pub const SECRET_KEY_OVPN_PASSWORD: &str = "password";
pub const SECRET_KEY_OVPN_KEY_PASSPHRASE: &str = "key_passphrase";
pub const SECRET_KEY_OVPN_CLIENT_KEY: &str = "ovpn_client_key";
pub const SECRET_KEY_OVPN_TLS_KEY: &str = "ovpn_tls_key";
pub const SECRET_KEY_OVPN_EXTRA_SECRETS: &str = "ovpn_extra_secrets";
pub const SECRET_KEY_WG_PRIVATE: &str = "wg_private_key";
pub const SECRET_KEY_WG_PRESHARED: &str = "wg_preshared_key";
pub const SECRET_KEY_IKEV2_PASSWORD: &str = "ikev2_password";
pub const SECRET_KEY_IKEV2_PSK: &str = "ikev2_psk";
pub const SECRET_KEY_IKEV2_CLIENT_KEY: &str = "ikev2_client_key";
pub const SECRET_KEY_IKEV2_KEY_PASSPHRASE: &str = "ikev2_key_passphrase";

#[derive(Debug, Error)]
pub enum ImportError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    OpenVpn(#[from] OvpnError),
    #[error(transparent)]
    WireGuard(#[from] WireGuardError),
    #[error(transparent)]
    IkeV2(#[from] IkeV2Error),
    #[error("Unsupported profile format: {0}")]
    UnsupportedFormat(String),
}

#[derive(Debug, Clone)]
pub struct ImportedProfile {
    pub profile: VpnProfile,
    pub secrets: HashMap<String, String>,
    pub warnings: Vec<String>,
}

/// Detects VPN protocol format (`.ovpn`, WireGuard `.conf`, or strongSwan `.sswan`) and imports the file.
pub fn import_profile_file(path: &Path) -> Result<ImportedProfile, ImportError> {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    let raw_preview = fs::read_to_string(path)?;
    let looks_wg = looks_like_wireguard(&raw_preview);
    let looks_ovpn = looks_like_openvpn(&raw_preview);
    let looks_sswan = looks_like_sswan(&raw_preview);

    match ext.as_str() {
        "ovpn" => import_openvpn(path),
        "sswan" => import_sswan(path, &raw_preview),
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
            } else if looks_sswan {
                import_sswan(path, &raw_preview)
            } else if looks_ovpn {
                import_openvpn(path)
            } else {
                Err(ImportError::UnsupportedFormat(format!(
                    "Unsupported file extension '.{ext}' (expected .ovpn, .conf, or .sswan)"
                )))
            }
        }
    }
}

fn import_openvpn(path: &Path) -> Result<ImportedProfile, ImportError> {
    let (mut profile, inlined) = import_ovpn_file(path)?;
    let secrets = extract_profile_openvpn_secrets(&mut profile);
    let sanitized = sanitize_for_helper(
        profile
            .openvpn()
            .and_then(|o| o.raw_ovpn.as_deref())
            .unwrap_or(&inlined),
    );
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
        secrets,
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

fn import_sswan(path: &Path, raw: &str) -> Result<ImportedProfile, ImportError> {
    let parsed = parse_sswan(raw)?;
    let default_name = parsed
        .name
        .or_else(|| {
            path.file_stem()
                .and_then(|s| s.to_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "Imported IKEv2".to_string());

    let profile = VpnProfile::new_imported(default_name, ProtocolConfig::IkeV2(parsed.config));
    Ok(ImportedProfile {
        profile,
        secrets: parsed.secrets,
        warnings: parsed.warnings,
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

fn looks_like_sswan(content: &str) -> bool {
    let trimmed = content.trim_start();
    trimmed.starts_with('{') && trimmed.contains("\"remote\"") && trimmed.contains("\"addr\"")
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

    #[test]
    fn extracts_openvpn_private_and_tls_keys_into_secrets_on_import() {
        let dir = temp_dir("ovpn_secrets");
        let path = dir.join("mtls.ovpn");
        fs::write(
            &path,
            "client\ndev tun\nremote vpn.corp.local 1194\n<ca>\nCA\n</ca>\n<cert>\nCERT\n</cert>\n<key>\nSECRET-PRIVATE-KEY\n</key>\n<tls-crypt>\nSECRET-TLS-KEY\n</tls-crypt>\n",
        )
        .unwrap();

        let imported = import_profile_file(&path).unwrap();
        let ovpn = imported.profile.openvpn().unwrap();
        let raw = ovpn.raw_ovpn.as_deref().unwrap();
        assert!(!raw.contains("SECRET-PRIVATE-KEY"));
        assert!(!raw.contains("SECRET-TLS-KEY"));
        assert!(raw.contains("# [cat-vpn:keyring:key]"));
        assert!(raw.contains("# [cat-vpn:keyring:tls-crypt]"));
        assert!(ovpn.has_client_key);
        assert!(ovpn.has_tls_key);
        assert_eq!(
            imported
                .secrets
                .get(SECRET_KEY_OVPN_CLIENT_KEY)
                .map(String::as_str),
            Some("SECRET-PRIVATE-KEY")
        );
        assert_eq!(
            imported
                .secrets
                .get(SECRET_KEY_OVPN_TLS_KEY)
                .map(String::as_str),
            Some("SECRET-TLS-KEY")
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn auto_detects_sswan_file_and_extracts_secrets() {
        let dir = temp_dir("sswan");
        let path = dir.join("office.sswan");
        fs::write(
            &path,
            r#"{
                "name": "Office IKEv2",
                "type": "ikev2-eap",
                "remote": { "addr": "vpn.office.test" },
                "auth": { "user": "bob", "password": "secret-pw" }
            }"#,
        )
        .unwrap();

        let imported = import_profile_file(&path).unwrap();
        assert_eq!(imported.profile.protocol, VpnProtocol::IkeV2);
        assert_eq!(imported.profile.name, "Office IKEv2");
        assert_eq!(
            imported
                .secrets
                .get(SECRET_KEY_IKEV2_PASSWORD)
                .map(String::as_str),
            Some("secret-pw")
        );

        let _ = fs::remove_dir_all(dir);
    }
}
