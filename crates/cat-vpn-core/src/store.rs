use crate::fs_util::{ensure_private_dir, write_private_file};
use crate::ovpn::parse_ovpn_summary;
use crate::profile::{now_epoch_secs, AppSettings, ProfileSource, ProtocolConfig, VpnProfile};
use crate::protocol::AuthMode;
use crate::wireguard::generate_wg_conf;
use std::fs;
use std::path::PathBuf;
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("Could not determine XDG data/config directory")]
    MissingBaseDir,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Profile {0} not found")]
    NotFound(Uuid),
}

#[derive(Debug, Clone)]
pub struct ProfileStore {
    data_dir: PathBuf,
    config_dir: PathBuf,
}

impl ProfileStore {
    pub fn new_default() -> Result<Self, StoreError> {
        let data_base = dirs::data_local_dir().ok_or(StoreError::MissingBaseDir)?;
        let config_base = dirs::config_dir().ok_or(StoreError::MissingBaseDir)?;
        let store = Self {
            data_dir: data_base.join("cat-vpn"),
            config_dir: config_base.join("cat-vpn"),
        };
        store.ensure_dirs()?;
        Ok(store)
    }

    pub fn new_with_dirs(data_dir: PathBuf, config_dir: PathBuf) -> Result<Self, StoreError> {
        let store = Self {
            data_dir,
            config_dir,
        };
        store.ensure_dirs()?;
        Ok(store)
    }

    fn profiles_root(&self) -> PathBuf {
        self.data_dir.join("profiles")
    }

    fn profile_dir(&self, id: Uuid) -> PathBuf {
        self.profiles_root().join(id.to_string())
    }

    fn settings_path(&self) -> PathBuf {
        self.config_dir.join("settings.json")
    }

    fn ensure_dirs(&self) -> Result<(), StoreError> {
        ensure_private_dir(&self.data_dir)?;
        ensure_private_dir(&self.profiles_root())?;
        ensure_private_dir(&self.config_dir)?;
        Ok(())
    }

    pub fn list_profiles(&self) -> Result<Vec<VpnProfile>, StoreError> {
        let root = self.profiles_root();
        if !root.exists() {
            return Ok(Vec::new());
        }
        let mut profiles = Vec::new();
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let json_path = entry.path().join("profile.json");
            if !json_path.exists() {
                continue;
            }
            let data = fs::read_to_string(&json_path)?;
            match serde_json::from_str::<VpnProfile>(&data) {
                Ok(mut p) => {
                    self.reconcile_legacy_auth_mode(&mut p);
                    profiles.push(p);
                }
                Err(_) => continue,
            }
        }
        profiles.sort_by_key(|a| a.name.to_lowercase());
        Ok(profiles)
    }

    pub fn get_profile(&self, id: Uuid) -> Result<VpnProfile, StoreError> {
        let json_path = self.profile_dir(id).join("profile.json");
        if !json_path.exists() {
            return Err(StoreError::NotFound(id));
        }
        let data = fs::read_to_string(json_path)?;
        let mut profile: VpnProfile = serde_json::from_str(&data)?;
        self.reconcile_legacy_auth_mode(&mut profile);
        Ok(profile)
    }

    /// Re-parses legacy imported `.ovpn` profiles whose `auth_mode` defaulted to `WebAuthSaml`
    /// under older parser rules, unless the user explicitly chose the auth mode in Edit Profile.
    fn reconcile_legacy_auth_mode(&self, profile: &mut VpnProfile) {
        if profile.source != ProfileSource::ImportedFile {
            return;
        }
        let changed = match &mut profile.config {
            ProtocolConfig::OpenVpn(ovpn)
                if !ovpn.auth_mode_user_set && ovpn.auth_mode == AuthMode::WebAuthSaml =>
            {
                if let Some(raw) = ovpn.raw_ovpn.as_deref() {
                    let summary = parse_ovpn_summary(raw);
                    if summary.auth_mode != AuthMode::WebAuthSaml {
                        ovpn.auth_mode = summary.auth_mode;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
            _ => false,
        };
        if changed {
            let _ = self.save_profile(profile);
        }
    }

    pub fn save_profile(&self, profile: &VpnProfile) -> Result<(), StoreError> {
        let dir = self.profile_dir(profile.id);
        ensure_private_dir(&dir)?;

        let json = serde_json::to_string_pretty(profile)?;
        write_private_file(&dir.join("profile.json"), &json)?;

        match &profile.config {
            ProtocolConfig::OpenVpn(_) => {
                let ovpn = self.effective_ovpn(profile);
                write_private_file(&dir.join("config.ovpn"), &ovpn)?;
            }
            ProtocolConfig::WireGuard(wg) => {
                // Omit private keys from disk config; secrets are stored in desktop keyring.
                let conf = generate_wg_conf(wg, None, None);
                write_private_file(&dir.join("config.conf"), &conf)?;
            }
            ProtocolConfig::IkeV2(_) => {
                // IKEv2 profiles store non-secret metadata in profile.json and push
                // configs/secrets in memory over VICI without writing plaintext files.
            }
        }
        Ok(())
    }

    pub fn delete_profile(&self, id: Uuid) -> Result<(), StoreError> {
        let dir = self.profile_dir(id);
        if !dir.exists() {
            return Err(StoreError::NotFound(id));
        }
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    pub fn duplicate_profile(&self, id: Uuid) -> Result<VpnProfile, StoreError> {
        let mut copy = self.get_profile(id)?;
        let now = now_epoch_secs();
        copy.id = Uuid::new_v4();
        copy.name = format!("{} (Copy)", copy.name);
        copy.policy.auto_connect_on_startup = false;
        copy.pinned = false;
        copy.last_connected_at = None;
        copy.created_at = now;
        copy.updated_at = now;
        self.save_profile(&copy)?;
        Ok(copy)
    }

    pub fn effective_ovpn(&self, profile: &VpnProfile) -> String {
        let Some(ovpn) = profile.openvpn() else {
            return String::new();
        };
        ovpn.effective_config(profile.source)
    }

    pub fn load_settings(&self) -> Result<AppSettings, StoreError> {
        let path = self.settings_path();
        if !path.exists() {
            return Ok(AppSettings::default());
        }
        let data = fs::read_to_string(path)?;
        Ok(serde_json::from_str(&data)?)
    }

    pub fn save_settings(&self, settings: &AppSettings) -> Result<(), StoreError> {
        ensure_private_dir(&self.config_dir)?;
        let json = serde_json::to_string_pretty(settings)?;
        write_private_file(&self.settings_path(), &json)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ConnectionPolicy, OpenVpnConfig};
    use crate::protocol::VpnProtocol;
    use crate::wireguard::WireGuardConfig;
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_store() -> (ProfileStore, PathBuf) {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("cat_vpn_store_{nanos}"));
        let store = ProfileStore::new_with_dirs(root.join("data"), root.join("config")).unwrap();
        (store, root)
    }

    #[test]
    fn crud_duplicate_and_settings_round_trip() {
        let (store, root) = temp_store();
        let mut profile = VpnProfile::new_manual(
            "Work VPN".into(),
            OpenVpnConfig {
                remote_host: "vpn.work.local".into(),
                ca_cert_pem: Some("CA".into()),
                ..Default::default()
            },
        );
        profile.policy.auto_connect_on_startup = true;
        profile.pinned = true;
        profile.last_connected_at = Some(1_700_000_123);
        store.save_profile(&profile).unwrap();

        let list = store.list_profiles().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, profile.id);
        assert!(list[0].policy.auto_connect_on_startup);
        assert!(list[0].pinned);
        assert_eq!(list[0].last_connected_at, Some(1_700_000_123));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(store.profile_dir(profile.id).join("profile.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let dup = store.duplicate_profile(profile.id).unwrap();
        assert_ne!(dup.id, profile.id);
        assert!(!dup.policy.auto_connect_on_startup);
        assert!(!dup.pinned);
        assert_eq!(dup.last_connected_at, None);
        assert_eq!(store.list_profiles().unwrap().len(), 2);

        store.delete_profile(dup.id).unwrap();
        assert_eq!(store.list_profiles().unwrap().len(), 1);

        let settings = AppSettings {
            minimize_to_tray: false,
            ..Default::default()
        };
        store.save_settings(&settings).unwrap();
        let loaded = store.load_settings().unwrap();
        assert_eq!(loaded, settings);

        let mut legacy = serde_json::to_value(&settings).unwrap();
        legacy["tray_icon"] = serde_json::json!("white");
        legacy["auto_connect_on_startup"] = serde_json::json!(true);
        legacy["last_profile_id"] = serde_json::json!(profile.id);
        legacy
            .as_object_mut()
            .unwrap()
            .remove("default_auto_reconnect");
        let loaded: AppSettings = serde_json::from_value(legacy).unwrap();
        assert_eq!(loaded, settings);
        assert!(loaded.default_auto_reconnect);

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn wireguard_profile_round_trip_writes_conf() {
        let (store, root) = temp_store();
        let wg_profile = VpnProfile::new_manual_config(
            "Home WG".into(),
            ProtocolConfig::WireGuard(WireGuardConfig {
                addresses: vec!["10.66.66.2/32".into()],
                dns_servers: vec!["1.1.1.1".into()],
                peer_public_key: B64.encode([3_u8; 32]),
                endpoint: "wg.home.local:51820".into(),
                ..Default::default()
            }),
        );
        store.save_profile(&wg_profile).unwrap();

        let conf_path = store.profile_dir(wg_profile.id).join("config.conf");
        assert!(conf_path.exists());
        let conf = fs::read_to_string(conf_path).unwrap();
        assert!(conf.contains("[Interface]"));
        assert!(conf.contains("10.66.66.2/32"));
        assert!(!conf.contains("PrivateKey"));

        let loaded = store.get_profile(wg_profile.id).unwrap();
        assert_eq!(loaded.protocol, VpnProtocol::WireGuard);
        assert_eq!(loaded.wireguard().unwrap().endpoint, "wg.home.local:51820");

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn reconciles_legacy_imported_auth_mode_unless_user_set() {
        let (store, root) = temp_store();
        let raw_ovpn = "client\nremote 1.2.3.4 1194\nauth-user-pass\n<ca>\nCA\n</ca>\n";

        let legacy_profile = VpnProfile {
            id: Uuid::new_v4(),
            name: "Legacy UserPass".into(),
            protocol: VpnProtocol::OpenVpn,
            source: ProfileSource::ImportedFile,
            config: ProtocolConfig::OpenVpn(OpenVpnConfig {
                remote_host: "1.2.3.4".into(),
                remote_port: 1194,
                auth_mode: AuthMode::WebAuthSaml,
                auth_mode_user_set: false,
                raw_ovpn: Some(raw_ovpn.into()),
                ..Default::default()
            }),
            policy: ConnectionPolicy::default(),
            pinned: false,
            last_connected_at: None,
            created_at: 1,
            updated_at: 1,
        };
        store.save_profile(&legacy_profile).unwrap();

        let explicit_profile = VpnProfile {
            id: Uuid::new_v4(),
            name: "Explicit WebAuth".into(),
            protocol: VpnProtocol::OpenVpn,
            source: ProfileSource::ImportedFile,
            config: ProtocolConfig::OpenVpn(OpenVpnConfig {
                remote_host: "1.2.3.4".into(),
                remote_port: 1194,
                auth_mode: AuthMode::WebAuthSaml,
                auth_mode_user_set: true,
                raw_ovpn: Some(raw_ovpn.into()),
                ..Default::default()
            }),
            policy: ConnectionPolicy::default(),
            pinned: false,
            last_connected_at: None,
            created_at: 1,
            updated_at: 1,
        };
        store.save_profile(&explicit_profile).unwrap();

        let loaded_legacy = store.get_profile(legacy_profile.id).unwrap();
        assert_eq!(
            loaded_legacy.openvpn().unwrap().auth_mode,
            AuthMode::UserPass
        );

        let loaded_explicit = store.get_profile(explicit_profile.id).unwrap();
        assert_eq!(
            loaded_explicit.openvpn().unwrap().auth_mode,
            AuthMode::WebAuthSaml
        );

        let listed = store.list_profiles().unwrap();
        assert_eq!(listed.len(), 2);

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn saved_migrated_openvpn_profile_has_no_plaintext_private_or_tls_keys_on_disk() {
        let (store, root) = temp_store();
        let mut profile = VpnProfile::new_manual(
            "Corp mTLS".into(),
            OpenVpnConfig {
                remote_host: "vpn.corp.local".into(),
                auth_mode: AuthMode::Certificate,
                ca_cert_pem: Some("CA-PEM".into()),
                client_cert_pem: Some("CERT-PEM".into()),
                client_key_pem: Some("SUPER-SECRET-PRIVATE-KEY".into()),
                tls_key_mode: crate::protocol::TlsKeyMode::TlsCrypt,
                tls_key_pem: Some("SUPER-SECRET-TLS-KEY".into()),
                ..Default::default()
            },
        );

        let extracted = crate::ovpn::extract_profile_openvpn_secrets(&mut profile);
        assert_eq!(
            extracted
                .get(crate::SECRET_KEY_OVPN_CLIENT_KEY)
                .map(String::as_str),
            Some("SUPER-SECRET-PRIVATE-KEY")
        );
        assert_eq!(
            extracted
                .get(crate::SECRET_KEY_OVPN_TLS_KEY)
                .map(String::as_str),
            Some("SUPER-SECRET-TLS-KEY")
        );
        assert!(crate::validate_profile(&profile).is_ok());

        store.save_profile(&profile).unwrap();
        let dir = store.profile_dir(profile.id);
        let json = fs::read_to_string(dir.join("profile.json")).unwrap();
        let ovpn = fs::read_to_string(dir.join("config.ovpn")).unwrap();

        assert!(!json.contains("SUPER-SECRET-PRIVATE-KEY"));
        assert!(!json.contains("SUPER-SECRET-TLS-KEY"));
        assert!(!ovpn.contains("SUPER-SECRET-PRIVATE-KEY"));
        assert!(!ovpn.contains("SUPER-SECRET-TLS-KEY"));
        assert!(ovpn.contains("# [cat-vpn:keyring:key]"));
        assert!(ovpn.contains("# [cat-vpn:keyring:tls-crypt]"));

        let _ = fs::remove_dir_all(root);
    }
}
