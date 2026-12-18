use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PackageSource {
    Apt {
        packages: Vec<String>,
        #[serde(default)]
        version_constraint: Option<String>,
    },
    PinnedDeb {
        url: String,
        sha256: String,
        #[serde(default)]
        apt_deps: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineManifest {
    pub id: String,
    pub display_name: String,
    pub description: String,
    pub implemented: bool,
    pub binaries: Vec<String>,
    pub source: PackageSource,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum EngineInstallState {
    Installed {
        version: String,
        binary_path: String,
    },
    NotInstalled,
    Broken {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineStatusInfo {
    pub manifest: EngineManifest,
    pub state: EngineInstallState,
}

/// Returns all built-in VPN engine manifests supported/planned by Cat VPN.
pub fn builtin_engines() -> Vec<EngineManifest> {
    vec![
        EngineManifest {
            id: "openvpn".into(),
            display_name: "OpenVPN".into(),
            description: "OpenVPN 2.6+ engine supporting WEB_AUTH/SAML, OTP, mTLS, and User/Pass."
                .into(),
            implemented: true,
            binaries: vec![
                "/usr/sbin/openvpn".into(),
                "/usr/bin/openvpn".into(),
            ],
            source: PackageSource::Apt {
                packages: vec!["openvpn".into()],
                version_constraint: Some(">= 2.6".into()),
            },
        },
        EngineManifest {
            id: "wireguard".into(),
            display_name: "WireGuard".into(),
            description: "WireGuard kernel VPN tools (backend integration coming in next release)."
                .into(),
            implemented: false,
            binaries: vec![
                "/usr/bin/wg-quick".into(),
                "/usr/sbin/wg-quick".into(),
            ],
            source: PackageSource::Apt {
                packages: vec!["wireguard-tools".into()],
                version_constraint: None,
            },
        },
    ]
}

pub fn find_engine(id: &str) -> Option<EngineManifest> {
    builtin_engines().into_iter().find(|e| e.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_engines_contains_openvpn_and_wireguard() {
        let list = builtin_engines();
        let ovpn = list.iter().find(|e| e.id == "openvpn").unwrap();
        assert!(ovpn.implemented);
        assert!(ovpn.binaries.iter().any(|b| b.ends_with("openvpn")));

        let wg = list.iter().find(|e| e.id == "wireguard").unwrap();
        assert!(!wg.implemented);
        assert!(find_engine("openvpn").is_some());
        assert!(find_engine("unknown").is_none());
    }
}
