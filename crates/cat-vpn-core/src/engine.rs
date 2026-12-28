use crate::protocol::VpnProtocol;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DistroKind {
    Debian,
    Fedora,
    Arch,
    #[default]
    Unknown,
}

impl DistroKind {
    pub fn display_name(self) -> &'static str {
        match self {
            Self::Debian => "Debian / Ubuntu",
            Self::Fedora => "Fedora / RPM",
            Self::Arch => "Arch Linux",
            Self::Unknown => "Linux",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PackageSource {
    SystemPackages {
        apt: Vec<String>,
        dnf: Vec<String>,
        pacman: Vec<String>,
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

impl PackageSource {
    pub fn packages_for_distro(&self, distro: DistroKind) -> Vec<String> {
        match self {
            Self::SystemPackages {
                apt, dnf, pacman, ..
            } => match distro {
                DistroKind::Debian => apt.clone(),
                DistroKind::Fedora => dnf.clone(),
                DistroKind::Arch => pacman.clone(),
                DistroKind::Unknown => Vec::new(),
            },
            Self::PinnedDeb { .. } => Vec::new(),
        }
    }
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

/// Returns all built-in VPN engine manifests supported by Cat VPN.
pub fn builtin_engines() -> Vec<EngineManifest> {
    VpnProtocol::all_supported()
        .iter()
        .copied()
        .map(engine_manifest)
        .collect()
}

fn engine_manifest(protocol: VpnProtocol) -> EngineManifest {
    match protocol {
        VpnProtocol::OpenVpn => EngineManifest {
            id: protocol.id().into(),
            display_name: protocol.display_name().into(),
            description: "OpenVPN 2.6+ engine supporting WEB_AUTH/SAML, OTP, mTLS, and User/Pass."
                .into(),
            implemented: protocol.capabilities().implemented,
            binaries: vec!["/usr/sbin/openvpn".into(), "/usr/bin/openvpn".into()],
            source: PackageSource::SystemPackages {
                apt: vec!["openvpn".into()],
                dnf: vec!["openvpn".into()],
                pacman: vec!["openvpn".into()],
                version_constraint: Some(">= 2.6".into()),
            },
        },
        VpnProtocol::WireGuard => EngineManifest {
            id: protocol.id().into(),
            display_name: protocol.display_name().into(),
            description:
                "WireGuard kernel VPN engine with built-in routing, DNS, and handshake monitoring."
                    .into(),
            implemented: protocol.capabilities().implemented,
            binaries: vec!["/usr/bin/wg".into(), "/usr/sbin/wg".into()],
            source: PackageSource::SystemPackages {
                apt: vec!["wireguard-tools".into(), "iproute2".into()],
                dnf: vec!["wireguard-tools".into(), "iproute".into()],
                pacman: vec!["wireguard-tools".into(), "iproute2".into()],
                version_constraint: None,
            },
        },
        VpnProtocol::IkeV2 => EngineManifest {
            id: protocol.id().into(),
            display_name: protocol.display_name().into(),
            description:
                "strongSwan IKEv2/IPsec engine using VICI and Linux XFRM interfaces (EAP-MSCHAPv2, PSK, Certificate, EAP-TLS)."
                    .into(),
            implemented: protocol.capabilities().implemented,
            binaries: vec![
                "/usr/sbin/charon-systemd".into(),
                "/usr/bin/charon-systemd".into(),
                "/usr/sbin/swanctl".into(),
                "/usr/bin/swanctl".into(),
            ],
            source: PackageSource::SystemPackages {
                apt: vec![
                    "charon-systemd".into(),
                    "strongswan-swanctl".into(),
                    "libcharon-extauth-plugins".into(),
                    "libcharon-extra-plugins".into(),
                    "libstrongswan-extra-plugins".into(),
                ],
                dnf: vec!["strongswan".into()],
                pacman: vec!["strongswan".into()],
                version_constraint: None,
            },
        },
    }
}

pub fn find_engine(id: &str) -> Option<EngineManifest> {
    VpnProtocol::from_id(id).map(engine_manifest)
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
        assert!(wg.implemented);
        assert_eq!(
            wg.source.packages_for_distro(DistroKind::Debian),
            vec!["wireguard-tools", "iproute2"]
        );
        assert_eq!(
            wg.source.packages_for_distro(DistroKind::Fedora),
            vec!["wireguard-tools", "iproute"]
        );
        assert_eq!(
            wg.source.packages_for_distro(DistroKind::Arch),
            vec!["wireguard-tools", "iproute2"]
        );
        let ikev2 = list.iter().find(|e| e.id == "ikev2").unwrap();
        assert!(ikev2.implemented);
        assert_eq!(
            ikev2.source.packages_for_distro(DistroKind::Debian),
            vec![
                "charon-systemd",
                "strongswan-swanctl",
                "libcharon-extauth-plugins",
                "libcharon-extra-plugins",
                "libstrongswan-extra-plugins"
            ]
        );
        assert_eq!(
            ikev2.source.packages_for_distro(DistroKind::Fedora),
            vec!["strongswan"]
        );
        assert_eq!(
            ikev2.source.packages_for_distro(DistroKind::Arch),
            vec!["strongswan"]
        );
        assert!(find_engine("openvpn").is_some());
        assert!(find_engine("ikev2").is_some());
        assert!(find_engine("unknown").is_none());
    }
}
