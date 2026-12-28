use cat_vpn_core::{
    builtin_engines, find_engine, DistroKind, EngineInstallState, EngineManifest,
    EngineProgressEvent, EngineStatusInfo, PackageSource,
};
use std::fs;
use std::path::Path;
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;

pub fn detect_distro() -> DistroKind {
    if let Ok(content) = fs::read_to_string("/etc/os-release") {
        let parsed = parse_os_release(&content);
        if parsed != DistroKind::Unknown {
            return parsed;
        }
    }
    if command_exists("apt-get") && command_exists("dpkg-query") {
        DistroKind::Debian
    } else if command_exists("dnf5") || command_exists("dnf") {
        DistroKind::Fedora
    } else if command_exists("pacman") {
        DistroKind::Arch
    } else {
        DistroKind::Unknown
    }
}

pub fn parse_os_release(content: &str) -> DistroKind {
    let mut id = String::new();
    let mut id_like = String::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(v) = trimmed.strip_prefix("ID=") {
            id = v.trim_matches('"').trim_matches('\'').to_ascii_lowercase();
        } else if let Some(v) = trimmed.strip_prefix("ID_LIKE=") {
            id_like = v.trim_matches('"').trim_matches('\'').to_ascii_lowercase();
        }
    }
    let combined = format!("{id} {id_like}");
    if id == "arch"
        || id == "endeavouros"
        || id == "manjaro"
        || id == "cachyos"
        || id == "garuda"
        || combined.contains("arch")
    {
        DistroKind::Arch
    } else if id == "fedora"
        || id == "rhel"
        || id == "rocky"
        || id == "almalinux"
        || id == "nobara"
        || combined.contains("fedora")
        || combined.contains("rhel")
    {
        DistroKind::Fedora
    } else if id == "ubuntu"
        || id == "debian"
        || id == "linuxmint"
        || id == "pop"
        || combined.contains("debian")
        || combined.contains("ubuntu")
    {
        DistroKind::Debian
    } else {
        DistroKind::Unknown
    }
}

pub async fn detect_all_engines() -> Vec<EngineStatusInfo> {
    let distro = detect_distro();
    let mut results = Vec::new();
    for manifest in builtin_engines() {
        let state = detect_engine_state(&manifest, distro).await;
        results.push(EngineStatusInfo { manifest, state });
    }
    results
}

async fn detect_engine_state(manifest: &EngineManifest, distro: DistroKind) -> EngineInstallState {
    let binary_path = manifest
        .binaries
        .iter()
        .find(|p| Path::new(p).exists())
        .cloned();

    match &manifest.source {
        PackageSource::SystemPackages { .. } => {
            let pkgs = manifest.source.packages_for_distro(distro);
            if let Some(pkg) = pkgs.first() {
                match distro {
                    DistroKind::Debian => {
                        let primary = detect_dpkg_state(pkg, binary_path.clone()).await;
                        let mut missing_companions = Vec::new();
                        if matches!(primary, Some(EngineInstallState::Installed { .. }))
                            && pkgs.len() > 1
                        {
                            for comp in &pkgs[1..] {
                                if !is_dpkg_installed(comp).await {
                                    missing_companions.push(comp.clone());
                                }
                            }
                        }
                        if let Some(state) =
                            resolve_debian_package_state(primary, &missing_companions)
                        {
                            return state;
                        }
                        if manifest.id == "ikev2"
                            && detect_dpkg_state("strongswan-starter", binary_path.clone())
                                .await
                                .is_some()
                        {
                            return EngineInstallState::Broken {
                                reason: "Legacy strongswan-starter is installed; install charon-systemd + strongswan-swanctl for VICI support".into(),
                            };
                        }
                    }
                    DistroKind::Fedora => {
                        if let Some(state) = detect_rpm_state(pkg, binary_path.clone()).await {
                            return state;
                        }
                    }
                    DistroKind::Arch => {
                        if let Some(state) = detect_pacman_state(pkg, binary_path.clone()).await {
                            return state;
                        }
                    }
                    DistroKind::Unknown => {}
                }
            }
            match binary_path {
                Some(bin) => EngineInstallState::Installed {
                    version: "system".into(),
                    binary_path: bin,
                },
                None => EngineInstallState::NotInstalled,
            }
        }
        PackageSource::PinnedDeb { .. } => match binary_path {
            Some(bin) => EngineInstallState::Installed {
                version: "pinned".into(),
                binary_path: bin,
            },
            None => EngineInstallState::NotInstalled,
        },
    }
}

fn resolve_debian_package_state(
    primary: Option<EngineInstallState>,
    missing_companions: &[String],
) -> Option<EngineInstallState> {
    match primary {
        Some(EngineInstallState::Installed { .. }) if !missing_companions.is_empty() => {
            Some(EngineInstallState::Broken {
                reason: format!(
                    "Missing required package(s): {}",
                    missing_companions.join(", ")
                ),
            })
        }
        other => other,
    }
}

async fn is_dpkg_installed(pkg: &str) -> bool {
    let Ok(out) = Command::new("dpkg-query")
        .arg("-W")
        .arg("-f=${Status}\n")
        .arg(pkg)
        .output()
        .await
    else {
        return false;
    };
    out.status.success() && String::from_utf8_lossy(&out.stdout).contains("install ok installed")
}

async fn detect_dpkg_state(pkg: &str, binary_path: Option<String>) -> Option<EngineInstallState> {
    let out = Command::new("dpkg-query")
        .arg("-W")
        .arg("-f=${Status}\\t${Version}\\n")
        .arg(pkg)
        .output()
        .await
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let (status, version) = text.trim().split_once('\t')?;
    if status.contains("install ok installed") {
        Some(match binary_path {
            Some(bin) => EngineInstallState::Installed {
                version: version.trim().to_string(),
                binary_path: bin,
            },
            None => EngineInstallState::Broken {
                reason: format!(
                    "Package '{pkg}' is installed ({}) but binary is missing",
                    version.trim()
                ),
            },
        })
    } else if !status.is_empty() && !status.contains("not-installed") {
        Some(EngineInstallState::Broken {
            reason: format!("Package '{pkg}' state: {status}"),
        })
    } else {
        None
    }
}

async fn detect_rpm_state(pkg: &str, binary_path: Option<String>) -> Option<EngineInstallState> {
    let out = Command::new("rpm")
        .args(["-q", "--qf", "%{VERSION}-%{RELEASE}\n", pkg])
        .output()
        .await
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let version = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Some(match binary_path {
        Some(bin) => EngineInstallState::Installed {
            version,
            binary_path: bin,
        },
        None => EngineInstallState::Broken {
            reason: format!("Package '{pkg}' is installed ({version}) but binary is missing"),
        },
    })
}

async fn detect_pacman_state(pkg: &str, binary_path: Option<String>) -> Option<EngineInstallState> {
    let out = Command::new("pacman")
        .args(["-Q", pkg])
        .output()
        .await
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let line = String::from_utf8_lossy(&out.stdout);
    let version = line
        .split_whitespace()
        .nth(1)
        .unwrap_or("installed")
        .to_string();
    Some(match binary_path {
        Some(bin) => EngineInstallState::Installed {
            version,
            binary_path: bin,
        },
        None => EngineInstallState::Broken {
            reason: format!("Package '{pkg}' is installed ({version}) but binary is missing"),
        },
    })
}

pub async fn execute_engine_action(
    engine_id: &str,
    action: &str,
    tx: mpsc::UnboundedSender<EngineProgressEvent>,
) -> Result<(), String> {
    let manifest =
        find_engine(engine_id).ok_or_else(|| format!("Unknown VPN engine '{engine_id}'"))?;
    let distro = detect_distro();

    let packages = match &manifest.source {
        PackageSource::SystemPackages { .. } => {
            let pkgs = manifest.source.packages_for_distro(distro);
            if pkgs.is_empty() {
                return Err(format!(
                    "Unsupported package manager on {}. Please install '{}' manually.",
                    distro.display_name(),
                    manifest.display_name
                ));
            }
            pkgs
        }
        PackageSource::PinnedDeb { .. } => {
            return Err("Pinned .deb download source is not yet configured for this engine".into());
        }
    };

    let ok = match distro {
        DistroKind::Debian => run_apt_action(engine_id, action, &packages, &tx).await?,
        DistroKind::Fedora => run_dnf_action(engine_id, action, &packages, &tx).await?,
        DistroKind::Arch => run_pacman_action(engine_id, action, &packages, &tx).await?,
        DistroKind::Unknown => {
            return Err("No supported package manager (apt/dnf/pacman) detected.".into());
        }
    };

    if ok && engine_id == "ikev2" && matches!(action, "install" | "repair") {
        restart_charon_if_active(engine_id, action, &tx).await;
    }

    let final_msg = if ok {
        format!(
            "Engine '{}' {} completed successfully.",
            manifest.display_name, action
        )
    } else {
        format!("Engine '{}' {} failed.", manifest.display_name, action)
    };
    emit_progress(&tx, engine_id, action, &final_msg, true, ok);

    if ok {
        Ok(())
    } else {
        Err(final_msg)
    }
}

async fn run_apt_action(
    engine_id: &str,
    action: &str,
    packages: &[String],
    tx: &mpsc::UnboundedSender<EngineProgressEvent>,
) -> Result<bool, String> {
    let pkg_refs: Vec<&str> = packages.iter().map(String::as_str).collect();
    match action {
        "install" => {
            emit_progress(
                tx,
                engine_id,
                action,
                "Updating APT package index...",
                false,
                true,
            );
            let mut step_ok = run_cmd_stream("apt-get", &["update"], engine_id, action, tx).await;
            if step_ok {
                let mut args = vec!["install", "-y", "--no-install-recommends"];
                args.extend_from_slice(&pkg_refs);
                emit_progress(
                    tx,
                    engine_id,
                    action,
                    &format!("Installing {}...", packages.join(", ")),
                    false,
                    true,
                );
                step_ok = run_cmd_stream("apt-get", &args, engine_id, action, tx).await;
            }
            Ok(step_ok)
        }
        "repair" => {
            emit_progress(
                tx,
                engine_id,
                action,
                "Updating APT package index...",
                false,
                true,
            );
            let _ = run_cmd_stream("apt-get", &["update"], engine_id, action, tx).await;
            emit_progress(
                tx,
                engine_id,
                action,
                "Configuring pending packages...",
                false,
                true,
            );
            let mut step_ok =
                run_cmd_stream("dpkg", &["--configure", "-a"], engine_id, action, tx).await;
            if step_ok {
                step_ok =
                    run_cmd_stream("apt-get", &["install", "-f", "-y"], engine_id, action, tx)
                        .await;
            }
            if step_ok {
                let mut args = vec!["install", "--reinstall", "-y"];
                args.extend_from_slice(&pkg_refs);
                emit_progress(
                    tx,
                    engine_id,
                    action,
                    &format!("Reinstalling {}...", packages.join(", ")),
                    false,
                    true,
                );
                step_ok = run_cmd_stream("apt-get", &args, engine_id, action, tx).await;
            }
            Ok(step_ok)
        }
        "uninstall" => {
            let uninstall_pkgs: Vec<&str> = pkg_refs
                .into_iter()
                .filter(|p| !matches!(*p, "iproute2" | "iproute"))
                .collect();
            let mut args = vec!["purge", "-y"];
            args.extend_from_slice(&uninstall_pkgs);
            emit_progress(
                tx,
                engine_id,
                action,
                &format!(
                    "Removing {} and configuration files...",
                    uninstall_pkgs.join(", ")
                ),
                false,
                true,
            );
            let step_ok = run_cmd_stream("apt-get", &args, engine_id, action, tx).await;
            if step_ok {
                emit_progress(
                    tx,
                    engine_id,
                    action,
                    "Cleaning up unused dependencies...",
                    false,
                    true,
                );
                let _ =
                    run_cmd_stream("apt-get", &["autoremove", "-y"], engine_id, action, tx).await;
            }
            Ok(step_ok)
        }
        _ => Err(format!("Unsupported engine action '{action}'")),
    }
}

async fn run_dnf_action(
    engine_id: &str,
    action: &str,
    packages: &[String],
    tx: &mpsc::UnboundedSender<EngineProgressEvent>,
) -> Result<bool, String> {
    let bin = if command_exists("dnf5") {
        "dnf5"
    } else {
        "dnf"
    };
    let pkg_refs: Vec<&str> = packages
        .iter()
        .map(String::as_str)
        .filter(|p| action != "uninstall" || !matches!(*p, "iproute2" | "iproute"))
        .collect();
    let (verb, msg) = match action {
        "install" => ("install", "Installing"),
        "repair" => ("reinstall", "Reinstalling"),
        "uninstall" => ("remove", "Removing"),
        _ => return Err(format!("Unsupported engine action '{action}'")),
    };
    let mut args = vec![verb, "-y"];
    args.extend_from_slice(&pkg_refs);
    emit_progress(
        tx,
        engine_id,
        action,
        &format!("{msg} {} via {bin}...", packages.join(", ")),
        false,
        true,
    );
    Ok(run_cmd_stream(bin, &args, engine_id, action, tx).await)
}

async fn run_pacman_action(
    engine_id: &str,
    action: &str,
    packages: &[String],
    tx: &mpsc::UnboundedSender<EngineProgressEvent>,
) -> Result<bool, String> {
    let pkg_refs: Vec<&str> = packages
        .iter()
        .map(String::as_str)
        .filter(|p| action != "uninstall" || !matches!(*p, "iproute2" | "iproute"))
        .collect();
    // Avoid `pacman -Sy` alone on Arch to prevent partial-upgrade breakage.
    let mut args: Vec<&str> = match action {
        "install" => vec!["-S", "--needed", "--noconfirm"],
        "repair" => vec!["-S", "--noconfirm"],
        "uninstall" => vec!["-Rs", "--noconfirm"],
        _ => return Err(format!("Unsupported engine action '{action}'")),
    };
    args.extend_from_slice(&pkg_refs);
    emit_progress(
        tx,
        engine_id,
        action,
        &format!("Running pacman {} for {}...", action, packages.join(", ")),
        false,
        true,
    );
    let ok = run_cmd_stream("pacman", &args, engine_id, action, tx).await;
    if !ok && (action == "install" || action == "repair") {
        emit_progress(
            tx,
            engine_id,
            action,
            "Hint: If databases are out of date or packages 404, run `sudo pacman -Syu` in a terminal first.",
            false,
            false,
        );
    }
    Ok(ok)
}

async fn restart_charon_if_active(
    engine_id: &str,
    action: &str,
    tx: &mpsc::UnboundedSender<EngineProgressEvent>,
) {
    const UNITS: &[&str] = &[
        "strongswan.service",
        "strongswan-swanctl.service",
        "charon-systemd.service",
    ];
    for unit in UNITS {
        let active = Command::new("systemctl")
            .args(["is-active", "--quiet", unit])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .is_ok_and(|s| s.success());
        if active {
            emit_progress(
                tx,
                engine_id,
                action,
                &format!("Restarting {unit} to load updated strongSwan plugins..."),
                false,
                true,
            );
            let _ = run_cmd_stream("systemctl", &["restart", unit], engine_id, action, tx).await;
            break;
        }
    }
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

async fn run_cmd_stream(
    bin: &str,
    args: &[&str],
    engine_id: &str,
    action: &str,
    tx: &mpsc::UnboundedSender<EngineProgressEvent>,
) -> bool {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .env("DEBIAN_FRONTEND", "noninteractive")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            emit_progress(
                tx,
                engine_id,
                action,
                &format!("Failed to execute {bin}: {e}"),
                false,
                false,
            );
            return false;
        }
    };

    let stdout_task = child.stdout.take().map(|out| {
        let tx_c = tx.clone();
        let eid = engine_id.to_string();
        let act = action.to_string();
        tokio::spawn(async move {
            let mut lines = BufReader::new(out).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if !line.trim().is_empty() {
                    emit_progress(&tx_c, &eid, &act, line.trim(), false, true);
                }
            }
        })
    });

    let stderr_task = child.stderr.take().map(|err| {
        let tx_c = tx.clone();
        let eid = engine_id.to_string();
        let act = action.to_string();
        tokio::spawn(async move {
            let mut lines = BufReader::new(err).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if !line.trim().is_empty() {
                    emit_progress(&tx_c, &eid, &act, line.trim(), false, true);
                }
            }
        })
    });

    let status = child.wait().await;
    if let Some(h) = stdout_task {
        let _ = h.await;
    }
    if let Some(h) = stderr_task {
        let _ = h.await;
    }

    matches!(status, Ok(s) if s.success())
}

fn emit_progress(
    tx: &mpsc::UnboundedSender<EngineProgressEvent>,
    engine_id: &str,
    action: &str,
    line: &str,
    done: bool,
    ok: bool,
) {
    let _ = tx.send(EngineProgressEvent {
        engine_id: engine_id.to_string(),
        action: action.to_string(),
        line: line.to_string(),
        done,
        ok,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_os_release_for_supported_distros() {
        assert_eq!(
            parse_os_release("ID=ubuntu\nID_LIKE=debian\n"),
            DistroKind::Debian
        );
        assert_eq!(parse_os_release("ID=debian\n"), DistroKind::Debian);
        assert_eq!(parse_os_release("ID=fedora\n"), DistroKind::Fedora);
        assert_eq!(
            parse_os_release("ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n"),
            DistroKind::Fedora
        );
        assert_eq!(parse_os_release("ID=arch\n"), DistroKind::Arch);
        assert_eq!(
            parse_os_release("ID=endeavouros\nID_LIKE=arch\n"),
            DistroKind::Arch
        );
        assert_eq!(
            parse_os_release("ID=cachyos\nID_LIKE=arch\n"),
            DistroKind::Arch
        );
        assert_eq!(parse_os_release("ID=alpine\n"), DistroKind::Unknown);
    }

    #[test]
    fn reports_broken_when_debian_companion_packages_are_missing() {
        let installed = Some(EngineInstallState::Installed {
            version: "6.0.1-6".into(),
            binary_path: "/usr/sbin/charon-systemd".into(),
        });
        assert_eq!(
            resolve_debian_package_state(installed.clone(), &[]),
            installed
        );
        assert_eq!(
            resolve_debian_package_state(installed, &["libcharon-extauth-plugins".into()]),
            Some(EngineInstallState::Broken {
                reason: "Missing required package(s): libcharon-extauth-plugins".into(),
            })
        );
        assert_eq!(
            resolve_debian_package_state(None, &["libcharon-extauth-plugins".into()]),
            None
        );
    }
}
