use cat_vpn_core::{
    builtin_engines, find_engine, EngineInstallState, EngineProgressEvent, EngineStatusInfo,
    PackageSource,
};
use std::path::Path;
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;

pub async fn detect_all_engines() -> Vec<EngineStatusInfo> {
    let mut results = Vec::new();
    for manifest in builtin_engines() {
        let state = detect_engine_state(&manifest).await;
        results.push(EngineStatusInfo { manifest, state });
    }
    results
}

async fn detect_engine_state(manifest: &cat_vpn_core::EngineManifest) -> EngineInstallState {
    let binary_path = manifest
        .binaries
        .iter()
        .find(|p| Path::new(p).exists())
        .cloned();

    match &manifest.source {
        PackageSource::Apt { packages, .. } => {
            if let Some(pkg) = packages.first() {
                let output = Command::new("dpkg-query")
                    .arg("-W")
                    .arg("-f=${Status}\\t${Version}\\n")
                    .arg(pkg)
                    .output()
                    .await;
                if let Ok(out) = output {
                    let text = String::from_utf8_lossy(&out.stdout);
                    if let Some((status, version)) = text.trim().split_once('\t') {
                        if status.contains("install ok installed") {
                            return match binary_path {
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
                            };
                        }
                        if !status.is_empty() && !status.contains("not-installed") {
                            return EngineInstallState::Broken {
                                reason: format!("Package '{pkg}' state: {status}"),
                            };
                        }
                    }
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

pub async fn execute_engine_action(
    engine_id: &str,
    action: &str,
    tx: mpsc::UnboundedSender<EngineProgressEvent>,
) -> Result<(), String> {
    let manifest =
        find_engine(engine_id).ok_or_else(|| format!("Unknown VPN engine '{engine_id}'"))?;

    let packages = match &manifest.source {
        PackageSource::Apt { packages, .. } => packages.clone(),
        PackageSource::PinnedDeb { .. } => {
            return Err("Pinned .deb download source is not yet configured for this engine".into());
        }
    };

    let ok = match action {
        "install" => {
            emit_progress(
                &tx,
                engine_id,
                action,
                "Updating APT package index...",
                false,
                true,
            );
            let mut step_ok = run_cmd_stream("apt-get", &["update"], engine_id, action, &tx).await;
            if step_ok {
                let mut args = vec!["install", "-y", "--no-install-recommends"];
                for p in &packages {
                    args.push(p.as_str());
                }
                emit_progress(
                    &tx,
                    engine_id,
                    action,
                    &format!("Installing {}...", packages.join(", ")),
                    false,
                    true,
                );
                step_ok = run_cmd_stream("apt-get", &args, engine_id, action, &tx).await;
            }
            step_ok
        }
        "repair" => {
            emit_progress(
                &tx,
                engine_id,
                action,
                "Configuring pending packages...",
                false,
                true,
            );
            let mut step_ok =
                run_cmd_stream("dpkg", &["--configure", "-a"], engine_id, action, &tx).await;
            if step_ok {
                step_ok =
                    run_cmd_stream("apt-get", &["install", "-f", "-y"], engine_id, action, &tx)
                        .await;
            }
            if step_ok {
                let mut args = vec!["install", "--reinstall", "-y"];
                for p in &packages {
                    args.push(p.as_str());
                }
                emit_progress(
                    &tx,
                    engine_id,
                    action,
                    &format!("Reinstalling {}...", packages.join(", ")),
                    false,
                    true,
                );
                step_ok = run_cmd_stream("apt-get", &args, engine_id, action, &tx).await;
            }
            step_ok
        }
        "uninstall" => {
            let mut args = vec!["purge", "-y"];
            for p in &packages {
                args.push(p.as_str());
            }
            emit_progress(
                &tx,
                engine_id,
                action,
                &format!(
                    "Removing {} and configuration files...",
                    packages.join(", ")
                ),
                false,
                true,
            );
            let step_ok = run_cmd_stream("apt-get", &args, engine_id, action, &tx).await;
            if step_ok {
                emit_progress(
                    &tx,
                    engine_id,
                    action,
                    "Cleaning up unused dependencies...",
                    false,
                    true,
                );
                let _ =
                    run_cmd_stream("apt-get", &["autoremove", "-y"], engine_id, action, &tx).await;
                let _ = std::fs::remove_dir_all("/run/cat-vpn");
            }
            step_ok
        }
        _ => return Err(format!("Unsupported engine action '{action}'")),
    };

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
