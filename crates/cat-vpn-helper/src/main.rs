mod backend;
mod dbus_service;
mod package_manager;
mod polkit;

use crate::backend::openvpn::OpenVpnBackend;
use crate::backend::VpnBackend;
use crate::dbus_service::{now_epoch, HelperService};
use cat_vpn_core::{DBUS_BUS_NAME, DBUS_OBJECT_PATH};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tracing::{error, info};

const IDLE_EXIT_SECS: u64 = 60;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "cat_vpn_helper=info".into()),
        )
        .init();

    let backend = Arc::new(OpenVpnBackend::new());
    let service = HelperService::new(Arc::clone(&backend));
    let activity = service.last_activity_epoch();
    let status_arc = service.status_arc();

    let conn = zbus::ConnectionBuilder::system()?
        .name(DBUS_BUS_NAME)?
        .serve_at(DBUS_OBJECT_PATH, service)?
        .build()
        .await?;

    info!("cat-vpn-helper listening on system D-Bus ({DBUS_BUS_NAME})");

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let mut idle_tick = tokio::time::interval(Duration::from_secs(15));

    loop {
        tokio::select! {
            _ = sigterm.recv() => {
                info!("Received SIGTERM, shutting down");
                break;
            }
            _ = sigint.recv() => {
                info!("Received SIGINT, shutting down");
                break;
            }
            _ = idle_tick.tick() => {
                let is_active = status_arc.lock().await.state.is_active();
                if !is_active {
                    let elapsed = now_epoch().saturating_sub(activity.load(Ordering::Relaxed));
                    if elapsed >= IDLE_EXIT_SECS {
                        info!("Idle timeout reached ({elapsed}s), exiting cleanly");
                        break;
                    }
                }
            }
        }
    }

    if let Err(e) = backend.stop().await {
        error!("Error stopping VPN backend on exit: {e}");
    }
    drop(conn);
    Ok(())
}
