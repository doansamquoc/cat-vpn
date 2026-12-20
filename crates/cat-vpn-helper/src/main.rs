mod backend;
mod dbus_service;
mod dns_manager;
mod package_manager;
mod polkit;
mod session_manager;
mod system_monitor;

use crate::backend::openvpn::OpenVpnBackend;
use crate::backend::wireguard::WireGuardBackend;
use crate::backend::{BackendRegistry, DynVpnBackend};
use crate::dbus_service::{now_epoch, DbusEventSink, HelperService};
use crate::dns_manager::DnsManager;
use crate::session_manager::SessionManager;
use cat_vpn_core::{DBUS_BUS_NAME, DBUS_OBJECT_PATH};
use std::sync::atomic::{AtomicU64, Ordering};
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

    let dns = Arc::new(DnsManager::new());
    let mut registry = BackendRegistry::new();
    registry.register(Arc::new(OpenVpnBackend::new()) as Arc<dyn DynVpnBackend>);
    registry.register(Arc::new(WireGuardBackend::new()) as Arc<dyn DynVpnBackend>);

    let activity = Arc::new(AtomicU64::new(now_epoch()));
    let session_manager = SessionManager::new(Arc::new(registry), dns, Arc::clone(&activity));
    session_manager.recover_orphans_on_startup().await;

    let status_arc = session_manager.status_arc();
    let service = HelperService::new(Arc::clone(&session_manager), Arc::clone(&activity));

    let conn = zbus::ConnectionBuilder::system()?
        .name(DBUS_BUS_NAME)?
        .serve_at(DBUS_OBJECT_PATH, service)?
        .build()
        .await?;

    session_manager
        .set_event_sink(DbusEventSink::new(conn.clone()))
        .await;
    system_monitor::start_system_monitor(conn.clone(), Arc::clone(&session_manager));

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

    if let Err(e) = session_manager.disconnect().await {
        error!("Error stopping VPN session on exit: {e}");
    }
    drop(conn);
    Ok(())
}
