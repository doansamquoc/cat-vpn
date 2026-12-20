use crate::session_manager::SessionManager;
use std::sync::Arc;
use std::time::Duration;
use tracing::{debug, info};
use zbus::Connection;

const DEBOUNCE_DELAY: Duration = Duration::from_millis(1500);

/// Spawns event-driven D-Bus listeners for sleep/resume (`systemd-logind`)
/// and network transitions (`NetworkManager`). Gracefully exits if unavailable.
pub fn start_system_monitor(conn: Connection, session_manager: Arc<SessionManager>) {
    let conn_sleep = conn.clone();
    let sm_sleep = Arc::clone(&session_manager);
    tokio::spawn(async move {
        watch_sleep_resume(conn_sleep, sm_sleep).await;
    });

    tokio::spawn(async move {
        watch_network_changes(conn, session_manager).await;
    });
}

async fn watch_sleep_resume(conn: Connection, sm: Arc<SessionManager>) {
    let Ok(proxy) = zbus::Proxy::new(
        &conn,
        "org.freedesktop.login1",
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
    )
    .await
    else {
        info!("systemd-logind unavailable; sleep/resume monitor disabled");
        return;
    };

    let Ok(mut stream) = proxy.receive_signal("PrepareForSleep").await else {
        info!("Could not subscribe to PrepareForSleep; sleep/resume monitor disabled");
        return;
    };

    debug!("Listening for systemd-logind PrepareForSleep signals");
    while let Some(msg) = next_item(&mut stream).await {
        if let Ok(going_to_sleep) = msg.body().deserialize::<bool>() {
            if !going_to_sleep {
                tokio::time::sleep(DEBOUNCE_DELAY).await;
                sm.on_system_resume().await;
            }
        }
    }
}

async fn watch_network_changes(conn: Connection, sm: Arc<SessionManager>) {
    let Ok(proxy) = zbus::Proxy::new(
        &conn,
        "org.freedesktop.NetworkManager",
        "/org/freedesktop/NetworkManager",
        "org.freedesktop.DBus.Properties",
    )
    .await
    else {
        info!("NetworkManager unavailable; network change monitor disabled");
        return;
    };

    let Ok(mut stream) = proxy.receive_signal("PropertiesChanged").await else {
        info!("Could not subscribe to NetworkManager PropertiesChanged");
        return;
    };

    debug!("Listening for NetworkManager property changes");
    while let Some(msg) = next_item(&mut stream).await {
        let Ok((iface, changed, _invalidated)) = msg.body().deserialize::<(
            String,
            std::collections::HashMap<String, zbus::zvariant::OwnedValue>,
            Vec<String>,
        )>() else {
            continue;
        };
        if iface == "org.freedesktop.NetworkManager"
            && (changed.contains_key("PrimaryConnection")
                || changed.contains_key("Connectivity")
                || changed.contains_key("State"))
        {
            tokio::time::sleep(DEBOUNCE_DELAY).await;
            sm.on_network_change().await;
        }
    }
}

async fn next_item<S>(stream: &mut S) -> Option<S::Item>
where
    S: zbus::export::futures_core::Stream + Unpin,
{
    struct Next<'a, S: ?Sized>(&'a mut S);
    impl<S: zbus::export::futures_core::Stream + Unpin + ?Sized> std::future::Future for Next<'_, S> {
        type Output = Option<S::Item>;
        fn poll(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Self::Output> {
            std::pin::Pin::new(&mut *self.0).poll_next(cx)
        }
    }
    Next(stream).await
}
