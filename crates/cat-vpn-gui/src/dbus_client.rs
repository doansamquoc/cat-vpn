use cat_vpn_core::{
    AuthPromptRequest, EngineProgressEvent, EngineStatusInfo, LogEntry, StatusSnapshot,
    DBUS_BUS_NAME, DBUS_INTERFACE, DBUS_OBJECT_PATH,
};
use futures_util_stream::StreamExtCompat;
use tracing::{error, warn};
use zbus::Connection;

#[derive(Debug, Clone)]
pub enum HelperEvent {
    StatusChanged(StatusSnapshot),
    WebAuthRequired(String),
    AuthPromptRequired(AuthPromptRequest),
    LogReceived(LogEntry),
    HelperError(String),
    InitialLogs(Vec<LogEntry>),
    EnginesLoaded(Vec<EngineStatusInfo>),
    EngineProgress(EngineProgressEvent),
}

#[allow(clippy::too_many_arguments)]
mod proxy_iface {
    use zbus::proxy;

    #[proxy(
        interface = "io.github.catvpn.Helper",
        default_service = "io.github.catvpn.Helper",
        default_path = "/io/github/catvpn/Helper"
    )]
    pub trait Helper {
        #[allow(clippy::too_many_arguments)]
        fn connect(
            &self,
            profile_id: &str,
            profile_name: &str,
            sso_skip_initial_auth: bool,
            raw_ovpn: &str,
            saved_username: &str,
            saved_password: &str,
            saved_key_passphrase: &str,
        ) -> zbus::Result<()>;

        fn disconnect(&self) -> zbus::Result<()>;

        fn submit_auth(&self, request_id: &str, username: &str, secret: &str) -> zbus::Result<()>;

        fn get_status(&self) -> zbus::Result<String>;

        fn get_logs(&self) -> zbus::Result<String>;

        fn list_engines(&self) -> zbus::Result<String>;

        fn install_engine(&self, engine_id: &str) -> zbus::Result<()>;

        fn repair_engine(&self, engine_id: &str) -> zbus::Result<()>;

        fn uninstall_engine(&self, engine_id: &str) -> zbus::Result<()>;

        #[zbus(signal)]
        fn status_changed(&self, status_json: String) -> zbus::Result<()>;

        #[zbus(signal)]
        fn web_auth_required(&self, url: String) -> zbus::Result<()>;

        #[zbus(signal)]
        fn auth_prompt_required(&self, prompt_json: String) -> zbus::Result<()>;

        #[zbus(signal)]
        fn log_received(&self, log_json: String) -> zbus::Result<()>;

        #[zbus(signal)]
        fn engine_progress(&self, progress_json: String) -> zbus::Result<()>;
    }
}
use proxy_iface::HelperProxy;

#[derive(Debug, Clone)]
pub enum HelperCommand {
    Connect {
        profile_id: String,
        profile_name: String,
        sso_skip_initial_auth: bool,
        raw_ovpn: String,
        saved_username: String,
        saved_password: String,
        saved_key_passphrase: String,
    },
    Disconnect,
    SubmitAuth {
        request_id: String,
        username: String,
        secret: String,
    },
    ListEngines,
    InstallEngine(String),
    RepairEngine(String),
    UninstallEngine(String),
}

/// Runs the D-Bus client bridge on the single-thread Tokio runtime.
pub async fn run_dbus_bridge(
    cmd_rx: async_channel::Receiver<HelperCommand>,
    evt_tx: async_channel::Sender<HelperEvent>,
) {
    let conn = match Connection::system().await {
        Ok(c) => c,
        Err(e) => {
            let _ = evt_tx
                .send(HelperEvent::HelperError(format!(
                    "System D-Bus unavailable: {e}"
                )))
                .await;
            return;
        }
    };

    let proxy = match HelperProxy::builder(&conn)
        .destination(DBUS_BUS_NAME)
        .and_then(|b| b.path(DBUS_OBJECT_PATH))
        .and_then(|b| b.interface(DBUS_INTERFACE))
    {
        Ok(builder) => match builder.build().await {
            Ok(p) => p,
            Err(e) => {
                let _ = evt_tx
                    .send(HelperEvent::HelperError(format!(
                        "Failed to build helper D-Bus proxy: {e}"
                    )))
                    .await;
                return;
            }
        },
        Err(e) => {
            let _ = evt_tx
                .send(HelperEvent::HelperError(format!(
                    "Invalid helper D-Bus endpoint: {e}"
                )))
                .await;
            return;
        }
    };

    let mut status_stream = proxy.receive_status_changed().await.ok();
    let mut web_auth_stream = proxy.receive_web_auth_required().await.ok();
    let mut auth_prompt_stream = proxy.receive_auth_prompt_required().await.ok();
    let mut log_stream = proxy.receive_log_received().await.ok();
    let mut engine_stream = proxy.receive_engine_progress().await.ok();

    if let Ok(dbus_fdo) = zbus::fdo::DBusProxy::new(&conn).await {
        if let Ok(bus_name) = DBUS_BUS_NAME.try_into() {
            if matches!(dbus_fdo.name_has_owner(bus_name).await, Ok(true)) {
                sync_initial_state(&proxy, &evt_tx).await;
            }
        }
    }

    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => {
                match cmd {
                    Ok(HelperCommand::Connect {
                        profile_id,
                        profile_name,
                        sso_skip_initial_auth,
                        raw_ovpn,
                        saved_username,
                        saved_password,
                        saved_key_passphrase,
                    }) => {
                        if let Err(e) = proxy.connect(
                            &profile_id,
                            &profile_name,
                            sso_skip_initial_auth,
                            &raw_ovpn,
                            &saved_username,
                            &saved_password,
                            &saved_key_passphrase,
                        ).await {
                            error!("Helper Connect failed: {e}");
                            let _ = evt_tx.send(HelperEvent::HelperError(format!("Connect failed: {e}"))).await;
                        }
                    }
                    Ok(HelperCommand::Disconnect) => {
                        if let Err(e) = proxy.disconnect().await {
                            warn!("Helper Disconnect failed: {e}");
                            let _ = evt_tx.send(HelperEvent::HelperError(format!("Disconnect failed: {e}"))).await;
                        }
                    }
                    Ok(HelperCommand::SubmitAuth { request_id, username, secret }) => {
                        if let Err(e) = proxy.submit_auth(&request_id, &username, &secret).await {
                            warn!("Helper SubmitAuth failed: {e}");
                            let _ = evt_tx.send(HelperEvent::HelperError(format!("Auth submission failed: {e}"))).await;
                        }
                    }
                    Ok(HelperCommand::ListEngines) => {
                        match proxy.list_engines().await {
                            Ok(json) => {
                                if let Ok(engines) = serde_json::from_str::<Vec<EngineStatusInfo>>(&json) {
                                    let _ = evt_tx.send(HelperEvent::EnginesLoaded(engines)).await;
                                }
                            }
                            Err(e) => {
                                warn!("Failed to list VPN engines: {e}");
                                let _ = evt_tx.send(HelperEvent::HelperError(format!("Engine query failed: {e}"))).await;
                            }
                        }
                    }
                    Ok(HelperCommand::InstallEngine(id)) => {
                        if let Err(e) = proxy.install_engine(&id).await {
                            let _ = evt_tx.send(HelperEvent::EngineProgress(EngineProgressEvent {
                                engine_id: id,
                                action: "install".into(),
                                line: format!("Failed to start install: {e}"),
                                done: true,
                                ok: false,
                            })).await;
                        }
                    }
                    Ok(HelperCommand::RepairEngine(id)) => {
                        if let Err(e) = proxy.repair_engine(&id).await {
                            let _ = evt_tx.send(HelperEvent::EngineProgress(EngineProgressEvent {
                                engine_id: id,
                                action: "repair".into(),
                                line: format!("Failed to start repair: {e}"),
                                done: true,
                                ok: false,
                            })).await;
                        }
                    }
                    Ok(HelperCommand::UninstallEngine(id)) => {
                        if let Err(e) = proxy.uninstall_engine(&id).await {
                            let _ = evt_tx.send(HelperEvent::EngineProgress(EngineProgressEvent {
                                engine_id: id,
                                action: "uninstall".into(),
                                line: format!("Failed to start uninstall: {e}"),
                                done: true,
                                ok: false,
                            })).await;
                        }
                    }
                    Err(_) => break,
                }
            }
            Some(sig) = next_signal(&mut status_stream) => {
                if let Ok(args) = sig.args() {
                    if let Ok(snapshot) = serde_json::from_str::<StatusSnapshot>(&args.status_json) {
                        let _ = evt_tx.send(HelperEvent::StatusChanged(snapshot)).await;
                    }
                }
            }
            Some(sig) = next_signal(&mut web_auth_stream) => {
                if let Ok(args) = sig.args() {
                    let _ = evt_tx.send(HelperEvent::WebAuthRequired(args.url)).await;
                }
            }
            Some(sig) = next_signal(&mut auth_prompt_stream) => {
                if let Ok(args) = sig.args() {
                    if let Ok(req) = serde_json::from_str::<AuthPromptRequest>(&args.prompt_json) {
                        let _ = evt_tx.send(HelperEvent::AuthPromptRequired(req)).await;
                    }
                }
            }
            Some(sig) = next_signal(&mut log_stream) => {
                if let Ok(args) = sig.args() {
                    if let Ok(entry) = serde_json::from_str::<LogEntry>(&args.log_json) {
                        let _ = evt_tx.send(HelperEvent::LogReceived(entry)).await;
                    }
                }
            }
            Some(sig) = next_signal(&mut engine_stream) => {
                if let Ok(args) = sig.args() {
                    if let Ok(ev) = serde_json::from_str::<EngineProgressEvent>(&args.progress_json) {
                        let _ = evt_tx.send(HelperEvent::EngineProgress(ev)).await;
                    }
                }
            }
        }
    }
}

async fn sync_initial_state(proxy: &HelperProxy<'_>, evt_tx: &async_channel::Sender<HelperEvent>) {
    if let Ok(json) = proxy.get_status().await {
        if let Ok(st) = serde_json::from_str::<StatusSnapshot>(&json) {
            let _ = evt_tx.send(HelperEvent::StatusChanged(st)).await;
        }
    }
    if let Ok(logs_json) = proxy.get_logs().await {
        if let Ok(logs) = serde_json::from_str::<Vec<LogEntry>>(&logs_json) {
            let _ = evt_tx.send(HelperEvent::InitialLogs(logs)).await;
        }
    }
}

async fn next_signal<S>(opt_stream: &mut Option<S>) -> Option<S::Item>
where
    S: zbus::export::futures_core::Stream + Unpin,
{
    match opt_stream {
        Some(stream) => StreamExtCompat::next(stream).await,
        None => std::future::pending().await,
    }
}

mod futures_util_stream {
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use zbus::export::futures_core::Stream;

    pub trait StreamExtCompat: Stream + Unpin {
        fn next(&mut self) -> NextFut<'_, Self> {
            NextFut { stream: self }
        }
    }

    impl<T: Stream + Unpin + ?Sized> StreamExtCompat for T {}

    pub struct NextFut<'a, S: ?Sized> {
        stream: &'a mut S,
    }

    impl<S: Stream + Unpin + ?Sized> Future for NextFut<'_, S> {
        type Output = Option<S::Item>;
        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            Pin::new(&mut *self.stream).poll_next(cx)
        }
    }
}
