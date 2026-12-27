use crate::i18n::trf;
use cat_vpn_core::{
    AuthPromptRequest, ConnectRequest, EngineProgressEvent, EngineStatusInfo, LogEntry,
    StatusSnapshot, DBUS_BUS_NAME, DBUS_INTERFACE, DBUS_OBJECT_PATH,
};
use futures_util_stream::StreamExtCompat;
use tracing::{error, warn};
use zbus::Connection;
use zeroize::Zeroize;

#[derive(Debug, Clone)]
pub enum HelperEvent {
    StatusChanged(StatusSnapshot),
    SessionsChanged(Vec<StatusSnapshot>),
    SessionWebAuthRequired { session_id: u64, url: String },
    AuthPromptRequired(AuthPromptRequest),
    LogReceived(LogEntry),
    HelperError(String),
    HelperLost,
    InitialLogs(Vec<LogEntry>),
    InitialSessions(Vec<StatusSnapshot>),
    EnginesLoaded(Vec<EngineStatusInfo>),
    EngineProgress(EngineProgressEvent),
}

mod proxy_iface {
    use zbus::proxy;

    #[proxy(
        interface = "io.github.catvpn.Helper",
        default_service = "io.github.catvpn.Helper",
        default_path = "/io/github/catvpn/Helper"
    )]
    pub trait Helper {
        fn connect_session(&self, request_json: &str) -> zbus::Result<()>;

        fn disconnect(&self) -> zbus::Result<()>;

        fn disconnect_session(&self, session_id: u64) -> zbus::Result<()>;

        fn submit_auth(&self, request_id: &str, username: &str, secret: &str) -> zbus::Result<()>;

        fn submit_auth_session(
            &self,
            session_id: u64,
            request_id: &str,
            username: &str,
            secret: &str,
        ) -> zbus::Result<()>;

        fn get_status(&self) -> zbus::Result<String>;

        fn get_sessions(&self) -> zbus::Result<String>;

        fn get_logs(&self) -> zbus::Result<String>;

        fn list_engines(&self) -> zbus::Result<String>;

        fn install_engine(&self, engine_id: &str) -> zbus::Result<()>;

        fn repair_engine(&self, engine_id: &str) -> zbus::Result<()>;

        fn uninstall_engine(&self, engine_id: &str) -> zbus::Result<()>;

        #[zbus(signal)]
        fn status_changed(&self, status_json: String) -> zbus::Result<()>;

        #[zbus(signal)]
        fn sessions_changed(&self, sessions_json: String) -> zbus::Result<()>;

        #[zbus(signal)]
        fn web_auth_required(&self, url: String) -> zbus::Result<()>;

        #[zbus(signal)]
        fn session_web_auth_required(&self, session_id: u64, url: String) -> zbus::Result<()>;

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
    Connect(Box<ConnectRequest>),
    Disconnect,
    DisconnectSession(u64),
    SubmitAuth {
        session_id: u64,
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
/// Slow PolicyKit-gated calls are spawned into separate tasks so incoming signals never stall.
pub async fn run_dbus_bridge(
    cmd_rx: async_channel::Receiver<HelperCommand>,
    evt_tx: async_channel::Sender<HelperEvent>,
) {
    let conn = match Connection::system().await {
        Ok(c) => c,
        Err(e) => {
            let _ = evt_tx
                .send(HelperEvent::HelperError(trf!(
                    "dbus-unavailable",
                    error = e.to_string()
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
                    .send(HelperEvent::HelperError(trf!(
                        "dbus-proxy-failed",
                        error = e.to_string()
                    )))
                    .await;
                return;
            }
        },
        Err(e) => {
            let _ = evt_tx
                .send(HelperEvent::HelperError(trf!(
                    "dbus-endpoint-invalid",
                    error = e.to_string()
                )))
                .await;
            return;
        }
    };

    let mut sessions_stream = proxy.receive_sessions_changed().await.ok();
    let mut web_auth_stream = proxy.receive_session_web_auth_required().await.ok();
    let mut auth_prompt_stream = proxy.receive_auth_prompt_required().await.ok();
    let mut log_stream = proxy.receive_log_received().await.ok();
    let mut engine_stream = proxy.receive_engine_progress().await.ok();

    let dbus_fdo = zbus::fdo::DBusProxy::new(&conn).await.ok();
    let mut owner_stream = match dbus_fdo.as_ref() {
        Some(fdo) => fdo.receive_name_owner_changed().await.ok(),
        None => None,
    };

    if let Some(ref fdo) = dbus_fdo {
        if let Ok(bus_name) = DBUS_BUS_NAME.try_into() {
            if matches!(fdo.name_has_owner(bus_name).await, Ok(true)) {
                sync_initial_state(&proxy, &evt_tx).await;
            }
        }
    }

    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => {
                match cmd {
                    Ok(HelperCommand::Connect(req)) => {
                        let proxy_c = proxy.clone();
                        let tx_c = evt_tx.clone();
                        tokio::spawn(async move {
                            let mut json = match serde_json::to_string(&*req) {
                                Ok(j) => j,
                                Err(e) => {
                                    let _ = tx_c
                                        .send(HelperEvent::HelperError(trf!("connect-request-failed", error = e.to_string())))
                                        .await;
                                    return;
                                }
                            };
                            drop(req);
                            let res = proxy_c.connect_session(&json).await;
                            json.zeroize();
                            if let Err(e) = res {
                                error!("Helper ConnectSession failed: {e}");
                                let _ = tx_c
                                    .send(HelperEvent::HelperError(trf!("connect-failed", error = e.to_string())))
                                    .await;
                            }
                        });
                    }
                    Ok(HelperCommand::Disconnect) => {
                        let proxy_c = proxy.clone();
                        let tx_c = evt_tx.clone();
                        tokio::spawn(async move {
                            if let Err(e) = proxy_c.disconnect().await {
                                warn!("Helper Disconnect failed: {e}");
                                let _ = tx_c
                                    .send(HelperEvent::HelperError(trf!("disconnect-failed", error = e.to_string())))
                                    .await;
                            }
                        });
                    }
                    Ok(HelperCommand::DisconnectSession(session_id)) => {
                        let proxy_c = proxy.clone();
                        let tx_c = evt_tx.clone();
                        tokio::spawn(async move {
                            if let Err(e) = proxy_c.disconnect_session(session_id).await {
                                warn!("Helper DisconnectSession failed: {e}");
                                let _ = tx_c
                                    .send(HelperEvent::HelperError(trf!("disconnect-failed", error = e.to_string())))
                                    .await;
                            }
                        });
                    }
                    Ok(HelperCommand::SubmitAuth { session_id, request_id, username, mut secret }) => {
                        let proxy_c = proxy.clone();
                        let tx_c = evt_tx.clone();
                        tokio::spawn(async move {
                            let res = proxy_c
                                .submit_auth_session(session_id, &request_id, &username, &secret)
                                .await;
                            secret.zeroize();
                            if let Err(e) = res {
                                warn!("Helper SubmitAuth failed: {e}");
                                let _ = tx_c
                                    .send(HelperEvent::HelperError(trf!("auth-submission-failed", error = e.to_string())))
                                    .await;
                            }
                        });
                    }
                    Ok(HelperCommand::ListEngines) => {
                        let proxy_c = proxy.clone();
                        let tx_c = evt_tx.clone();
                        tokio::spawn(async move {
                            match proxy_c.list_engines().await {
                                Ok(json) => {
                                    if let Ok(engines) = serde_json::from_str::<Vec<EngineStatusInfo>>(&json) {
                                        let _ = tx_c.send(HelperEvent::EnginesLoaded(engines)).await;
                                    }
                                }
                                Err(e) => {
                                    warn!("Failed to list VPN engines: {e}");
                                    let _ = tx_c
                                        .send(HelperEvent::HelperError(trf!("engine-query-failed", error = e.to_string())))
                                        .await;
                                }
                            }
                        });
                    }
                    Ok(HelperCommand::InstallEngine(id)) => {
                        let proxy_c = proxy.clone();
                        let tx_c = evt_tx.clone();
                        tokio::spawn(async move {
                            if let Err(e) = proxy_c.install_engine(&id).await {
                                let _ = tx_c.send(HelperEvent::EngineProgress(EngineProgressEvent {
                                    engine_id: id,
                                    action: "install".into(),
                                    line: trf!("engine-install-failed", error = e.to_string()),
                                    done: true,
                                    ok: false,
                                })).await;
                            }
                        });
                    }
                    Ok(HelperCommand::RepairEngine(id)) => {
                        let proxy_c = proxy.clone();
                        let tx_c = evt_tx.clone();
                        tokio::spawn(async move {
                            if let Err(e) = proxy_c.repair_engine(&id).await {
                                let _ = tx_c.send(HelperEvent::EngineProgress(EngineProgressEvent {
                                    engine_id: id,
                                    action: "repair".into(),
                                    line: trf!("engine-repair-failed", error = e.to_string()),
                                    done: true,
                                    ok: false,
                                })).await;
                            }
                        });
                    }
                    Ok(HelperCommand::UninstallEngine(id)) => {
                        let proxy_c = proxy.clone();
                        let tx_c = evt_tx.clone();
                        tokio::spawn(async move {
                            if let Err(e) = proxy_c.uninstall_engine(&id).await {
                                let _ = tx_c.send(HelperEvent::EngineProgress(EngineProgressEvent {
                                    engine_id: id,
                                    action: "uninstall".into(),
                                    line: trf!("engine-uninstall-failed", error = e.to_string()),
                                    done: true,
                                    ok: false,
                                })).await;
                            }
                        });
                    }
                    Err(_) => break,
                }
            }
            Some(sig) = next_signal(&mut owner_stream) => {
                if let Ok(args) = sig.args() {
                    if args.name().as_str() == DBUS_BUS_NAME {
                        if args.new_owner().is_none() {
                            let _ = evt_tx.send(HelperEvent::HelperLost).await;
                        } else {
                            sync_initial_state(&proxy, &evt_tx).await;
                        }
                    }
                }
            }
            Some(sig) = next_signal(&mut sessions_stream) => {
                if let Ok(args) = sig.args() {
                    if let Ok(sessions) = serde_json::from_str::<Vec<StatusSnapshot>>(&args.sessions_json) {
                        let _ = evt_tx.send(HelperEvent::SessionsChanged(sessions)).await;
                    }
                }
            }
            Some(sig) = next_signal(&mut web_auth_stream) => {
                if let Ok(args) = sig.args() {
                    let _ = evt_tx
                        .send(HelperEvent::SessionWebAuthRequired {
                            session_id: args.session_id,
                            url: args.url,
                        })
                        .await;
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
    if let Ok(json) = proxy.get_sessions().await {
        if let Ok(sessions) = serde_json::from_str::<Vec<StatusSnapshot>>(&json) {
            let _ = evt_tx.send(HelperEvent::InitialSessions(sessions)).await;
        }
    } else if let Ok(json) = proxy.get_status().await {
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
