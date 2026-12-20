#[cfg(test)]
mod tests;
mod view;

use crate::dbus_client::{HelperCommand, HelperEvent};
use crate::desktop_theme::{detect_initial_theme_fast, DesktopTheme};
use crate::global_menu::{GlobalMenuCommand, GlobalMenuHandle};
use crate::secrets::{
    delete_all_profile_secrets, load_profile_secrets, store_profile_secrets, store_secret,
    KIND_KEY_PASSPHRASE, KIND_PASSWORD,
};
use crate::traffic_history::TrafficHistory;
use crate::tray::{CatTray, TrayCommand, TrayProfileItem};
use crate::ui::auth_dialog::{present_auth_dialog, present_web_auth_dialog, ActiveAuthDialog};
use crate::ui::logs_page::{format_logs_for_export, format_utc_filename_timestamp, LogsPage};
use crate::ui::main_page::{MainPage, MainPageCallbacks};
use crate::ui::nav_drawer::{NavDrawer, NavDrawerCallbacks};
use crate::ui::profile_form::build_profile_form_page;
use crate::ui::settings_page::{apply_theme, EngineActionCallbacks, SettingsPage};
use cat_vpn_core::{
    import_profile_file, now_epoch_secs, validate_auth_url, AppSettings, AuthMode, AuthPromptKind,
    ConnectPayload, ConnectRequest, ConnectionState, LogEntry, ProfileSource, ProfileStore,
    ProtocolConfig, StatusSnapshot, VpnProfile, CONNECT_REQUEST_SCHEMA_VERSION,
};
use gtk4::gio;
use gtk4::glib;
use gtk4::prelude::*;
use ksni::Handle as TrayHandle;
use libadwaita as adw;
use libadwaita::prelude::*;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;
use tracing::{error, warn};
use uuid::Uuid;
use view::WindowUi;

const MAX_LOG_LINES: usize = 2000;

struct ControllerState {
    store: ProfileStore,
    profiles: Vec<VpnProfile>,
    selected_profile_id: Option<Uuid>,
    settings: AppSettings,
    desktop_theme: DesktopTheme,
    status: StatusSnapshot,
    logs: VecDeque<LogEntry>,
    uptime_timer: Option<glib::SourceId>,
    last_notified_state: ConnectionState,
}

#[derive(Clone, Copy, Default)]
enum ResumePage {
    #[default]
    Home,
    Logs,
    Settings,
}

/// Owns the application session. Window widgets can be dropped independently of
/// the D-Bus subscriptions, tray, active connection and its sampled history.
pub struct MainController {
    app: adw::Application,
    ui: RefCell<Option<Rc<WindowUi>>>,
    tray_hold: RefCell<Option<gio::ApplicationHoldGuard>>,
    resume: Cell<ResumePage>,
    history: Rc<RefCell<TrafficHistory>>,
    state: RefCell<ControllerState>,
    helper_tx: async_channel::Sender<HelperCommand>,
    rt_handle: tokio::runtime::Handle,
    tray_handle: Option<TrayHandle<CatTray>>,
    global_menu_handle: Option<GlobalMenuHandle>,
    x11_xid: Rc<RefCell<Option<u32>>>,
    active_web_auth_dialog: RefCell<Option<adw::Dialog>>,
    active_auth_dialog: RefCell<Option<ActiveAuthDialog>>,
}

impl MainController {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        app: &adw::Application,
        store: ProfileStore,
        helper_tx: async_channel::Sender<HelperCommand>,
        helper_rx: async_channel::Receiver<HelperEvent>,
        tray_rx: async_channel::Receiver<TrayCommand>,
        tray_handle: Option<TrayHandle<CatTray>>,
        menu_rx: async_channel::Receiver<GlobalMenuCommand>,
        global_menu_handle: Option<GlobalMenuHandle>,
        theme_rx: async_channel::Receiver<DesktopTheme>,
        rt_handle: tokio::runtime::Handle,
    ) -> Rc<Self> {
        let profiles = store.list_profiles().unwrap_or_default();
        let settings = store.load_settings().unwrap_or_default();
        let initial_desktop_theme = detect_initial_theme_fast();
        apply_theme(settings.theme, Some(&initial_desktop_theme));

        let selected_profile_id = settings
            .last_profile_id
            .filter(|id| profiles.iter().any(|p| p.id == *id))
            .or_else(|| profiles.first().map(|p| p.id));

        let state = RefCell::new(ControllerState {
            store,
            profiles,
            selected_profile_id,
            settings,
            desktop_theme: initial_desktop_theme,
            status: StatusSnapshot::default(),
            logs: VecDeque::new(),
            uptime_timer: None,
            last_notified_state: ConnectionState::Disconnected,
        });

        let ctrl = Rc::new(Self {
            app: app.clone(),
            ui: RefCell::default(),
            tray_hold: RefCell::default(),
            resume: Cell::default(),
            history: Rc::default(),
            state,
            helper_tx,
            rt_handle,
            tray_handle,
            global_menu_handle,
            x11_xid: Rc::default(),
            active_web_auth_dialog: RefCell::default(),
            active_auth_dialog: RefCell::default(),
        });

        // Listen to D-Bus Helper Events on GTK main loop
        {
            let c = Rc::clone(&ctrl);
            glib::spawn_future_local(async move {
                while let Ok(evt) = helper_rx.recv().await {
                    c.handle_helper_event(evt);
                }
            });
        }

        // Listen to System Tray Commands on GTK main loop
        {
            let c = Rc::clone(&ctrl);
            glib::spawn_future_local(async move {
                while let Ok(cmd) = tray_rx.recv().await {
                    c.handle_tray_command(cmd);
                }
            });
        }

        // Listen to Global Menu Commands on GTK main loop
        {
            let c = Rc::clone(&ctrl);
            glib::spawn_future_local(async move {
                while let Ok(cmd) = menu_rx.recv().await {
                    c.handle_global_menu_command(cmd);
                }
            });
        }

        // Listen to Desktop Dark/Light changes on GTK main loop
        {
            let c = Rc::clone(&ctrl);
            glib::spawn_future_local(async move {
                while let Ok(next_theme) = theme_rx.recv().await {
                    let (pref, dt, tray_color_changed) = {
                        let mut st = c.state.borrow_mut();
                        let tray_color_changed =
                            st.desktop_theme.tray_appearance(st.settings.tray_icon)
                                != next_theme.tray_appearance(st.settings.tray_icon);
                        st.desktop_theme = next_theme;
                        (
                            st.settings.theme,
                            st.desktop_theme.clone(),
                            tray_color_changed,
                        )
                    };
                    apply_theme(pref, Some(&dt));
                    if tray_color_changed {
                        c.sync_tray();
                    }
                }
            });
        }

        // Auto-connect on startup if enabled
        let startup_profile = {
            let st = ctrl.state.borrow();
            st.selected_profile_id
                .filter(|_| st.settings.auto_connect_on_startup)
        };
        if let Some(pid) = startup_profile {
            ctrl.connect_profile(pid);
        }

        ctrl
    }

    fn visible(&self) -> bool {
        self.ui
            .borrow()
            .as_ref()
            .is_some_and(|ui| ui.window.is_visible())
    }

    // Only for foreground actions. Background events must tolerate a missing view.
    fn view(&self) -> Rc<WindowUi> {
        self.ui
            .borrow()
            .as_ref()
            .expect("window action without a window")
            .clone()
    }

    pub fn present(self: &Rc<Self>) {
        if self.ui.borrow().is_none() {
            let ui = Rc::new(WindowUi::build(self));
            self.ui.replace(Some(ui));
            self.tray_hold.take();
            self.refresh_ui();
            match self.resume.take() {
                ResumePage::Home => {}
                ResumePage::Logs => self.open_logs(),
                ResumePage::Settings => self.open_settings(),
            }
        }
        self.view().window.present();
        self.refresh_visible_page();
        self.sync_uptime_timer();
        self.sync_tray();
    }

    fn hide_to_tray(self: &Rc<Self>) {
        let ui = self.view();
        ui.window.set_visible(false);
        self.sync_uptime_timer();
        if let Some(logs) = ui.logs.borrow().as_ref() {
            logs.clear_buffer();
        }
        self.sync_tray();
        // Unwind close-request before destroying the window. A new activation
        // or auth prompt in the meantime must win over this pending release.
        self.schedule_release();
    }

    fn schedule_release(self: &Rc<Self>) {
        let weak = Rc::downgrade(self);
        glib::idle_add_local_once(move || {
            if let Some(ctrl) = weak.upgrade() {
                ctrl.release_hidden_view();
            }
        });
    }

    fn release_hidden_view(&self) {
        let Some(ui) = self.ui.borrow().clone() else {
            return;
        };
        if ui.window.is_visible()
            || self.active_auth_dialog.borrow().is_some()
            || self.active_web_auth_dialog.borrow().is_some()
            || !ui.can_release()
        {
            return;
        }
        let page = match ui.nav_view.visible_page().and_then(|p| p.tag()).as_deref() {
            Some("main") => ResumePage::Home,
            Some("logs") => ResumePage::Logs,
            Some("settings") => ResumePage::Settings,
            _ => return,
        };
        self.resume.set(page);
        // Without a hold, GTK would quit on destruction of the last window.
        self.tray_hold.replace(Some(self.app.hold()));
        self.ui.take();
        ui.window.destroy();
        drop(ui);
        // Return free heap pages once per window teardown, never on status ticks.
        #[cfg(target_env = "gnu")]
        {
            // SAFETY: glibc's thread-safe allocator takes only a padding size.
            unsafe { libc::malloc_trim(0) };
        }
    }

    fn page_is_visible(&self, tag: &str) -> bool {
        self.ui.borrow().as_ref().is_some_and(|ui| {
            ui.window.is_visible()
                && ui.nav_view.visible_page().and_then(|p| p.tag()).as_deref() == Some(tag)
        })
    }

    fn refresh_visible_page(&self) {
        if !self.visible() {
            return;
        }
        let ui = self.view();
        if self.page_is_visible("main") {
            self.refresh_status();
            ui.main_page.refresh_traffic();
        }
        let st = self.state.borrow();
        if let Some(logs) = ui.logs.borrow().as_ref() {
            if self.page_is_visible("logs") {
                logs.set_logs(&st.logs);
            } else {
                logs.clear_buffer();
            }
        }
        ui.nav_drawer.set_logs_count(st.logs.len());
    }

    fn show_toast(&self, msg: &str) {
        if let Some(ui) = self.ui.borrow().as_ref() {
            let toast = adw::Toast::builder().title(msg).timeout(3).build();
            ui.toast_overlay.add_toast(toast);
        }
    }

    fn refresh_ui(&self) {
        let Some(ui) = self.ui.borrow().clone() else {
            return;
        };
        let st = self.state.borrow();
        ui.main_page
            .update_profiles(&st.profiles, st.selected_profile_id);
        drop(st);
        self.refresh_status();
    }

    fn refresh_status(&self) {
        if !self.page_is_visible("main") {
            return;
        }
        let st = self.state.borrow();
        let selected = st
            .selected_profile_id
            .and_then(|id| st.profiles.iter().find(|p| p.id == id));
        self.view()
            .main_page
            .update_status(&st.status, selected, now_epoch_secs());
    }

    fn sync_tray(&self) {
        let st = self.state.borrow();
        let state = st.status.state;
        let (use_white_icon, use_symbolic_icon) =
            st.desktop_theme.tray_appearance(st.settings.tray_icon);
        let active_name = st.status.profile_name.clone();
        let visible = self.visible();
        let selected_id = st.selected_profile_id;
        let items: Vec<TrayProfileItem> = st
            .profiles
            .iter()
            .map(|p| TrayProfileItem {
                id: p.id,
                name: p.name.clone(),
                active: selected_id == Some(p.id),
            })
            .collect();
        drop(st);

        if let Some(handle) = self.tray_handle.clone() {
            let items_tray = items.clone();
            self.rt_handle.spawn(async move {
                handle
                    .update(move |tray| {
                        tray.state = state;
                        tray.use_white_icon = use_white_icon;
                        tray.use_symbolic_icon = use_symbolic_icon;
                        tray.active_profile_name = active_name;
                        tray.profiles = items_tray;
                        tray.window_visible = visible;
                    })
                    .await;
            });
        }

        if let Some(gm) = self.global_menu_handle.clone() {
            self.rt_handle.spawn(async move {
                gm.update(state, items).await;
            });
        }
    }

    fn sync_uptime_timer(self: &Rc<Self>) {
        let mut st = self.state.borrow_mut();
        let need_timer =
            st.status.state == ConnectionState::Connected && self.page_is_visible("main");
        if need_timer && st.uptime_timer.is_none() {
            let weak = Rc::downgrade(self);
            let id = glib::timeout_add_seconds_local(1, move || {
                let Some(c) = weak.upgrade() else {
                    return glib::ControlFlow::Break;
                };
                let mut st = c.state.borrow_mut();
                if st.status.state != ConnectionState::Connected || !c.page_is_visible("main") {
                    st.uptime_timer = None;
                    return glib::ControlFlow::Break;
                }
                c.view()
                    .main_page
                    .update_uptime(&st.status, now_epoch_secs());
                glib::ControlFlow::Continue
            });
            st.uptime_timer = Some(id);
        } else if !need_timer {
            if let Some(id) = st.uptime_timer.take() {
                id.remove();
            }
        }
    }

    fn dismiss_active_auth_dialog(&self) {
        if let Some(dlg) = self.active_auth_dialog.borrow_mut().take() {
            dlg.force_close_without_cancel();
        }
    }

    fn maybe_mark_active_profile_web_sso(&self) {
        let updated = {
            let mut st = self.state.borrow_mut();
            let target_id = st
                .status
                .profile_id
                .as_deref()
                .and_then(|s| Uuid::parse_str(s).ok())
                .or(st.selected_profile_id);
            let Some(pid) = target_id else {
                return;
            };
            let Some(idx) = st.profiles.iter().position(|p| p.id == pid) else {
                return;
            };
            if st.profiles[idx].source == ProfileSource::ImportedFile {
                if let Some(ovpn) = st.profiles[idx].openvpn_mut() {
                    if !ovpn.auth_mode_user_set && ovpn.auth_mode != AuthMode::WebAuthSaml {
                        ovpn.auth_mode = AuthMode::WebAuthSaml;
                        let profile_clone = st.profiles[idx].clone();
                        let _ = st.store.save_profile(&profile_clone);
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            } else {
                false
            }
        };
        if updated {
            self.refresh_ui();
        }
    }

    fn handle_helper_event(self: &Rc<Self>, evt: HelperEvent) {
        match evt {
            HelperEvent::StatusChanged(snapshot) => {
                let had_prompt = self.active_auth_dialog.borrow().is_some()
                    || self.active_web_auth_dialog.borrow().is_some();
                if snapshot.state != ConnectionState::WaitingForBrowserAuth {
                    if let Some(dlg) = self.active_web_auth_dialog.borrow_mut().take() {
                        dlg.force_close();
                    }
                }
                if matches!(
                    snapshot.state,
                    ConnectionState::Connected
                        | ConnectionState::WaitingForBrowserAuth
                        | ConnectionState::Disconnected
                        | ConnectionState::Error
                ) {
                    self.dismiss_active_auth_dialog();
                }
                // A sign-in can finish in the browser while the GUI is hidden.
                if had_prompt
                    && !self.visible()
                    && self.active_auth_dialog.borrow().is_none()
                    && self.active_web_auth_dialog.borrow().is_none()
                {
                    self.schedule_release();
                }
                let (should_notify, state_changed, tray_changed) = {
                    let mut st = self.state.borrow_mut();
                    let prev = st.last_notified_state;
                    let next = snapshot.state;
                    let state_changed = st.status.state != next;
                    let tray_changed =
                        state_changed || st.status.profile_name != snapshot.profile_name;
                    let notify = st.settings.notifications && prev != next;
                    if notify {
                        st.last_notified_state = next;
                    }
                    st.status = snapshot.clone();
                    (notify, state_changed, tray_changed)
                };
                // Status and byte-count events must not destroy profile rows or open menus.
                let changed = self
                    .history
                    .borrow_mut()
                    .update(&snapshot, std::time::Instant::now());
                self.refresh_status();
                if changed && self.page_is_visible("main") {
                    self.view().main_page.refresh_traffic();
                }
                if state_changed {
                    self.sync_uptime_timer();
                }
                if tray_changed {
                    self.sync_tray();
                }

                if should_notify {
                    match snapshot.state {
                        ConnectionState::Connected => {
                            let name = snapshot.profile_name.as_deref().unwrap_or("VPN");
                            let body = match snapshot.vpn_ip.as_deref() {
                                Some(ip) => format!("Connected to {name} ({ip})"),
                                None => format!("Connected to {name}"),
                            };
                            self.send_notification("Cat VPN Connected", &body);
                        }
                        ConnectionState::Error => {
                            let err = snapshot
                                .error_message
                                .as_deref()
                                .unwrap_or("Connection failed");
                            self.send_notification("Cat VPN Error", err);
                        }
                        ConnectionState::Disconnected => {
                            self.send_notification("Cat VPN", "VPN disconnected");
                        }
                        _ => {}
                    }
                }
            }
            HelperEvent::WebAuthRequired(url) => {
                self.dismiss_active_auth_dialog();
                self.maybe_mark_active_profile_web_sso();
                if !self.visible() {
                    self.present();
                }
                self.open_browser_url(&url);
                if let Some(prev_dlg) = self.active_web_auth_dialog.borrow_mut().take() {
                    prev_dlg.force_close();
                }
                let c_open = Rc::clone(self);
                let c_copied = Rc::clone(self);
                let c_cancel = Rc::clone(self);
                let dlg = present_web_auth_dialog(
                    &self.view().window,
                    &url,
                    Rc::new(move |u| c_open.open_browser_url(&u)),
                    Rc::new(move || c_copied.show_toast("Sign-in URL copied")),
                    Rc::new(move || {
                        let _ = c_cancel.helper_tx.try_send(HelperCommand::Disconnect);
                    }),
                );
                *self.active_web_auth_dialog.borrow_mut() = Some(dlg);

                if self.state.borrow().settings.notifications && !self.view().window.is_active() {
                    self.send_notification(
                        "Cat VPN Sign-in Required",
                        "Complete SSO sign-in in your web browser.",
                    );
                }
            }
            HelperEvent::AuthPromptRequired(req) => {
                if !self.visible() {
                    self.present();
                }
                let tx = self.helper_tx.clone();
                let tx_cancel = self.helper_tx.clone();
                let c_save = Rc::clone(self);
                let active_pid = self
                    .state
                    .borrow()
                    .status
                    .profile_id
                    .as_deref()
                    .and_then(|s| Uuid::parse_str(s).ok())
                    .or_else(|| self.state.borrow().selected_profile_id);

                self.dismiss_active_auth_dialog();
                let dlg = present_auth_dialog(
                    &self.view().window,
                    req,
                    Rc::new(move |request_id, username, secret, kind, remember| {
                        if remember {
                            if let Some(pid) = active_pid {
                                c_save.save_prompt_credentials(pid, kind, &username, &secret);
                            }
                        }
                        let _ = tx.try_send(HelperCommand::SubmitAuth {
                            request_id,
                            username,
                            secret,
                        });
                    }),
                    Rc::new(move || {
                        let _ = tx_cancel.try_send(HelperCommand::Disconnect);
                    }),
                );
                *self.active_auth_dialog.borrow_mut() = Some(dlg);
            }
            HelperEvent::LogReceived(entry) => {
                self.record_log(entry);
            }
            HelperEvent::InitialLogs(entries) => {
                let mut st = self.state.borrow_mut();
                st.logs.clear();
                for e in entries.into_iter().take(MAX_LOG_LINES) {
                    st.logs.push_back(e);
                }
                if self.page_is_visible("logs") {
                    if let Some(logs) = self.view().logs.borrow().as_ref() {
                        logs.set_logs(&st.logs);
                    }
                }
                if self.visible() {
                    self.view().nav_drawer.set_logs_count(st.logs.len());
                }
            }
            HelperEvent::HelperError(msg) => {
                self.show_toast(&msg);
                let entry = LogEntry {
                    timestamp_secs: now_epoch_secs(),
                    level: "ERR".into(),
                    message: msg,
                };
                self.record_log(entry);
            }
            HelperEvent::HelperLost => {
                let was_active = {
                    let mut st = self.state.borrow_mut();
                    if st.status.state.is_active() {
                        st.status.state = ConnectionState::Error;
                        st.status.connected_since_epoch = None;
                        st.status.auth_url = None;
                        st.status.error_message =
                            Some("VPN helper service disconnected unexpectedly.".into());
                        true
                    } else {
                        false
                    }
                };
                if was_active {
                    self.dismiss_active_auth_dialog();
                    self.refresh_status();
                    self.sync_uptime_timer();
                    self.sync_tray();
                    self.show_toast("VPN helper disconnected");
                }
            }
            HelperEvent::EnginesLoaded(engines) => {
                if let Some(sp) = self
                    .ui
                    .borrow()
                    .as_ref()
                    .and_then(|ui| ui.settings.borrow().clone())
                {
                    sp.update_engines(&engines);
                }
            }
            HelperEvent::EngineProgress(ev) => {
                if let Some(sp) = self
                    .ui
                    .borrow()
                    .as_ref()
                    .and_then(|ui| ui.settings.borrow().clone())
                {
                    sp.append_engine_progress(&ev);
                }
            }
        }
    }

    fn record_log(&self, entry: LogEntry) {
        let mut st = self.state.borrow_mut();
        let evicted = if st.logs.len() >= MAX_LOG_LINES {
            st.logs.pop_front()
        } else {
            None
        };
        if self.page_is_visible("logs") {
            if let Some(logs) = self.view().logs.borrow().as_ref() {
                logs.append_log(&entry, evicted.as_ref());
            }
        }
        st.logs.push_back(entry);
        if self.visible() {
            self.view().nav_drawer.set_logs_count(st.logs.len());
        }
    }

    fn handle_tray_command(self: &Rc<Self>, cmd: TrayCommand) {
        match cmd {
            TrayCommand::ToggleWindow => {
                if self.visible() {
                    self.hide_to_tray();
                } else {
                    self.present();
                }
            }
            TrayCommand::ConnectOrDisconnect => self.toggle_connection(),
            TrayCommand::SelectAndConnect(id) => self.connect_profile(id),
            TrayCommand::Quit => self.quit_app(),
        }
    }

    fn handle_global_menu_command(self: &Rc<Self>, cmd: GlobalMenuCommand) {
        match cmd {
            GlobalMenuCommand::ImportOvpn => {
                self.present();
                self.prompt_import_ovpn();
            }
            GlobalMenuCommand::AddManual => {
                self.present();
                self.open_profile_form(None);
            }
            GlobalMenuCommand::ConnectOrDisconnect => self.toggle_connection(),
            GlobalMenuCommand::SelectAndConnect(id) => self.connect_profile(id),
            GlobalMenuCommand::OpenLogs => {
                self.present();
                self.open_logs();
            }
            GlobalMenuCommand::ExportLogs => {
                self.present();
                self.export_logs();
            }
            GlobalMenuCommand::OpenSettings => {
                self.present();
                self.open_settings();
            }
            GlobalMenuCommand::OpenAbout => {
                self.present();
                self.open_about();
            }
            GlobalMenuCommand::Quit => self.quit_app(),
        }
    }

    fn quit_app(&self) {
        if let Some(xid) = self.x11_xid.borrow_mut().take() {
            if let Some(gm) = self.global_menu_handle.clone() {
                self.rt_handle.spawn(async move {
                    gm.unregister_x11_window(xid).await;
                });
            }
        }
        {
            let st = self.state.borrow();
            if st.status.state.is_active() {
                let _ = self.helper_tx.try_send(HelperCommand::Disconnect);
            }
        }
        self.app.quit();
    }

    fn send_notification(&self, title: &str, body: &str) {
        let notif = gio::Notification::new(title);
        notif.set_body(Some(body));
        self.app.send_notification(Some("cat-vpn-status"), &notif);
    }

    fn open_browser_url(&self, raw_url: &str) {
        match validate_auth_url(raw_url) {
            Ok(safe_url) => {
                let fallback = safe_url.clone();
                let launcher = gtk4::UriLauncher::new(&safe_url);
                launcher.launch(
                    Some(&self.view().window),
                    gio::Cancellable::NONE,
                    move |res| {
                        if let Err(e) = res {
                            warn!("GtkUriLauncher failed ({e}), falling back to xdg-open");
                            if let Err(err) = std::process::Command::new("xdg-open")
                                .arg(&fallback)
                                .spawn()
                            {
                                error!("xdg-open failed: {err}");
                            }
                        }
                    },
                );
            }
            Err(e) => {
                self.show_toast(&format!("Blocked unsafe auth URL: {e}"));
            }
        }
    }

    fn reopen_auth_url(&self) {
        let url = self.state.borrow().status.auth_url.clone();
        if let Some(u) = url {
            self.open_browser_url(&u);
        }
    }

    fn select_profile(&self, id: Uuid) {
        {
            let mut st = self.state.borrow_mut();
            st.selected_profile_id = Some(id);
            st.settings.last_profile_id = Some(id);
            let _ = st.store.save_settings(&st.settings);
        }
        self.refresh_ui();
        self.sync_tray();
    }

    fn toggle_connection(&self) {
        let (is_active, selected_id) = {
            let st = self.state.borrow();
            (st.status.state.is_active(), st.selected_profile_id)
        };
        if is_active {
            let _ = self.helper_tx.try_send(HelperCommand::Disconnect);
        } else if let Some(id) = selected_id {
            self.connect_profile(id);
        }
    }

    fn connect_profile(&self, id: Uuid) {
        let (profile, effective_ovpn) = {
            let mut st = self.state.borrow_mut();
            st.selected_profile_id = Some(id);
            st.settings.last_profile_id = Some(id);
            let _ = st.store.save_settings(&st.settings);

            let Some(p) = st.profiles.iter().find(|p| p.id == id).cloned() else {
                self.show_toast("Profile not found");
                return;
            };
            let ovpn = st.store.effective_ovpn(&p);
            (p, ovpn)
        };
        self.refresh_ui();
        self.sync_tray();

        let helper_tx = self.helper_tx.clone();
        let pid = profile.id;
        let proto = profile.protocol;
        let payload = match &profile.config {
            ProtocolConfig::OpenVpn(ovpn) => ConnectPayload::OpenVpn {
                raw_ovpn: effective_ovpn,
                sso_skip_initial_auth: ovpn.sso_skip_initial_auth,
                saved_username: ovpn.username.clone().filter(|s| !s.trim().is_empty()),
            },
            ProtocolConfig::WireGuard(wg) => ConnectPayload::WireGuard { config: wg.clone() },
        };
        let req_base = ConnectRequest {
            schema_version: CONNECT_REQUEST_SCHEMA_VERSION,
            profile_id: pid.to_string(),
            profile_name: profile.name.clone(),
            protocol: proto,
            payload,
            secrets: std::collections::HashMap::new(),
            policy: profile.policy.clone(),
        };

        self.rt_handle.spawn(async move {
            let mut req = req_base;
            req.secrets = load_profile_secrets(pid, proto).await;
            let _ = helper_tx.send(HelperCommand::Connect(Box::new(req))).await;
        });
    }

    fn prompt_import_ovpn(self: &Rc<Self>) {
        let filter = gtk4::FileFilter::new();
        filter.set_name(Some("VPN Profiles (*.ovpn, *.conf)"));
        filter.add_pattern("*.ovpn");
        filter.add_pattern("*.conf");
        let filters = gio::ListStore::new::<gtk4::FileFilter>();
        filters.append(&filter);

        let dialog = gtk4::FileDialog::builder()
            .title("Import VPN Profile")
            .modal(true)
            .filters(&filters)
            .build();

        let c = Rc::clone(self);
        let ui = self.view();
        ui.file_dialogs.set(ui.file_dialogs.get() + 1);
        let parent = ui.window.clone();
        dialog.open(Some(&parent), gio::Cancellable::NONE, move |res| {
            ui.file_dialogs.set(ui.file_dialogs.get() - 1);
            let Ok(file) = res else {
                return;
            };
            let Some(path) = file.path() else {
                return;
            };
            match import_profile_file(&path) {
                Ok(imported) => {
                    let profile = imported.profile;
                    let pid = profile.id;
                    let pname = profile.name.clone();
                    {
                        let mut st = c.state.borrow_mut();
                        if let Err(e) = st.store.save_profile(&profile) {
                            c.show_toast(&format!("Save failed: {e}"));
                            return;
                        }
                        st.profiles = st.store.list_profiles().unwrap_or_default();
                        st.selected_profile_id = Some(pid);
                        st.settings.last_profile_id = Some(pid);
                        let _ = st.store.save_settings(&st.settings);
                    }
                    if !imported.secrets.is_empty() {
                        let secret_opts: std::collections::HashMap<String, Option<String>> =
                            imported
                                .secrets
                                .into_iter()
                                .map(|(k, v)| (k, Some(v)))
                                .collect();
                        let pname_for_keyring = pname.clone();
                        c.rt_handle.spawn(async move {
                            store_profile_secrets(pid, &pname_for_keyring, &secret_opts).await;
                        });
                    }
                    for w in &imported.warnings {
                        c.record_log(LogEntry {
                            timestamp_secs: now_epoch_secs(),
                            level: "WARN".into(),
                            message: format!("[{pname}] {w}"),
                        });
                    }
                    c.refresh_ui();
                    c.sync_tray();
                    if imported.warnings.is_empty() {
                        c.show_toast(&format!("Imported \"{pname}\""));
                    } else {
                        c.show_toast(&format!("Imported \"{pname}\" (unsafe directives ignored)"));
                    }
                }
                Err(e) => {
                    c.show_toast(&format!("Import failed: {e}"));
                }
            }
        });
    }

    fn open_profile_form(self: &Rc<Self>, editing: Option<VpnProfile>) {
        self.view().split_view.set_show_sidebar(false);
        self.view().nav_view.pop_to_tag("main");
        let c_save = Rc::clone(self);
        let c_err = Rc::clone(self);
        let page = build_profile_form_page(
            &self.view().window,
            editing,
            &self.rt_handle,
            Rc::new(move |profile, secrets| {
                c_save.save_profile(profile, secrets);
            }),
            Rc::new(move |err| c_err.show_toast(&err)),
        );
        self.view().nav_view.push(&page);
    }

    fn save_profile(
        &self,
        profile: VpnProfile,
        secrets: std::collections::HashMap<String, Option<String>>,
    ) {
        let pid = profile.id;
        let pname = profile.name.clone();
        {
            let mut st = self.state.borrow_mut();
            if let Err(e) = st.store.save_profile(&profile) {
                self.show_toast(&format!("Failed to save profile: {e}"));
                return;
            }
            st.profiles = st.store.list_profiles().unwrap_or_default();
            st.selected_profile_id = Some(pid);
            st.settings.last_profile_id = Some(pid);
            let _ = st.store.save_settings(&st.settings);
        }

        let pname_for_keyring = pname.clone();
        self.rt_handle.spawn(async move {
            store_profile_secrets(pid, &pname_for_keyring, &secrets).await;
        });

        self.view().nav_view.pop();
        self.refresh_ui();
        self.sync_tray();
        self.show_toast(&format!("Saved \"{pname}\""));
    }

    fn edit_profile(self: &Rc<Self>, id: Uuid) {
        let profile = self
            .state
            .borrow()
            .profiles
            .iter()
            .find(|p| p.id == id)
            .cloned();
        if let Some(p) = profile {
            self.open_profile_form(Some(p));
        }
    }

    fn duplicate_profile(&self, id: Uuid) {
        let mut st = self.state.borrow_mut();
        match st.store.duplicate_profile(id) {
            Ok(copy) => {
                st.profiles = st.store.list_profiles().unwrap_or_default();
                st.selected_profile_id = Some(copy.id);
                drop(st);
                self.refresh_ui();
                self.sync_tray();
                self.show_toast("Profile duplicated");
            }
            Err(e) => self.show_toast(&format!("Duplicate failed: {e}")),
        }
    }

    fn confirm_delete_profile(self: &Rc<Self>, id: Uuid) {
        let name = self
            .state
            .borrow()
            .profiles
            .iter()
            .find(|p| p.id == id)
            .map(|p| p.name.clone())
            .unwrap_or_else(|| "this profile".into());

        let dialog = adw::AlertDialog::builder()
            .heading("Delete Profile?")
            .body(format!("Remove \"{name}\" and its saved credentials?"))
            .build();
        dialog.add_responses(&[("cancel", "Cancel"), ("delete", "Delete")]);
        dialog.set_response_appearance("delete", adw::ResponseAppearance::Destructive);
        dialog.set_default_response(Some("cancel"));
        dialog.set_close_response("cancel");

        let c = Rc::clone(self);
        dialog.connect_response(None, move |_, resp| {
            if resp == "delete" {
                c.delete_profile(id);
            }
        });
        dialog.present(Some(&self.view().window));
    }

    fn delete_profile(&self, id: Uuid) {
        {
            let mut st = self.state.borrow_mut();
            if let Err(e) = st.store.delete_profile(id) {
                self.show_toast(&format!("Delete failed: {e}"));
                return;
            }
            st.profiles = st.store.list_profiles().unwrap_or_default();
            if st.selected_profile_id == Some(id) {
                st.selected_profile_id = st.profiles.first().map(|p| p.id);
                st.settings.last_profile_id = st.selected_profile_id;
                let _ = st.store.save_settings(&st.settings);
            }
        }
        self.rt_handle.spawn(async move {
            delete_all_profile_secrets(id).await;
        });
        self.refresh_ui();
        self.sync_tray();
        self.show_toast("Profile deleted");
    }

    fn go_home(&self) {
        self.view().split_view.set_show_sidebar(false);
        self.view().nav_view.pop_to_tag("main");
    }

    fn open_logs(self: &Rc<Self>) {
        self.view().split_view.set_show_sidebar(false);
        if self
            .view()
            .nav_view
            .visible_page()
            .and_then(|p| p.tag())
            .as_deref()
            == Some("logs")
        {
            return;
        }
        self.view().nav_view.pop_to_tag("main");
        let ui = self.view();
        let weak = Rc::downgrade(self);
        let weak_export = weak.clone();
        let weak_clear = weak.clone();
        let logs_page = LogsPage::new(
            Rc::new(move || {
                if let Some(c) = weak_export.upgrade() {
                    c.export_logs();
                }
            }),
            Rc::new(move || {
                if let Some(c) = weak_clear.upgrade() {
                    c.clear_logs();
                }
            }),
            Rc::new(move || {
                if let Some(c) = weak.upgrade() {
                    c.show_toast("Logs copied to clipboard");
                }
            }),
        );
        let page = logs_page.page.clone();
        ui.logs.replace(Some(logs_page));
        ui.nav_view.push(&page);
    }

    fn clear_logs(&self) {
        let mut st = self.state.borrow_mut();
        st.logs.clear();
        if let Some(logs) = self.view().logs.borrow().as_ref() {
            logs.set_logs(&st.logs);
        }
        self.view().nav_drawer.set_logs_count(0);
    }

    fn export_logs(self: &Rc<Self>) {
        let now = now_epoch_secs();
        let content = {
            let st = self.state.borrow();
            if st.logs.is_empty() {
                self.show_toast("No logs to export");
                return;
            }
            format_logs_for_export(&st.logs, env!("CARGO_PKG_VERSION"), now)
        };

        let default_name = format!("cat-vpn-logs-{}.log", format_utc_filename_timestamp(now));

        let log_filter = gtk4::FileFilter::new();
        log_filter.set_name(Some("Log Files (*.log, *.txt)"));
        log_filter.add_pattern("*.log");
        log_filter.add_pattern("*.txt");

        let all_filter = gtk4::FileFilter::new();
        all_filter.set_name(Some("All Files (*)"));
        all_filter.add_pattern("*");

        let filters = gio::ListStore::new::<gtk4::FileFilter>();
        filters.append(&log_filter);
        filters.append(&all_filter);

        let dialog = gtk4::FileDialog::builder()
            .title("Export Connection Logs")
            .modal(true)
            .initial_name(&default_name)
            .filters(&filters)
            .default_filter(&log_filter)
            .build();

        let c = Rc::clone(self);
        let ui = self.view();
        ui.file_dialogs.set(ui.file_dialogs.get() + 1);
        let parent = ui.window.clone();
        dialog.save(Some(&parent), gio::Cancellable::NONE, move |res| {
            ui.file_dialogs.set(ui.file_dialogs.get() - 1);
            let Ok(file) = res else {
                return;
            };
            let Some(path) = file.path() else {
                return;
            };
            match std::fs::write(&path, &content) {
                Ok(()) => {
                    let filename = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("logs.log");
                    c.show_toast(&format!("Logs exported to {filename}"));
                }
                Err(e) => {
                    c.show_toast(&format!("Export failed: {e}"));
                }
            }
        });
    }

    fn save_prompt_credentials(
        &self,
        pid: Uuid,
        kind: AuthPromptKind,
        username: &str,
        secret: &str,
    ) {
        let mut pname = String::from("VPN");
        if kind == AuthPromptKind::UserPass && !username.trim().is_empty() {
            let mut st = self.state.borrow_mut();
            if let Some(p) = st.profiles.iter_mut().find(|p| p.id == pid) {
                if let Some(ovpn) = p.openvpn_mut() {
                    ovpn.username = Some(username.trim().to_string());
                }
                pname = p.name.clone();
                let clone_p = p.clone();
                let _ = st.store.save_profile(&clone_p);
            }
        } else if let Some(p) = self.state.borrow().profiles.iter().find(|p| p.id == pid) {
            pname = p.name.clone();
        }

        let secret_owned = secret.to_string();
        if secret_owned.is_empty() {
            return;
        }
        self.rt_handle.spawn(async move {
            match kind {
                AuthPromptKind::UserPass => {
                    store_secret(
                        pid,
                        KIND_PASSWORD,
                        &format!("Cat VPN: {pname}"),
                        &secret_owned,
                    )
                    .await;
                }
                AuthPromptKind::PrivateKeyPassphrase => {
                    store_secret(
                        pid,
                        KIND_KEY_PASSPHRASE,
                        &format!("Cat VPN Key: {pname}"),
                        &secret_owned,
                    )
                    .await;
                }
                AuthPromptKind::OtpChallenge => {}
            }
        });
    }

    fn open_settings(self: &Rc<Self>) {
        self.view().split_view.set_show_sidebar(false);
        if self
            .view()
            .nav_view
            .visible_page()
            .and_then(|p| p.tag())
            .as_deref()
            == Some("settings")
        {
            return;
        }
        self.view().nav_view.pop_to_tag("main");

        let current = self.state.borrow().settings.clone();
        let c_save = Rc::downgrade(self);
        let tx_refresh = self.helper_tx.clone();
        let tx_install = self.helper_tx.clone();
        let tx_repair = self.helper_tx.clone();
        let tx_uninstall = self.helper_tx.clone();

        let sp = SettingsPage::new(
            &self.view().window,
            current,
            Rc::new(move |new_settings| {
                let Some(c_save) = c_save.upgrade() else {
                    return;
                };
                let mut st = c_save.state.borrow_mut();
                let tray_color_changed = st.desktop_theme.tray_appearance(st.settings.tray_icon)
                    != st.desktop_theme.tray_appearance(new_settings.tray_icon);
                st.settings = new_settings;
                apply_theme(st.settings.theme, Some(&st.desktop_theme));
                if let Err(e) = st.store.save_settings(&st.settings) {
                    warn!("Failed to save settings: {e}");
                }
                drop(st);
                if tray_color_changed {
                    c_save.sync_tray();
                }
            }),
            EngineActionCallbacks {
                on_refresh: Rc::new(move || {
                    let _ = tx_refresh.try_send(HelperCommand::ListEngines);
                }),
                on_install: Rc::new(move |id| {
                    let _ = tx_install.try_send(HelperCommand::InstallEngine(id));
                }),
                on_repair: Rc::new(move |id| {
                    let _ = tx_repair.try_send(HelperCommand::RepairEngine(id));
                }),
                on_uninstall: Rc::new(move |id| {
                    let _ = tx_uninstall.try_send(HelperCommand::UninstallEngine(id));
                }),
            },
        );
        let nav_page = sp.page.clone();
        self.view().settings.replace(Some(Rc::new(sp)));
        self.view().nav_view.push(&nav_page);
        let _ = self.helper_tx.try_send(HelperCommand::ListEngines);
    }

    fn open_about(&self) {
        let about = adw::AboutDialog::builder()
            .application_name("Cat VPN")
            .application_icon("io.github.catvpn")
            .version(env!("CARGO_PKG_VERSION"))
            .comments("Lightweight GTK4 + Libadwaita VPN client for OpenVPN and WireGuard.")
            .license_type(gtk4::License::MitX11)
            .build();
        about.present(Some(&self.view().window));
    }
}
