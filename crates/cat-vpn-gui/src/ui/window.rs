#[cfg(test)]
mod tests;
mod view;

use crate::dbus_client::{HelperCommand, HelperEvent};
use crate::desktop_theme::{detect_initial_theme_fast, DesktopTheme};
use crate::global_menu::{GlobalMenuCommand, GlobalMenuHandle};
use crate::i18n::{self, tr, trf};
use crate::secrets::{
    copy_profile_secrets, delete_all_profile_secrets, load_profile_secrets, store_profile_secrets,
    store_secret, SecretError, KIND_IKEV2_KEY_PASSPHRASE, KIND_IKEV2_PASSWORD, KIND_IKEV2_PSK,
    KIND_KEY_PASSPHRASE, KIND_PASSWORD,
};
use crate::traffic_history::TrafficHistory;
use crate::tray::{CatTray, TrayCommand, TrayProfileItem};
use crate::ui::auth_dialog::{
    present_auth_dialog, present_web_auth_dialog, ActiveAuthDialog, ActiveWebAuthDialog,
};
use crate::ui::logs_page::{format_logs_for_export, format_utc_filename_timestamp, LogsPage};
use crate::ui::main_page::{partition_profiles, MainPage, MainPageCallbacks};
use crate::ui::nav_drawer::{NavDrawer, NavDrawerCallbacks};
use crate::ui::profile_form::build_profile_form_page;
use crate::ui::settings_page::{apply_theme, EngineActionCallbacks, SettingsPage};
use cat_vpn_core::{
    extract_profile_openvpn_secrets, import_profile_file, now_epoch_secs,
    ovpn_has_keyring_placeholders, validate_auth_url, AppSettings, AuthMode, AuthPromptKind,
    AuthPromptRequest, ConnectRequest, ConnectionState, EngineStatusInfo, IkeV2AuthMode, LogEntry,
    ProfileSource, ProfileStore, StatusSnapshot, VpnProfile, VpnProtocol,
};
use gtk4::gio;
use gtk4::glib;
use gtk4::prelude::*;
use ksni::Handle as TrayHandle;
use libadwaita as adw;
use libadwaita::prelude::*;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::rc::Rc;
use tracing::{error, warn};
use uuid::Uuid;
use view::WindowUi;
use zeroize::Zeroize;

const MAX_LOG_LINES: usize = 2000;

struct ControllerState {
    store: ProfileStore,
    profiles: Vec<VpnProfile>,
    expanded_profile_id: Option<Uuid>,
    settings: AppSettings,
    desktop_theme: DesktopTheme,
    sessions: BTreeMap<u64, StatusSnapshot>,
    status: StatusSnapshot,
    logs: VecDeque<LogEntry>,
    uptime_timer: Option<glib::SourceId>,
    pending_auth_prompts: VecDeque<AuthPromptRequest>,
    engines: Option<Vec<EngineStatusInfo>>,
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
    active_web_auth_dialog: RefCell<Option<ActiveWebAuthDialog>>,
    active_web_auth_session: Cell<Option<u64>>,
    active_auth_dialog: RefCell<Option<ActiveAuthDialog>>,
    active_auth_session: Cell<Option<u64>>,
    language_rebuild_pending: Cell<bool>,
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

        let state = RefCell::new(ControllerState {
            store,
            profiles,
            expanded_profile_id: None,
            settings,
            desktop_theme: initial_desktop_theme,
            sessions: BTreeMap::new(),
            status: StatusSnapshot::default(),
            logs: VecDeque::new(),
            uptime_timer: None,
            pending_auth_prompts: VecDeque::new(),
            engines: None,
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
            active_web_auth_session: Cell::new(None),
            active_auth_dialog: RefCell::default(),
            active_auth_session: Cell::new(None),
            language_rebuild_pending: Cell::new(false),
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
                    let pref = c.state.borrow().settings.theme;
                    apply_theme(pref, Some(&next_theme));
                    c.state.borrow_mut().desktop_theme = next_theme;
                }
            });
        }

        // Migrate any legacy plaintext OpenVPN keys into the OS keyring before startup auto-connect.
        ctrl.migrate_legacy_openvpn_secrets_and_autoconnect();

        ctrl
    }

    fn migrate_legacy_openvpn_secrets_and_autoconnect(self: &Rc<Self>) {
        let mut pending_migrations: Vec<(VpnProfile, HashMap<String, Option<String>>)> = Vec::new();
        {
            let st = self.state.borrow();
            for profile in &st.profiles {
                if profile.protocol != VpnProtocol::OpenVpn {
                    continue;
                }
                let mut migrated = profile.clone();
                let extracted = extract_profile_openvpn_secrets(&mut migrated);
                if !extracted.is_empty() {
                    let secret_opts = extracted.into_iter().map(|(k, v)| (k, Some(v))).collect();
                    pending_migrations.push((migrated, secret_opts));
                }
            }
        }

        if pending_migrations.is_empty() {
            let startup_profiles = startup_auto_connect_ids(&self.state.borrow().profiles);
            for pid in startup_profiles {
                self.connect_profile_with_mode(pid, true);
            }
            return;
        }

        let (tx, rx) = async_channel::bounded::<Vec<(VpnProfile, Result<(), SecretError>)>>(1);
        self.rt_handle.spawn(async move {
            let mut results = Vec::with_capacity(pending_migrations.len());
            for (profile, mut secret_opts) in pending_migrations {
                let res = store_profile_secrets(profile.id, &profile.name, &secret_opts).await;
                for s in secret_opts.values_mut().flatten() {
                    s.zeroize();
                }
                results.push((profile, res));
            }
            let _ = tx.send(results).await;
        });

        let c = Rc::clone(self);
        glib::spawn_future_local(async move {
            if let Ok(results) = rx.recv().await {
                let mut migrated_count = 0_usize;
                let mut first_err: Option<String> = None;
                {
                    let mut st = c.state.borrow_mut();
                    for (profile, res) in results {
                        match res {
                            Ok(()) => {
                                if let Err(e) = st.store.save_profile(&profile) {
                                    warn!("Failed to rewrite migrated profile {}: {e}", profile.id);
                                } else {
                                    migrated_count += 1;
                                }
                            }
                            Err(e) => {
                                warn!(
                                    "Skipping plaintext key cleanup for '{}' because keyring save failed: {e}",
                                    profile.name
                                );
                                if first_err.is_none() {
                                    first_err = Some(e.to_string());
                                }
                            }
                        }
                    }
                    if migrated_count > 0 {
                        st.profiles = st.store.list_profiles().unwrap_or_default();
                    }
                }
                if migrated_count > 0 {
                    c.record_log(LogEntry {
                        timestamp_secs: now_epoch_secs(),
                        level: "INFO".into(),
                        message: format!(
                            "Migrated OpenVPN keys for {migrated_count} profile(s) to system keyring"
                        ),
                    });
                    c.refresh_ui();
                    c.sync_tray();
                }
                if let Some(err) = first_err {
                    let msg = trf!("keyring-migration-warning", error = err);
                    c.record_log(LogEntry {
                        timestamp_secs: now_epoch_secs(),
                        level: "WARN".into(),
                        message: msg.clone(),
                    });
                    c.show_toast(&msg);
                }
            }
            let startup_profiles = startup_auto_connect_ids(&c.state.borrow().profiles);
            for pid in startup_profiles {
                c.connect_profile_with_mode(pid, true);
            }
        });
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
            let toast = adw::Toast::builder()
                .title(glib::markup_escape_text(msg))
                .timeout(3)
                .build();
            ui.toast_overlay.add_toast(toast);
        }
    }

    fn refresh_ui(&self) {
        let Some(ui) = self.ui.borrow().clone() else {
            return;
        };
        let st = self.state.borrow();
        ui.main_page
            .update_profiles(&st.profiles, st.expanded_profile_id, &st.sessions);
        drop(st);
        self.refresh_status();
    }

    fn refresh_status(&self) {
        if !self.page_is_visible("main") {
            return;
        }
        let st = self.state.borrow();
        self.view()
            .main_page
            .update_status(&st.status, now_epoch_secs());
    }

    fn sync_tray(&self) {
        let st = self.state.borrow();
        let primary = st
            .sessions
            .values()
            .max_by_key(|s| (u8::from(s.state.is_active()), s.session_id))
            .cloned()
            .unwrap_or_else(|| st.status.clone());
        let state = primary.state;
        let connected_count = st
            .sessions
            .values()
            .filter(|s| s.state == ConnectionState::Connected)
            .count();
        let active_names: Vec<String> = st
            .sessions
            .values()
            .filter(|s| s.state.is_active())
            .filter_map(|s| s.profile_name.clone())
            .collect();
        let active_name = if active_names.is_empty() {
            None
        } else {
            Some(active_names.join(" + "))
        };
        let visible = self.visible();
        let items = ordered_tray_profile_items(&st.profiles, &st.sessions);
        drop(st);

        if let Some(handle) = self.tray_handle.clone() {
            let items_tray = items.clone();
            self.rt_handle.spawn(async move {
                handle
                    .update(move |tray| {
                        tray.state = state;
                        tray.connected_count = connected_count;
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

    fn schedule_next_auth_prompt(self: &Rc<Self>) {
        let weak = Rc::downgrade(self);
        glib::idle_add_local_once(move || {
            let Some(ctrl) = weak.upgrade() else {
                return;
            };
            if ctrl.active_auth_dialog.borrow().is_some() {
                return;
            }
            let next = ctrl.state.borrow_mut().pending_auth_prompts.pop_front();
            if let Some(req) = next {
                ctrl.present_auth_prompt(req);
            }
        });
    }

    fn on_auth_dialog_closed(self: &Rc<Self>, dialog: &adw::Dialog) {
        let removed = self
            .active_auth_dialog
            .borrow_mut()
            .take_if(|active| active.is_same_dialog(dialog))
            .is_some();
        if !removed {
            return;
        }
        self.active_auth_session.set(None);
        self.schedule_next_auth_prompt();
        if !self.visible() && self.active_web_auth_dialog.borrow().is_none() {
            self.schedule_release();
        }
    }

    fn on_web_auth_dialog_closed(self: &Rc<Self>, dialog: &adw::Dialog) {
        let removed = self
            .active_web_auth_dialog
            .borrow_mut()
            .take_if(|active| active.is_same_dialog(dialog))
            .is_some();
        if !removed {
            return;
        }
        self.active_web_auth_session.set(None);
        if !self.visible() && self.active_auth_dialog.borrow().is_none() {
            self.schedule_release();
        }
    }

    fn dismiss_active_auth_dialog(self: &Rc<Self>) {
        let dlg = self.active_auth_dialog.borrow_mut().take();
        if let Some(dlg) = dlg {
            self.active_auth_session.set(None);
            dlg.force_close_without_cancel();
            self.schedule_next_auth_prompt();
        }
    }

    fn present_auth_prompt(self: &Rc<Self>, req: AuthPromptRequest) {
        if !self.visible() {
            self.present();
        }
        let session_id = req.session_id;
        let active_pid = {
            let st = self.state.borrow();
            st.sessions
                .get(&session_id)
                .and_then(|s| s.profile_id.as_deref())
                .and_then(|s| Uuid::parse_str(s).ok())
                .or_else(|| {
                    (session_id == 0 && st.sessions.len() == 1)
                        .then(|| {
                            st.sessions
                                .values()
                                .next()
                                .and_then(|s| s.profile_id.as_deref())
                                .and_then(|s| Uuid::parse_str(s).ok())
                        })
                        .flatten()
                })
        };
        let tx = self.helper_tx.clone();
        let tx_cancel = self.helper_tx.clone();
        let c_save = Rc::clone(self);
        let c_closed = Rc::downgrade(self);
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
                    session_id,
                    request_id,
                    username,
                    secret,
                });
            }),
            Rc::new(move || {
                let _ = tx_cancel.try_send(HelperCommand::DisconnectSession(session_id));
            }),
            Rc::new(move |dlg| {
                if let Some(c) = c_closed.upgrade() {
                    c.on_auth_dialog_closed(dlg);
                }
            }),
        );
        *self.active_auth_dialog.borrow_mut() = Some(dlg);
        self.active_auth_session.set(Some(session_id));
    }

    fn maybe_mark_profile_web_sso(&self, target_id: Option<Uuid>) {
        let updated = {
            let mut st = self.state.borrow_mut();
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

    fn handle_web_auth(self: &Rc<Self>, session_id: u64, url: String) {
        self.dismiss_active_auth_dialog();
        let (profile_id, session_name) = {
            let st = self.state.borrow();
            let snap = st.sessions.get(&session_id);
            let profile_id = snap
                .and_then(|s| s.profile_id.as_deref())
                .and_then(|s| Uuid::parse_str(s).ok());
            let name = snap
                .map(|s| resolve_session_name(s, &st.profiles))
                .unwrap_or_else(|| "VPN".to_owned());
            (profile_id, name)
        };
        self.maybe_mark_profile_web_sso(profile_id);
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
        let c_closed = Rc::downgrade(self);
        let dlg = present_web_auth_dialog(
            &self.view().window,
            &url,
            Rc::new(move |u| c_open.open_browser_url(&u)),
            Rc::new(move || c_copied.show_toast(&tr("sign-in-url-copied"))),
            Rc::new(move || {
                let _ = c_cancel
                    .helper_tx
                    .try_send(HelperCommand::DisconnectSession(session_id));
            }),
            Rc::new(move |dlg| {
                if let Some(c) = c_closed.upgrade() {
                    c.on_web_auth_dialog_closed(dlg);
                }
            }),
        );
        *self.active_web_auth_dialog.borrow_mut() = Some(dlg);
        self.active_web_auth_session.set(Some(session_id));

        if self.state.borrow().settings.notifications && !self.view().window.is_active() {
            self.send_notification(
                session_id,
                &tr("notification-sign-in"),
                &trf!("notification-sign-in-body", name = session_name.as_str()),
            );
        }
    }

    fn apply_sessions(self: &Rc<Self>, snapshots: Vec<StatusSnapshot>, notify: bool) {
        let new_map: BTreeMap<u64, StatusSnapshot> = snapshots
            .into_iter()
            .map(|snapshot| (snapshot.session_id, snapshot))
            .collect();
        let had_prompt = self.active_auth_dialog.borrow().is_some()
            || self.active_web_auth_dialog.borrow().is_some();
        let (old_map, old_state, notifications_enabled) = {
            let st = self.state.borrow();
            (
                st.sessions.clone(),
                st.status.state,
                st.settings.notifications,
            )
        };
        self.state.borrow_mut().pending_auth_prompts.retain(|req| {
            new_map.get(&req.session_id).is_some_and(|s| {
                matches!(
                    s.state,
                    ConnectionState::Connecting | ConnectionState::Reconnecting
                )
            })
        });

        if let Some(sid) = self.active_web_auth_session.get() {
            let still_waiting = new_map
                .get(&sid)
                .is_some_and(|s| s.state == ConnectionState::WaitingForBrowserAuth);
            if !still_waiting {
                if let Some(dlg) = self.active_web_auth_dialog.borrow_mut().take() {
                    dlg.force_close();
                }
                self.active_web_auth_session.set(None);
            }
        }
        if let Some(sid) = self.active_auth_session.get() {
            let finished = new_map.get(&sid).is_none_or(|s| {
                matches!(
                    s.state,
                    ConnectionState::Connected
                        | ConnectionState::WaitingForBrowserAuth
                        | ConnectionState::Disconnected
                        | ConnectionState::Error
                )
            });
            if finished {
                self.dismiss_active_auth_dialog();
            }
        }

        let tray_changed = old_map.len() != new_map.len()
            || old_map.iter().any(|(id, old)| {
                new_map
                    .get(id)
                    .map(|new| (new.state, new.profile_name.as_deref()))
                    != Some((old.state, old.profile_name.as_deref()))
            });
        let profiles_changed = tray_changed
            || old_map.iter().any(|(id, old)| {
                new_map
                    .get(id)
                    .is_none_or(|new| new.profile_id != old.profile_id)
            });

        let keep_expanded = self.state.borrow().expanded_profile_id.filter(|pid| {
            let pid_str = pid.to_string();
            new_map.values().any(|s| {
                s.state == ConnectionState::Connected
                    && s.profile_id.as_deref() == Some(pid_str.as_str())
            })
        });
        let expanded_id = {
            let st = self.state.borrow();
            new_map
                .values()
                .rev()
                .filter(|session| {
                    session.state == ConnectionState::Connected
                        && old_map
                            .get(&session.session_id)
                            .is_none_or(|old| old.state != ConnectionState::Connected)
                })
                .filter_map(|session| Uuid::parse_str(session.profile_id.as_deref()?).ok())
                .find(|id| st.profiles.iter().any(|profile| profile.id == *id))
                .or(keep_expanded)
        };
        let status = focused_status(&new_map, expanded_id);
        let state_changed = status.state != old_state || profiles_changed;

        let notifications = if notify && notifications_enabled {
            let st = self.state.borrow();
            session_notifications(&old_map, &new_map, &st.profiles)
        } else {
            Vec::new()
        };

        {
            let mut st = self.state.borrow_mut();
            let mut updated_profiles = Vec::new();
            for (sid, snap) in &new_map {
                if snap.state != ConnectionState::Connected {
                    continue;
                }
                let newly_connected = old_map
                    .get(sid)
                    .is_none_or(|old| old.state != ConnectionState::Connected);
                if !newly_connected {
                    continue;
                }
                let Some(pid) = snap
                    .profile_id
                    .as_deref()
                    .and_then(|s| Uuid::parse_str(s).ok())
                else {
                    continue;
                };
                let connected_ts = snap.connected_since_epoch.unwrap_or_else(now_epoch_secs);
                if let Some(profile) = st.profiles.iter_mut().find(|p| p.id == pid) {
                    if profile
                        .last_connected_at
                        .is_none_or(|prev| connected_ts > prev)
                    {
                        profile.last_connected_at = Some(connected_ts);
                        updated_profiles.push(profile.clone());
                    }
                }
            }
            for profile in updated_profiles {
                if let Err(e) = st.store.save_profile(&profile) {
                    warn!("Failed to save last_connected_at for {}: {e}", profile.id);
                }
            }
            st.sessions = new_map;
            st.status = status.clone();
            st.expanded_profile_id = expanded_id;
        }

        // Status and byte-count events must not destroy profile rows or open menus.
        let changed = self
            .history
            .borrow_mut()
            .update(&status, std::time::Instant::now());
        if profiles_changed {
            self.refresh_ui();
        } else {
            self.refresh_status();
        }
        if changed && self.page_is_visible("main") {
            self.view().main_page.refresh_traffic();
        }
        if state_changed {
            self.sync_uptime_timer();
        }
        if tray_changed {
            self.sync_tray();
        }

        for (session_id, title, body) in notifications {
            self.send_notification(session_id, &title, &body);
        }

        // A sign-in can finish in the browser while the GUI is hidden.
        if had_prompt
            && !self.visible()
            && self.active_auth_dialog.borrow().is_none()
            && self.active_web_auth_dialog.borrow().is_none()
        {
            self.schedule_release();
        }
    }

    fn handle_helper_event(self: &Rc<Self>, evt: HelperEvent) {
        match evt {
            HelperEvent::SessionsChanged(sessions) => {
                self.apply_sessions(sessions, true);
            }
            HelperEvent::InitialSessions(sessions) => {
                self.apply_sessions(sessions, false);
            }
            HelperEvent::StatusChanged(snapshot) => {
                let snapshots = if snapshot.session_id == 0
                    && snapshot.state == ConnectionState::Disconnected
                {
                    Vec::new()
                } else {
                    vec![snapshot]
                };
                self.apply_sessions(snapshots, true);
            }
            HelperEvent::SessionWebAuthRequired { session_id, url } => {
                self.handle_web_auth(session_id, url);
            }
            HelperEvent::AuthPromptRequired(req) => {
                if self.active_auth_dialog.borrow().is_some() {
                    self.state.borrow_mut().pending_auth_prompts.push_back(req);
                } else {
                    self.present_auth_prompt(req);
                }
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
                let was_active = self
                    .state
                    .borrow()
                    .sessions
                    .values()
                    .any(|s| s.state.is_active());
                if was_active {
                    let error = tr("helper-lost");
                    let updated: Vec<StatusSnapshot> = self
                        .state
                        .borrow()
                        .sessions
                        .values()
                        .map(|s| {
                            let mut s = s.clone();
                            if s.state.is_active() {
                                s.state = ConnectionState::Error;
                                s.connected_since_epoch = None;
                                s.auth_url = None;
                                s.error_message = Some(error.clone());
                            }
                            s
                        })
                        .collect();
                    self.apply_sessions(updated, false);
                    self.show_toast(&tr("helper-disconnected"));
                }
            }
            HelperEvent::EnginesLoaded(engines) => {
                self.state.borrow_mut().engines = Some(engines.clone());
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
            TrayCommand::DisconnectAll => self.disconnect_all(),
            TrayCommand::ToggleProfile(id) => self.toggle_profile(id),
            TrayCommand::Quit => self.quit_app(),
        }
    }

    fn handle_global_menu_command(self: &Rc<Self>, cmd: GlobalMenuCommand) {
        match cmd {
            GlobalMenuCommand::ImportProfile => {
                self.present();
                self.prompt_import_profile();
            }
            GlobalMenuCommand::AddManual => {
                self.present();
                self.open_profile_form(None);
            }
            GlobalMenuCommand::DisconnectAll => self.disconnect_all(),
            GlobalMenuCommand::ToggleProfile(id) => self.toggle_profile(id),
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
            if st.sessions.values().any(|s| s.state.is_active()) {
                let _ = self.helper_tx.try_send(HelperCommand::Disconnect);
            }
        }
        self.app.quit();
    }

    fn send_notification(&self, session_id: u64, title: &str, body: &str) {
        let notif = gio::Notification::new(title);
        notif.set_body(Some(body));
        let id = notification_id_for_session(session_id);
        self.app.send_notification(Some(&id), &notif);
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
                self.show_toast(&trf!("unsafe-auth-url", error = e.to_string()));
            }
        }
    }

    fn active_session_for_profile(&self, id: Uuid) -> Option<u64> {
        let id_str = id.to_string();
        let st = self.state.borrow();
        st.sessions
            .values()
            .filter(|s| s.state.is_active() && s.profile_id.as_deref() == Some(id_str.as_str()))
            .max_by_key(|s| s.session_id)
            .map(|s| s.session_id)
    }

    fn disconnect_all(&self) {
        if self
            .state
            .borrow()
            .sessions
            .values()
            .any(|s| s.state.is_active())
        {
            let _ = self.helper_tx.try_send(HelperCommand::Disconnect);
        }
    }

    fn toggle_details(self: &Rc<Self>, id: Uuid) {
        let status = {
            let mut st = self.state.borrow_mut();
            if st.expanded_profile_id == Some(id) {
                st.expanded_profile_id = None;
            } else {
                let id_str = id.to_string();
                let connected = st.sessions.values().any(|s| {
                    s.state == ConnectionState::Connected
                        && s.profile_id.as_deref() == Some(id_str.as_str())
                });
                if !connected {
                    return;
                }
                st.expanded_profile_id = Some(id);
            }
            st.status = focused_status(&st.sessions, st.expanded_profile_id);
            st.status.clone()
        };
        self.history
            .borrow_mut()
            .update(&status, std::time::Instant::now());
        self.refresh_ui();
        self.sync_uptime_timer();
        self.sync_tray();
    }

    fn toggle_profile(self: &Rc<Self>, id: Uuid) {
        if let Some(session_id) = self.active_session_for_profile(id) {
            let _ = self
                .helper_tx
                .try_send(HelperCommand::DisconnectSession(session_id));
        } else {
            self.connect_profile(id);
        }
    }

    fn connect_profile(self: &Rc<Self>, id: Uuid) {
        self.connect_profile_with_mode(id, false);
    }

    fn connect_profile_with_mode(self: &Rc<Self>, id: Uuid, is_startup_auto_connect: bool) {
        let (mut req, requires_keyring) = {
            let st = self.state.borrow();
            let Some(p) = st.profiles.iter().find(|p| p.id == id) else {
                self.show_toast(&tr("profile-not-found"));
                return;
            };
            let mut req = ConnectRequest::from_profile(p);
            req.is_startup_auto_connect = is_startup_auto_connect;
            (req, profile_requires_keyring(p))
        };

        let helper_tx = self.helper_tx.clone();
        let (err_tx, err_rx) = async_channel::bounded::<SecretError>(1);
        self.rt_handle.spawn(async move {
            match load_profile_secrets(id, req.protocol).await {
                Ok(secrets) => {
                    req.secrets = secrets;
                    let _ = helper_tx.send(HelperCommand::Connect(Box::new(req))).await;
                }
                Err(err) => {
                    let _ = err_tx.send(err).await;
                    if !requires_keyring {
                        let _ = helper_tx.send(HelperCommand::Connect(Box::new(req))).await;
                    }
                }
            }
        });

        let c = Rc::clone(self);
        glib::spawn_future_local(async move {
            if let Ok(err) = err_rx.recv().await {
                let msg = trf!("keyring-load-failed", error = err.to_string());
                c.record_log(LogEntry {
                    timestamp_secs: now_epoch_secs(),
                    level: "WARN".into(),
                    message: msg.clone(),
                });
                c.show_toast(&msg);
            }
        });
    }

    fn prompt_import_profile(self: &Rc<Self>) {
        let filter = gtk4::FileFilter::new();
        filter.set_name(Some(&tr("vpn-profiles-filter")));
        for protocol in VpnProtocol::all_supported() {
            for ext in protocol.capabilities().import_extensions {
                filter.add_suffix(ext);
            }
        }
        let filters = gio::ListStore::new::<gtk4::FileFilter>();
        filters.append(&filter);

        let dialog = gtk4::FileDialog::builder()
            .title(tr("import-file"))
            .accept_label(tr("open-file"))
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
                    let warnings = imported.warnings;
                    if imported.secrets.is_empty() {
                        c.finish_import_profile(profile, warnings);
                    } else {
                        let pid = profile.id;
                        let pname_for_keyring = profile.name.clone();
                        let mut secret_opts: HashMap<String, Option<String>> = imported
                            .secrets
                            .into_iter()
                            .map(|(k, v)| (k, Some(v)))
                            .collect();
                        let (tx, rx) = async_channel::bounded::<Result<(), SecretError>>(1);
                        c.rt_handle.spawn(async move {
                            let res =
                                store_profile_secrets(pid, &pname_for_keyring, &secret_opts).await;
                            for s in secret_opts.values_mut().flatten() {
                                s.zeroize();
                            }
                            let _ = tx.send(res).await;
                        });
                        let c_done = Rc::clone(&c);
                        glib::spawn_future_local(async move {
                            match rx.recv().await {
                                Ok(Ok(())) => c_done.finish_import_profile(profile, warnings),
                                Ok(Err(err)) => {
                                    let msg = trf!("keyring-save-failed", error = err.to_string());
                                    c_done.record_log(LogEntry {
                                        timestamp_secs: now_epoch_secs(),
                                        level: "WARN".into(),
                                        message: msg.clone(),
                                    });
                                    c_done.show_toast(&msg);
                                }
                                Err(_) => {}
                            }
                        });
                    }
                }
                Err(e) => {
                    c.show_toast(&trf!("import-failed", error = e.to_string()));
                }
            }
        });
    }

    fn finish_import_profile(&self, profile: VpnProfile, warnings: Vec<String>) {
        let pname = profile.name.clone();
        {
            let mut st = self.state.borrow_mut();
            if let Err(e) = st.store.save_profile(&profile) {
                self.show_toast(&trf!("save-failed", error = e.to_string()));
                return;
            }
            st.profiles = st.store.list_profiles().unwrap_or_default();
        }
        for w in &warnings {
            self.record_log(LogEntry {
                timestamp_secs: now_epoch_secs(),
                level: "WARN".into(),
                message: format!("[{pname}] {w}"),
            });
        }
        self.refresh_ui();
        self.sync_tray();
        if warnings.is_empty() {
            self.show_toast(&trf!("imported-profile", name = pname.as_str()));
        } else {
            self.show_toast(&trf!(
                "imported-profile-with-warnings",
                name = pname.as_str()
            ));
        }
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
        self: &Rc<Self>,
        profile: VpnProfile,
        mut secrets: HashMap<String, Option<String>>,
    ) {
        if secrets.is_empty() {
            self.finish_save_profile(profile);
            return;
        }

        let pid = profile.id;
        let pname_for_keyring = profile.name.clone();
        let (tx, rx) = async_channel::bounded::<Result<(), SecretError>>(1);
        self.rt_handle.spawn(async move {
            let res = store_profile_secrets(pid, &pname_for_keyring, &secrets).await;
            for s in secrets.values_mut().flatten() {
                s.zeroize();
            }
            let _ = tx.send(res).await;
        });

        let c = Rc::clone(self);
        glib::spawn_future_local(async move {
            match rx.recv().await {
                Ok(Ok(())) => c.finish_save_profile(profile),
                Ok(Err(err)) => {
                    let msg = trf!("keyring-save-failed", error = err.to_string());
                    c.record_log(LogEntry {
                        timestamp_secs: now_epoch_secs(),
                        level: "WARN".into(),
                        message: msg.clone(),
                    });
                    c.show_toast(&msg);
                }
                Err(_) => {}
            }
        });
    }

    fn finish_save_profile(&self, profile: VpnProfile) {
        let pname = profile.name.clone();
        {
            let mut st = self.state.borrow_mut();
            if let Err(e) = st.store.save_profile(&profile) {
                self.show_toast(&trf!("save-profile-failed", error = e.to_string()));
                return;
            }
            st.profiles = st.store.list_profiles().unwrap_or_default();
        }
        if let Some(ui) = self.ui.borrow().as_ref() {
            if ui.nav_view.visible_page().and_then(|p| p.tag()).as_deref() == Some("profile_form") {
                ui.nav_view.pop();
            }
        }
        self.refresh_ui();
        self.sync_tray();
        self.show_toast(&trf!("saved-profile", name = pname.as_str()));
    }

    fn toggle_pin(&self, id: Uuid) {
        let updated = {
            let mut st = self.state.borrow_mut();
            let Some(mut profile) = st.profiles.iter().find(|p| p.id == id).cloned() else {
                return;
            };
            profile.pinned = !profile.pinned;
            profile.updated_at = now_epoch_secs();
            if let Err(e) = st.store.save_profile(&profile) {
                drop(st);
                self.show_toast(&trf!("save-profile-failed", error = e.to_string()));
                return;
            }
            if let Some(slot) = st.profiles.iter_mut().find(|p| p.id == id) {
                *slot = profile;
            }
            true
        };
        if updated {
            self.refresh_ui();
            self.sync_tray();
        }
    }

    fn toggle_auto_connect(&self, id: Uuid) {
        let updated = {
            let mut st = self.state.borrow_mut();
            let Some(mut profile) = st.profiles.iter().find(|p| p.id == id).cloned() else {
                return;
            };
            profile.policy.auto_connect_on_startup = !profile.policy.auto_connect_on_startup;
            profile.updated_at = now_epoch_secs();
            if let Err(e) = st.store.save_profile(&profile) {
                drop(st);
                self.show_toast(&trf!("save-profile-failed", error = e.to_string()));
                return;
            }
            if let Some(slot) = st.profiles.iter_mut().find(|p| p.id == id) {
                *slot = profile;
            }
            true
        };
        if updated {
            self.refresh_ui();
        }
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

    fn duplicate_profile(self: &Rc<Self>, id: Uuid) {
        let mut st = self.state.borrow_mut();
        match st.store.duplicate_profile(id) {
            Ok(copy) => {
                st.profiles = st.store.list_profiles().unwrap_or_default();
                drop(st);
                self.refresh_ui();
                self.sync_tray();
                self.show_toast(&tr("profile-duplicated"));

                let copy_id = copy.id;
                let copy_name = copy.name.clone();
                let copy_proto = copy.protocol;
                let (tx, rx) = async_channel::bounded::<Result<(), SecretError>>(1);
                self.rt_handle.spawn(async move {
                    let res = copy_profile_secrets(id, copy_id, &copy_name, copy_proto).await;
                    let _ = tx.send(res).await;
                });
                let c = Rc::clone(self);
                glib::spawn_future_local(async move {
                    if let Ok(Err(err)) = rx.recv().await {
                        let msg = trf!("keyring-save-failed", error = err.to_string());
                        c.record_log(LogEntry {
                            timestamp_secs: now_epoch_secs(),
                            level: "WARN".into(),
                            message: msg.clone(),
                        });
                        c.show_toast(&msg);
                    }
                });
            }
            Err(e) => self.show_toast(&trf!("duplicate-failed", error = e.to_string())),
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
            .unwrap_or_else(|| tr("this-profile"));

        let dialog = adw::AlertDialog::builder()
            .heading(tr("delete-profile-title"))
            .body(trf!("delete-profile-body", name = name))
            .build();
        dialog.add_responses(&[("cancel", &tr("cancel")), ("delete", &tr("delete"))]);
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
                self.show_toast(&trf!("delete-failed", error = e.to_string()));
                return;
            }
            st.profiles = st.store.list_profiles().unwrap_or_default();
            if st.expanded_profile_id == Some(id) {
                st.expanded_profile_id = None;
            }
        }
        self.rt_handle.spawn(async move {
            if let Err(err) = delete_all_profile_secrets(id).await {
                warn!("Failed to delete keyring secrets for profile {id}: {err}");
            }
        });
        self.refresh_ui();
        self.sync_tray();
        self.show_toast(&tr("profile-deleted"));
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
                    c.show_toast(&tr("logs-copied"));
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
                self.show_toast(&tr("no-logs-to-export"));
                return;
            }
            format_logs_for_export(&st.logs, env!("CARGO_PKG_VERSION"), now)
        };

        let default_name = format!("cat-vpn-logs-{}.log", format_utc_filename_timestamp(now));

        let log_filter = gtk4::FileFilter::new();
        log_filter.set_name(Some(&tr("log-files-filter")));
        log_filter.add_pattern("*.log");
        log_filter.add_pattern("*.txt");

        let all_filter = gtk4::FileFilter::new();
        all_filter.set_name(Some(&tr("all-files-filter")));
        all_filter.add_pattern("*");

        let filters = gio::ListStore::new::<gtk4::FileFilter>();
        filters.append(&log_filter);
        filters.append(&all_filter);

        let dialog = gtk4::FileDialog::builder()
            .title(tr("export-connection-logs"))
            .accept_label(tr("save-file"))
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
                    c.show_toast(&trf!("logs-exported", filename = filename));
                }
                Err(e) => {
                    c.show_toast(&trf!("export-failed", error = e.to_string()));
                }
            }
        });
    }

    fn save_prompt_credentials(
        self: &Rc<Self>,
        pid: Uuid,
        kind: AuthPromptKind,
        username: &str,
        secret: &str,
    ) {
        let mut pname = String::from("VPN");
        let mut protocol = VpnProtocol::OpenVpn;
        let mut ikev2_auth_mode = IkeV2AuthMode::EapMschapv2;
        {
            let mut st = self.state.borrow_mut();
            let mut should_save = false;
            let mut updated_clone = None;
            if let Some(p) = st.profiles.iter_mut().find(|p| p.id == pid) {
                pname = p.name.clone();
                protocol = p.protocol;
                if let Some(ike) = p.ikev2() {
                    ikev2_auth_mode = ike.auth_mode;
                }
                if kind == AuthPromptKind::UserPass && !username.trim().is_empty() {
                    if let Some(ovpn) = p.openvpn_mut() {
                        ovpn.username = Some(username.trim().to_string());
                        should_save = true;
                    } else if let Some(ike) = p.ikev2_mut() {
                        ike.username = Some(username.trim().to_string());
                        should_save = true;
                    }
                } else if kind == AuthPromptKind::PrivateKeyPassphrase
                    && protocol == VpnProtocol::IkeV2
                    && ikev2_auth_mode == IkeV2AuthMode::Psk
                    && !secret.is_empty()
                {
                    if let Some(ike) = p.ikev2_mut() {
                        ike.has_psk = true;
                        should_save = true;
                    }
                }
                if should_save {
                    updated_clone = Some(p.clone());
                }
            }
            if let Some(clone_p) = updated_clone {
                let _ = st.store.save_profile(&clone_p);
            }
        }

        let mut secret_owned = secret.to_string();
        if secret_owned.is_empty() || kind == AuthPromptKind::OtpChallenge {
            secret_owned.zeroize();
            return;
        }
        let (secret_kind, label) = match (protocol, kind) {
            (VpnProtocol::IkeV2, AuthPromptKind::UserPass) => {
                (KIND_IKEV2_PASSWORD, format!("Cat VPN: {pname}"))
            }
            (VpnProtocol::IkeV2, AuthPromptKind::PrivateKeyPassphrase)
                if ikev2_auth_mode == IkeV2AuthMode::Psk =>
            {
                (KIND_IKEV2_PSK, format!("Cat VPN PSK: {pname}"))
            }
            (VpnProtocol::IkeV2, AuthPromptKind::PrivateKeyPassphrase) => {
                (KIND_IKEV2_KEY_PASSPHRASE, format!("Cat VPN Key: {pname}"))
            }
            (_, AuthPromptKind::UserPass) => (KIND_PASSWORD, format!("Cat VPN: {pname}")),
            (_, AuthPromptKind::PrivateKeyPassphrase) => {
                (KIND_KEY_PASSPHRASE, format!("Cat VPN Key: {pname}"))
            }
            (_, AuthPromptKind::OtpChallenge) => {
                secret_owned.zeroize();
                return;
            }
        };
        let (tx, rx) = async_channel::bounded::<Result<(), SecretError>>(1);
        self.rt_handle.spawn(async move {
            let res = store_secret(pid, secret_kind, &label, &secret_owned).await;
            secret_owned.zeroize();
            let _ = tx.send(res).await;
        });
        let c = Rc::clone(self);
        glib::spawn_future_local(async move {
            if let Ok(Err(err)) = rx.recv().await {
                let msg = trf!("keyring-save-failed", error = err.to_string());
                c.record_log(LogEntry {
                    timestamp_secs: now_epoch_secs(),
                    level: "WARN".into(),
                    message: msg.clone(),
                });
                c.show_toast(&msg);
            }
        });
    }

    fn build_settings_page(self: &Rc<Self>) -> Rc<SettingsPage> {
        let (current, cached_engines) = {
            let st = self.state.borrow();
            (st.settings.clone(), st.engines.clone())
        };
        let c_save = Rc::downgrade(self);
        let tx_refresh = self.helper_tx.clone();
        let tx_install = self.helper_tx.clone();
        let tx_repair = self.helper_tx.clone();
        let tx_uninstall = self.helper_tx.clone();

        let sp = Rc::new(SettingsPage::new(
            &self.view().window,
            current,
            Rc::new(move |new_settings| {
                let Some(c_save) = c_save.upgrade() else {
                    return;
                };
                let lang_changed = i18n::set_language(new_settings.language.as_deref());
                {
                    let mut st = c_save.state.borrow_mut();
                    st.settings = new_settings;
                    apply_theme(st.settings.theme, Some(&st.desktop_theme));
                    if let Err(e) = st.store.save_settings(&st.settings) {
                        warn!("Failed to save settings: {e}");
                    }
                }
                if lang_changed {
                    c_save.schedule_language_refresh();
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
        ));
        if let Some(engines) = cached_engines.as_deref() {
            sp.update_engines(engines);
        }
        sp
    }

    fn schedule_language_refresh(self: &Rc<Self>) {
        if self.language_rebuild_pending.replace(true) {
            return;
        }
        let weak = Rc::downgrade(self);
        glib::idle_add_local_once(move || {
            if let Some(ctrl) = weak.upgrade() {
                ctrl.language_rebuild_pending.set(false);
                ctrl.apply_language_change();
            }
        });
    }

    fn apply_language_change(self: &Rc<Self>) {
        if self.app.menubar().is_some() {
            crate::app::setup_gtk_menubar_fallback(&self.app);
        }

        let old_ui = self.ui.borrow().clone();
        if let Some(old_ui) = old_ui {
            let has_progress = old_ui
                .settings
                .borrow()
                .as_ref()
                .is_some_and(|sp| sp.has_progress_dialog());
            if !has_progress {
                let current_tag = old_ui
                    .nav_view
                    .visible_page()
                    .and_then(|p| p.tag())
                    .map(|t| t.to_string());
                let new_ui = Rc::new(WindowUi::rebuild(&old_ui, self));
                self.ui.replace(Some(new_ui));
                self.refresh_ui();
                match current_tag.as_deref() {
                    Some("settings") => {
                        let sp = self.build_settings_page();
                        let ui = self.view();
                        ui.settings.replace(Some(sp.clone()));
                        ui.nav_view
                            .replace(&[ui.main_page.page.clone(), sp.page.clone()]);
                        ui.nav_drawer.set_active_tag("settings");
                    }
                    Some("logs") => {
                        self.open_logs();
                    }
                    _ => {}
                }
                self.refresh_visible_page();
                self.sync_uptime_timer();
            }
        }

        self.sync_tray();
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

        let sp = self.build_settings_page();
        let nav_page = sp.page.clone();
        self.view().settings.replace(Some(sp));
        self.view().nav_view.push(&nav_page);
        let _ = self.helper_tx.try_send(HelperCommand::ListEngines);
    }

    fn open_about(&self) {
        crate::ui::about_dialog::present(&self.view().window);
    }
}

fn notification_id_for_session(session_id: u64) -> String {
    format!("cat-vpn-session-{session_id}")
}

fn resolve_session_name(snap: &StatusSnapshot, profiles: &[VpnProfile]) -> String {
    if let Some(name) = snap.profile_name.as_deref().map(str::trim) {
        if !name.is_empty() {
            return name.to_owned();
        }
    }
    if let Some(pid) = snap
        .profile_id
        .as_deref()
        .and_then(|id| Uuid::parse_str(id).ok())
    {
        if let Some(profile) = profiles.iter().find(|p| p.id == pid) {
            return profile.name.clone();
        }
    }
    "VPN".to_owned()
}

fn session_notifications(
    old_map: &BTreeMap<u64, StatusSnapshot>,
    new_map: &BTreeMap<u64, StatusSnapshot>,
    profiles: &[VpnProfile],
) -> Vec<(u64, String, String)> {
    let mut notifications = Vec::new();
    for (&id, snap) in new_map {
        let prev = old_map.get(&id).map(|s| s.state);
        if prev == Some(snap.state) {
            continue;
        }
        let name = resolve_session_name(snap, profiles);
        match snap.state {
            ConnectionState::Connecting
                if prev.is_none()
                    || matches!(
                        prev,
                        Some(ConnectionState::Disconnected | ConnectionState::Error)
                    ) =>
            {
                let body = trf!("notification-connecting-body", name = name.as_str());
                notifications.push((id, tr("notification-connecting"), body));
            }
            ConnectionState::Connected => {
                let body = match snap.vpn_ip.as_deref() {
                    Some(ip) => trf!(
                        "notification-connected-with-ip",
                        name = name.as_str(),
                        ip = ip
                    ),
                    None => trf!("notification-connected-body", name = name.as_str()),
                };
                notifications.push((id, tr("notification-connected"), body));
            }
            ConnectionState::Error => {
                let err = snap
                    .error_message
                    .clone()
                    .unwrap_or_else(|| tr("connection-failed"));
                let body = trf!(
                    "notification-error-body",
                    name = name.as_str(),
                    error = err.as_str()
                );
                notifications.push((id, tr("notification-error"), body));
            }
            ConnectionState::Disconnected if prev.is_some_and(ConnectionState::is_active) => {
                let body = trf!("notification-disconnected-body", name = name.as_str());
                notifications.push((id, tr("notification-disconnected"), body));
            }
            _ => {}
        }
    }
    for (&id, old) in old_map {
        if old.state.is_active() && !new_map.contains_key(&id) {
            let name = resolve_session_name(old, profiles);
            let body = trf!("notification-disconnected-body", name = name.as_str());
            notifications.push((id, tr("notification-disconnected"), body));
        }
    }
    notifications
}

fn profile_requires_keyring(profile: &VpnProfile) -> bool {
    match profile.protocol {
        VpnProtocol::WireGuard => true,
        VpnProtocol::OpenVpn => profile.openvpn().is_some_and(|ovpn| {
            ovpn.has_client_key
                || ovpn.has_tls_key
                || ovpn
                    .raw_ovpn
                    .as_deref()
                    .is_some_and(ovpn_has_keyring_placeholders)
        }),
        VpnProtocol::IkeV2 => profile
            .ikev2()
            .is_some_and(|ike| ike.has_client_key || ike.auth_mode.needs_client_cert()),
    }
}

fn ordered_tray_profile_items(
    profiles: &[VpnProfile],
    sessions: &BTreeMap<u64, StatusSnapshot>,
) -> Vec<TrayProfileItem> {
    partition_profiles(profiles, sessions)
        .into_iter()
        .flat_map(|section| section.rows)
        .map(|(profile, session)| TrayProfileItem {
            id: profile.id,
            name: profile.name.clone(),
            active: session.is_some_and(|s| s.state.is_active()),
        })
        .collect()
}

fn startup_auto_connect_ids(profiles: &[VpnProfile]) -> Vec<Uuid> {
    profiles
        .iter()
        .filter(|profile| profile.policy.auto_connect_on_startup)
        .map(|profile| profile.id)
        .collect()
}

fn focused_status(
    sessions: &BTreeMap<u64, StatusSnapshot>,
    expanded: Option<Uuid>,
) -> StatusSnapshot {
    if let Some(pid) = expanded {
        let pid_str = pid.to_string();
        if let Some(snapshot) = sessions
            .values()
            .filter(|s| s.profile_id.as_deref() == Some(pid_str.as_str()))
            .max_by_key(|s| (u8::from(s.state.is_active()), s.session_id))
        {
            return snapshot.clone();
        }
        return StatusSnapshot {
            profile_id: Some(pid_str),
            ..Default::default()
        };
    }
    sessions
        .values()
        .max_by_key(|s| (u8::from(s.state.is_active()), s.session_id))
        .cloned()
        .unwrap_or_default()
}
