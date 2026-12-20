use crate::dbus_client::{HelperCommand, HelperEvent};
use crate::desktop_theme::{detect_initial_theme_fast, DesktopTheme};
use crate::global_menu::{GlobalMenuCommand, GlobalMenuHandle};
use crate::secrets::{
    delete_secret, load_secret, store_secret, KIND_KEY_PASSPHRASE, KIND_PASSWORD,
};
use crate::tray::{CatTray, TrayCommand, TrayProfileItem};
use crate::ui::auth_dialog::{present_auth_dialog, present_web_auth_dialog, ActiveAuthDialog};
use crate::ui::logs_page::{format_logs_for_export, format_utc_filename_timestamp, LogsPage};
use crate::ui::main_page::{MainPage, MainPageCallbacks};
use crate::ui::nav_drawer::{NavDrawer, NavDrawerCallbacks};
use crate::ui::profile_form::build_profile_form_page;
use crate::ui::settings_page::{apply_theme, EngineActionCallbacks, SettingsPage};
use cat_vpn_core::{
    import_ovpn_file, now_epoch_secs, validate_auth_url, AppSettings, AuthMode, AuthPromptKind,
    ConnectionState, LogEntry, ProfileSource, ProfileStore, StatusSnapshot, VpnProfile,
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
    quitting: bool,
    last_notified_state: ConnectionState,
}

#[derive(Clone)]
pub struct MainController {
    app: adw::Application,
    window: gtk4::ApplicationWindow,
    toast_overlay: adw::ToastOverlay,
    split_view: adw::OverlaySplitView,
    nav_drawer: NavDrawer,
    nav_view: adw::NavigationView,
    main_page: MainPage,
    logs_page: LogsPage,
    state: Rc<RefCell<ControllerState>>,
    helper_tx: async_channel::Sender<HelperCommand>,
    rt_handle: tokio::runtime::Handle,
    tray_handle: Rc<RefCell<Option<TrayHandle<CatTray>>>>,
    global_menu_handle: Option<GlobalMenuHandle>,
    x11_xid: Rc<RefCell<Option<u32>>>,
    active_web_auth_dialog: Rc<RefCell<Option<adw::Dialog>>>,
    active_auth_dialog: Rc<RefCell<Option<ActiveAuthDialog>>>,
    active_settings_page: Rc<RefCell<Option<SettingsPage>>>,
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

        let window = gtk4::ApplicationWindow::builder()
            .application(app)
            .title("Cat VPN")
            .default_width(380)
            .default_height(560)
            .resizable(false)
            .decorated(true)
            .show_menubar(false)
            .icon_name("io.github.catvpn")
            .build();
        window.set_titlebar(gtk4::Widget::NONE);
        window.set_decorated(true);
        window.set_resizable(false);
        window.set_size_request(380, 560);
        window.connect_maximized_notify(|win| {
            if win.is_maximized() {
                win.unmaximize();
            }
        });

        let toast_overlay = adw::ToastOverlay::new();
        let nav_view = adw::NavigationView::new();
        let split_view = adw::OverlaySplitView::builder()
            .collapsed(true)
            .show_sidebar(false)
            .pin_sidebar(false)
            .enable_hide_gesture(true)
            .enable_show_gesture(true)
            .min_sidebar_width(236.0)
            .max_sidebar_width(250.0)
            .content(&nav_view)
            .build();
        toast_overlay.set_child(Some(&split_view));
        window.set_child(Some(&toast_overlay));

        let state = Rc::new(RefCell::new(ControllerState {
            store,
            profiles,
            selected_profile_id,
            settings,
            desktop_theme: initial_desktop_theme,
            status: StatusSnapshot::default(),
            logs: VecDeque::with_capacity(MAX_LOG_LINES),
            uptime_timer: None,
            quitting: false,
            last_notified_state: ConnectionState::Disconnected,
        }));

        // Placeholder controller built via Rc::new_cyclic so callbacks hold Weak<MainController>
        let ctrl = Rc::new_cyclic(|weak: &std::rc::Weak<Self>| {
            let weak_import = weak.clone();
            let weak_add = weak.clone();
            let weak_logs = weak.clone();
            let weak_settings = weak.clone();
            let weak_about = weak.clone();
            let weak_primary = weak.clone();
            let weak_auth_url = weak.clone();
            let weak_select = weak.clone();
            let weak_connect = weak.clone();
            let weak_edit = weak.clone();
            let weak_dup = weak.clone();
            let weak_del = weak.clone();
            let sv_toggle = split_view.clone();

            let main_page = MainPage::new(MainPageCallbacks {
                on_open_drawer: Rc::new(move || {
                    let shown = sv_toggle.shows_sidebar();
                    sv_toggle.set_show_sidebar(!shown);
                }),
                on_import_ovpn: Rc::new(move || {
                    if let Some(c) = weak_import.upgrade() {
                        c.prompt_import_ovpn();
                    }
                }),
                on_add_manual: Rc::new(move || {
                    if let Some(c) = weak_add.upgrade() {
                        c.open_profile_form(None);
                    }
                }),
                on_open_logs: Rc::new(move || {
                    if let Some(c) = weak_logs.upgrade() {
                        c.open_logs();
                    }
                }),
                on_open_settings: Rc::new(move || {
                    if let Some(c) = weak_settings.upgrade() {
                        c.open_settings();
                    }
                }),
                on_open_about: Rc::new(move || {
                    if let Some(c) = weak_about.upgrade() {
                        c.open_about();
                    }
                }),
                on_primary_action: Rc::new(move || {
                    if let Some(c) = weak_primary.upgrade() {
                        c.toggle_connection();
                    }
                }),
                on_open_auth_url: Rc::new(move || {
                    if let Some(c) = weak_auth_url.upgrade() {
                        c.reopen_auth_url();
                    }
                }),
                on_select_profile: Rc::new(move |id| {
                    if let Some(c) = weak_select.upgrade() {
                        c.select_profile(id);
                    }
                }),
                on_connect_profile: Rc::new(move |id| {
                    if let Some(c) = weak_connect.upgrade() {
                        c.connect_profile(id);
                    }
                }),
                on_edit_profile: Rc::new(move |id| {
                    if let Some(c) = weak_edit.upgrade() {
                        c.edit_profile(id);
                    }
                }),
                on_duplicate_profile: Rc::new(move |id| {
                    if let Some(c) = weak_dup.upgrade() {
                        c.duplicate_profile(id);
                    }
                }),
                on_delete_profile: Rc::new(move |id| {
                    if let Some(c) = weak_del.upgrade() {
                        c.confirm_delete_profile(id);
                    }
                }),
            });
            main_page.bind_window_actions(&window);

            let sv_close = split_view.clone();
            let weak_d_home = weak.clone();
            let weak_d_logs = weak.clone();
            let weak_d_settings = weak.clone();
            let weak_d_about = weak.clone();
            let weak_d_import = weak.clone();
            let weak_d_add = weak.clone();
            let nav_drawer = NavDrawer::new(NavDrawerCallbacks {
                on_close: Rc::new(move || {
                    sv_close.set_show_sidebar(false);
                }),
                on_go_home: Rc::new(move || {
                    if let Some(c) = weak_d_home.upgrade() {
                        c.go_home();
                    }
                }),
                on_open_logs: Rc::new(move || {
                    if let Some(c) = weak_d_logs.upgrade() {
                        c.open_logs();
                    }
                }),
                on_open_settings: Rc::new(move || {
                    if let Some(c) = weak_d_settings.upgrade() {
                        c.open_settings();
                    }
                }),
                on_open_about: Rc::new(move || {
                    if let Some(c) = weak_d_about.upgrade() {
                        c.open_about();
                    }
                }),
                on_import_ovpn: Rc::new(move || {
                    if let Some(c) = weak_d_import.upgrade() {
                        c.prompt_import_ovpn();
                    }
                }),
                on_add_manual: Rc::new(move || {
                    if let Some(c) = weak_d_add.upgrade() {
                        c.open_profile_form(None);
                    }
                }),
            });
            split_view.set_sidebar(Some(nav_drawer.widget()));

            let weak_export = weak.clone();
            let weak_clear = weak.clone();
            let weak_copied = weak.clone();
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
                    if let Some(c) = weak_copied.upgrade() {
                        c.show_toast("Logs copied to clipboard");
                    }
                }),
            );

            nav_view.push(&main_page.page);
            let drawer_for_nav = nav_drawer.clone();
            let weak_nav = weak.clone();
            nav_view.connect_visible_page_notify(move |nv| {
                if let Some(tag) = nv.visible_page().and_then(|p| p.tag()) {
                    drawer_for_nav.set_active_tag(tag.as_str());
                }
                if let Some(controller) = weak_nav.upgrade() {
                    controller.refresh_visible_page();
                    controller.sync_uptime_timer();
                }
            });

            Self {
                app: app.clone(),
                window: window.clone(),
                toast_overlay,
                split_view,
                nav_drawer,
                nav_view,
                main_page,
                logs_page,
                state,
                helper_tx,
                rt_handle,
                tray_handle: Rc::new(RefCell::new(tray_handle)),
                global_menu_handle,
                x11_xid: Rc::new(RefCell::new(None)),
                active_web_auth_dialog: Rc::new(RefCell::new(None)),
                active_auth_dialog: Rc::new(RefCell::new(None)),
                active_settings_page: Rc::new(RefCell::new(None)),
            }
        });

        {
            let quit_act = gio::SimpleAction::new("quit", None);
            let c = Rc::clone(&ctrl);
            quit_act.connect_activate(move |_, _| c.quit_app());
            ctrl.window.add_action(&quit_act);

            let export_act = gio::SimpleAction::new("export-logs", None);
            let c_exp = Rc::clone(&ctrl);
            export_act.connect_activate(move |_, _| c_exp.export_logs());
            ctrl.window.add_action(&export_act);
        }

        // Apply X11 fixed-size / non-maximizable hints synchronously on realize (before map),
        // on surface layout passes, on map, and 150ms post-map so Cutefish KWin disables Maximize.
        {
            let apply_hints = Rc::new(|win: &gtk4::ApplicationWindow| {
                if let Some(surface) = win.surface() {
                    if let Ok(x11_surface) = surface.downcast::<gdk4_x11::X11Surface>() {
                        let xid = x11_surface.xid() as u32;
                        let scale = win.scale_factor().max(1);
                        let raw_w = if win.width() > 0 { win.width() } else { 380 };
                        let raw_h = if win.height() > 0 { win.height() } else { 560 };
                        let w = raw_w * scale;
                        let h = raw_h * scale;
                        if let Err(e) =
                            crate::x11_hints::apply_fixed_non_maximizable_hints(xid, w, h)
                        {
                            warn!("Failed to apply X11 fixed/non-maximizable hints: {e}");
                        }
                    }
                }
            });

            let apply_realize = Rc::clone(&apply_hints);
            ctrl.window.connect_realize(move |win| {
                apply_realize(win);
                if let Some(surface) = win.surface() {
                    let pending = Rc::new(Cell::new(false));
                    let win_weak = win.downgrade();
                    let apply_layout = Rc::clone(&apply_realize);
                    surface.connect_layout(move |_, _, _| {
                        if pending.replace(true) {
                            return;
                        }
                        let pending_c = Rc::clone(&pending);
                        let win_c = win_weak.clone();
                        let apply_idle = Rc::clone(&apply_layout);
                        glib::idle_add_local_once(move || {
                            pending_c.set(false);
                            if let Some(w) = win_c.upgrade() {
                                apply_idle(&w);
                            }
                        });
                    });
                }
            });

            let apply_map = apply_hints;
            ctrl.window.connect_map(move |win| {
                apply_map(win);
                let win_weak = win.downgrade();
                let apply_timer = Rc::clone(&apply_map);
                glib::timeout_add_local_once(std::time::Duration::from_millis(150), move || {
                    if let Some(w) = win_weak.upgrade() {
                        apply_timer(&w);
                    }
                });
            });
        }

        // Register X11 window with Global Menu (Cutefish Statusbar / KDE AppMenu) on realize & map
        if let Some(ref gm) = ctrl.global_menu_handle {
            let bind_x11 = {
                let gm_base = gm.clone();
                let rt_base = ctrl.rt_handle.clone();
                let xid_cell_base = Rc::clone(&ctrl.x11_xid);
                move |win: &gtk4::ApplicationWindow| {
                    if let Some(surface) = win.surface() {
                        if let Ok(x11_surface) = surface.downcast::<gdk4_x11::X11Surface>() {
                            let xid = x11_surface.xid() as u32;
                            if xid_cell_base.replace(Some(xid)) == Some(xid) {
                                return;
                            }
                            let gm_clone = gm_base.clone();
                            rt_base.spawn(async move {
                                gm_clone.register_x11_window(xid).await;
                            });
                        }
                    }
                }
            };
            let bind_realize = bind_x11.clone();
            ctrl.window.connect_realize(move |win| bind_realize(win));
            ctrl.window.connect_map(move |win| bind_x11(win));

            let gm_unrealize = gm.clone();
            let rt_unrealize = ctrl.rt_handle.clone();
            let xid_cell_unrealize = Rc::clone(&ctrl.x11_xid);
            ctrl.window.connect_unrealize(move |_| {
                if let Some(xid) = xid_cell_unrealize.borrow_mut().take() {
                    let gm_clone = gm_unrealize.clone();
                    rt_unrealize.spawn(async move {
                        gm_clone.unregister_x11_window(xid).await;
                    });
                }
            });
        }

        ctrl.refresh_ui();
        ctrl.sync_tray();

        // Close-to-tray behavior
        {
            let c = Rc::clone(&ctrl);
            ctrl.window.connect_close_request(move |_| {
                let st = c.state.borrow();
                if !st.quitting && st.settings.minimize_to_tray {
                    drop(st);
                    c.hide_to_tray();
                    return glib::Propagation::Stop;
                }
                let is_active = st.status.state.is_active();
                drop(st);
                if is_active {
                    let _ = c.helper_tx.try_send(HelperCommand::Disconnect);
                }
                glib::Propagation::Proceed
            });
        }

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
        {
            let st = ctrl.state.borrow();
            if st.settings.auto_connect_on_startup {
                if let Some(pid) = st.selected_profile_id {
                    drop(st);
                    ctrl.connect_profile(pid);
                }
            }
        }

        ctrl
    }

    pub fn present(self: &Rc<Self>) {
        self.window.present();
        self.refresh_visible_page();
        self.sync_uptime_timer();
        self.sync_tray();
    }

    fn hide_to_tray(self: &Rc<Self>) {
        self.window.set_visible(false);
        self.sync_uptime_timer();
        self.logs_page.clear_buffer();
        // Release the native surface and renderer while the GTK widgets remain available.
        // Leave windows with active dialogs or editing pages realized so their state survives.
        if matches!(
            self.nav_view
                .visible_page()
                .and_then(|p| p.tag())
                .as_deref(),
            Some("main" | "logs")
        ) && self.active_auth_dialog.borrow().is_none()
            && self.active_web_auth_dialog.borrow().is_none()
            && self.window.is_realized()
        {
            gtk4::prelude::WidgetExt::unrealize(&self.window);
        }
        self.sync_tray();
    }

    fn page_is_visible(&self, tag: &str) -> bool {
        self.window.is_visible()
            && self
                .nav_view
                .visible_page()
                .and_then(|p| p.tag())
                .as_deref()
                == Some(tag)
    }

    fn refresh_visible_page(&self) {
        if self.page_is_visible("main") {
            self.refresh_status();
            self.main_page.refresh_traffic();
        }
        let st = self.state.borrow();
        if self.page_is_visible("logs") {
            self.logs_page.set_logs(&st.logs);
        } else {
            self.logs_page.clear_buffer();
        }
        if self.window.is_visible() {
            self.nav_drawer.set_logs_count(st.logs.len());
        }
    }

    fn show_toast(&self, msg: &str) {
        let toast = adw::Toast::builder().title(msg).timeout(3).build();
        self.toast_overlay.add_toast(toast);
    }

    fn refresh_ui(&self) {
        let st = self.state.borrow();
        self.main_page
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
        self.main_page
            .update_status(&st.status, selected, now_epoch_secs());
    }

    fn sync_tray(&self) {
        let st = self.state.borrow();
        let state = st.status.state;
        let (use_white_icon, use_symbolic_icon) =
            st.desktop_theme.tray_appearance(st.settings.tray_icon);
        let active_name = st.status.profile_name.clone();
        let visible = self.window.is_visible();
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

        if let Some(handle) = self.tray_handle.borrow().clone() {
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
                c.main_page.update_uptime(&st.status, now_epoch_secs());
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
            if st.profiles[idx].source == ProfileSource::ImportedOvpn
                && !st.profiles[idx].openvpn.auth_mode_user_set
                && st.profiles[idx].openvpn.auth_mode != AuthMode::WebAuthSaml
            {
                st.profiles[idx].openvpn.auth_mode = AuthMode::WebAuthSaml;
                let profile_clone = st.profiles[idx].clone();
                let _ = st.store.save_profile(&profile_clone);
                true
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
                self.main_page
                    .update_traffic(&snapshot, self.page_is_visible("main"));
                self.refresh_status();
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
                self.open_browser_url(&url);
                if !self.window.is_visible() {
                    self.present();
                }
                if let Some(prev_dlg) = self.active_web_auth_dialog.borrow_mut().take() {
                    prev_dlg.force_close();
                }
                let c_open = Rc::clone(self);
                let c_copied = Rc::clone(self);
                let c_cancel = Rc::clone(self);
                let dlg = present_web_auth_dialog(
                    &self.window,
                    &url,
                    Rc::new(move |u| c_open.open_browser_url(&u)),
                    Rc::new(move || c_copied.show_toast("Sign-in URL copied")),
                    Rc::new(move || {
                        let _ = c_cancel.helper_tx.try_send(HelperCommand::Disconnect);
                    }),
                );
                *self.active_web_auth_dialog.borrow_mut() = Some(dlg);

                if self.state.borrow().settings.notifications && !self.window.is_active() {
                    self.send_notification(
                        "Cat VPN Sign-in Required",
                        "Complete SSO sign-in in your web browser.",
                    );
                }
            }
            HelperEvent::AuthPromptRequired(req) => {
                if !self.window.is_visible() {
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
                    &self.window,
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
                    self.logs_page.set_logs(&st.logs);
                }
                if self.window.is_visible() {
                    self.nav_drawer.set_logs_count(st.logs.len());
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
            HelperEvent::EnginesLoaded(engines) => {
                if let Some(ref sp) = *self.active_settings_page.borrow() {
                    sp.update_engines(&engines);
                }
            }
            HelperEvent::EngineProgress(ev) => {
                if let Some(ref sp) = *self.active_settings_page.borrow() {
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
            self.logs_page.append_log(&entry, evicted.as_ref());
        }
        st.logs.push_back(entry);
        if self.window.is_visible() {
            self.nav_drawer.set_logs_count(st.logs.len());
        }
    }

    fn handle_tray_command(self: &Rc<Self>, cmd: TrayCommand) {
        match cmd {
            TrayCommand::ToggleWindow => {
                if self.window.is_visible() {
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
            let mut st = self.state.borrow_mut();
            st.quitting = true;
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
                launcher.launch(Some(&self.window), gio::Cancellable::NONE, move |res| {
                    if let Err(e) = res {
                        warn!("GtkUriLauncher failed ({e}), falling back to xdg-open");
                        if let Err(err) = std::process::Command::new("xdg-open")
                            .arg(&fallback)
                            .spawn()
                        {
                            error!("xdg-open failed: {err}");
                        }
                    }
                });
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
        let (profile, raw_ovpn) = {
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
        let pname = profile.name.clone();
        let sso_skip_initial_auth = profile.openvpn.sso_skip_initial_auth;
        let saved_user = profile.openvpn.username.clone().unwrap_or_default();

        self.rt_handle.spawn(async move {
            let saved_password = load_secret(pid, KIND_PASSWORD).await.unwrap_or_default();
            let saved_key_passphrase = load_secret(pid, KIND_KEY_PASSPHRASE)
                .await
                .unwrap_or_default();
            let _ = helper_tx
                .send(HelperCommand::Connect {
                    profile_id: pid.to_string(),
                    profile_name: pname,
                    sso_skip_initial_auth,
                    raw_ovpn,
                    saved_username: saved_user,
                    saved_password,
                    saved_key_passphrase,
                })
                .await;
        });
    }

    fn prompt_import_ovpn(self: &Rc<Self>) {
        let filter = gtk4::FileFilter::new();
        filter.set_name(Some("OpenVPN Profiles (*.ovpn)"));
        filter.add_pattern("*.ovpn");
        let filters = gio::ListStore::new::<gtk4::FileFilter>();
        filters.append(&filter);

        let dialog = gtk4::FileDialog::builder()
            .title("Import .ovpn Profile")
            .modal(true)
            .filters(&filters)
            .build();

        let c = Rc::clone(self);
        dialog.open(Some(&self.window), gio::Cancellable::NONE, move |res| {
            let Ok(file) = res else {
                return;
            };
            let Some(path) = file.path() else {
                return;
            };
            match import_ovpn_file(&path) {
                Ok((profile, _)) => {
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
                    c.refresh_ui();
                    c.sync_tray();
                    c.show_toast(&format!("Imported \"{pname}\""));
                }
                Err(e) => {
                    c.show_toast(&format!("Import failed: {e}"));
                }
            }
        });
    }

    fn open_profile_form(self: &Rc<Self>, editing: Option<VpnProfile>) {
        self.split_view.set_show_sidebar(false);
        self.nav_view.pop_to_tag("main");
        let c_save = Rc::clone(self);
        let c_err = Rc::clone(self);
        let page = build_profile_form_page(
            &self.window,
            editing,
            &self.rt_handle,
            Rc::new(move |profile, pw_opt, kp_opt| {
                c_save.save_profile(profile, pw_opt, kp_opt);
            }),
            Rc::new(move |err| c_err.show_toast(&err)),
        );
        self.nav_view.push(&page);
    }

    fn save_profile(&self, profile: VpnProfile, pw_opt: Option<String>, kp_opt: Option<String>) {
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

        let label_pw = format!("Cat VPN: {pname}");
        let label_kp = format!("Cat VPN Key: {pname}");
        self.rt_handle.spawn(async move {
            match pw_opt {
                Some(pw) => store_secret(pid, KIND_PASSWORD, &label_pw, &pw).await,
                None => delete_secret(pid, KIND_PASSWORD).await,
            }
            match kp_opt {
                Some(kp) => store_secret(pid, KIND_KEY_PASSPHRASE, &label_kp, &kp).await,
                None => delete_secret(pid, KIND_KEY_PASSPHRASE).await,
            }
        });

        self.nav_view.pop();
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
        dialog.present(Some(&self.window));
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
            delete_secret(id, KIND_PASSWORD).await;
            delete_secret(id, KIND_KEY_PASSPHRASE).await;
        });
        self.refresh_ui();
        self.sync_tray();
        self.show_toast("Profile deleted");
    }

    fn go_home(&self) {
        self.split_view.set_show_sidebar(false);
        self.nav_view.pop_to_tag("main");
    }

    fn open_logs(&self) {
        self.split_view.set_show_sidebar(false);
        if self
            .nav_view
            .visible_page()
            .and_then(|p| p.tag())
            .as_deref()
            == Some("logs")
        {
            return;
        }
        self.nav_view.pop_to_tag("main");
        self.nav_view.push(&self.logs_page.page);
    }

    fn clear_logs(&self) {
        let mut st = self.state.borrow_mut();
        st.logs.clear();
        self.logs_page.set_logs(&st.logs);
        self.nav_drawer.set_logs_count(0);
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
        dialog.save(Some(&self.window), gio::Cancellable::NONE, move |res| {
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
                p.openvpn.username = Some(username.trim().to_string());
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
        self.split_view.set_show_sidebar(false);
        if self
            .nav_view
            .visible_page()
            .and_then(|p| p.tag())
            .as_deref()
            == Some("settings")
        {
            return;
        }
        self.nav_view.pop_to_tag("main");

        let current = self.state.borrow().settings.clone();
        let c_save = Rc::clone(self);
        let tx_refresh = self.helper_tx.clone();
        let tx_install = self.helper_tx.clone();
        let tx_repair = self.helper_tx.clone();
        let tx_uninstall = self.helper_tx.clone();

        let sp = SettingsPage::new(
            &self.window,
            current,
            Rc::new(move |new_settings| {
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
        *self.active_settings_page.borrow_mut() = Some(sp);
        self.nav_view.push(&nav_page);
        let _ = self.helper_tx.try_send(HelperCommand::ListEngines);
    }

    fn open_about(&self) {
        let about = adw::AboutDialog::builder()
            .application_name("Cat VPN")
            .application_icon("io.github.catvpn")
            .version(env!("CARGO_PKG_VERSION"))
            .comments(
                "Lightweight GTK4 + Libadwaita OpenVPN client with WEB_AUTH/SAML & OTP support.",
            )
            .license_type(gtk4::License::MitX11)
            .build();
        about.present(Some(&self.window));
    }
}
