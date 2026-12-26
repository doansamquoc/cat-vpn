use crate::traffic_history::TrafficHistory;
use crate::ui::traffic_chart::TrafficChart;
use crate::ui::{menu, tokens};
use cat_vpn_core::{ConnectionState, StatusSnapshot, VpnProfile};
use gtk4::gio;
use gtk4::prelude::*;
use libadwaita as adw;
use libadwaita::prelude::*;
use std::cell::{OnceCell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;
use uuid::Uuid;

#[derive(Clone)]
pub struct MainPageCallbacks {
    pub on_open_drawer: Rc<dyn Fn()>,
    pub on_import_profile: Rc<dyn Fn()>,
    pub on_add_manual: Rc<dyn Fn()>,
    pub on_open_logs: Rc<dyn Fn()>,
    pub on_open_settings: Rc<dyn Fn()>,
    pub on_open_about: Rc<dyn Fn()>,
    pub on_primary_action: Rc<dyn Fn()>,
    pub on_open_auth_url: Rc<dyn Fn()>,
    pub on_select_profile: Rc<dyn Fn(Uuid)>,
    pub on_connect_profile: Rc<dyn Fn(Uuid)>,
    pub on_disconnect_session: Rc<dyn Fn(u64)>,
    pub on_edit_profile: Rc<dyn Fn(Uuid)>,
    pub on_duplicate_profile: Rc<dyn Fn(Uuid)>,
    pub on_delete_profile: Rc<dyn Fn(Uuid)>,
}

#[derive(Clone)]
pub struct MainPage {
    pub page: adw::NavigationPage,
    profile_title: gtk4::Label,
    status_title: gtk4::Label,
    status_detail: gtk4::Label,
    browser_auth_btn: gtk4::Button,
    metrics_box: gtk4::Box,
    ip_value: gtk4::Label,
    uptime_value: gtk4::Label,
    traffic_value: gtk4::Label,
    hero_card: gtk4::Box,
    traffic_chart: OnceCell<TrafficChart>,
    history: Rc<RefCell<TrafficHistory>>,
    primary_btn: gtk4::Button,
    profiles_group: adw::PreferencesGroup,
    profiles_rows: Rc<RefCell<Vec<adw::ActionRow>>>,
    empty_status: adw::StatusPage,
    profiles_scroll: gtk4::ScrolledWindow,
    callbacks: MainPageCallbacks,
}

impl MainPage {
    pub fn new(callbacks: MainPageCallbacks, history: Rc<RefCell<TrafficHistory>>) -> Self {
        let root_box = gtk4::Box::builder()
            .orientation(gtk4::Orientation::Vertical)
            .spacing(tokens::SPACE_10)
            .margin_top(tokens::SPACE_10)
            .build();

        // Compact action strip with navigation and information.
        let action_strip = gtk4::Box::builder()
            .orientation(gtk4::Orientation::Horizontal)
            .spacing(tokens::SPACE_4)
            .margin_start(tokens::PAGE_MARGIN)
            .margin_end(tokens::PAGE_MARGIN)
            .css_classes(["action-strip"])
            .build();

        let menu_btn = gtk4::Button::builder()
            .icon_name("open-menu-symbolic")
            .tooltip_text("Menu")
            .css_classes(["flat"])
            .build();
        {
            let cb = Rc::clone(&callbacks.on_open_drawer);
            menu_btn.connect_clicked(move |_| cb());
        }

        let spacer = gtk4::Box::builder().hexpand(true).build();

        let about_btn = gtk4::Button::builder()
            .icon_name("help-about-symbolic")
            .tooltip_text("About Cat VPN")
            .css_classes(["flat"])
            .build();
        {
            let cb = Rc::clone(&callbacks.on_open_about);
            about_btn.connect_clicked(move |_| cb());
        }

        action_strip.append(&menu_btn);
        action_strip.append(&spacer);
        action_strip.append(&about_btn);
        root_box.append(&action_strip);

        // Status Hero Card
        let hero_card = gtk4::Box::builder()
            .orientation(gtk4::Orientation::Vertical)
            .spacing(tokens::SPACE_10)
            .margin_start(tokens::PAGE_MARGIN)
            .margin_end(tokens::PAGE_MARGIN)
            .css_classes(["card", "hero-card"])
            .build();

        let status_header = gtk4::Box::builder()
            .orientation(gtk4::Orientation::Horizontal)
            .spacing(tokens::SPACE_12)
            .build();
        let status_text_box = gtk4::Box::builder()
            .orientation(gtk4::Orientation::Vertical)
            .spacing(tokens::SPACE_4)
            .hexpand(true)
            .valign(gtk4::Align::Center)
            .build();

        let profile_title = gtk4::Label::builder()
            .label("No VPN Profile")
            .xalign(0.0)
            .ellipsize(gtk4::pango::EllipsizeMode::End)
            .css_classes(["title-2", "profile-title"])
            .build();
        let status_title = gtk4::Label::builder()
            .label("Disconnected")
            .xalign(0.0)
            .ellipsize(gtk4::pango::EllipsizeMode::End)
            .css_classes(["connection-status", "disconnected"])
            .build();

        let status_detail = gtk4::Label::builder()
            .xalign(0.0)
            .ellipsize(gtk4::pango::EllipsizeMode::End)
            .css_classes(["dim-label", "caption"])
            .visible(false)
            .build();

        status_text_box.append(&profile_title);
        status_text_box.append(&status_title);
        let logo = gtk4::Image::builder()
            .icon_name(crate::app::APP_ID)
            .pixel_size(tokens::APP_ICON_SIZE)
            .accessible_role(gtk4::AccessibleRole::Presentation)
            .build();
        status_header.append(&status_text_box);
        status_header.append(&logo);
        hero_card.append(&status_header);
        hero_card.append(&status_detail);

        let browser_auth_btn = gtk4::Button::builder()
            .label("Open Sign-in Page")
            .css_classes(["flat"])
            .visible(false)
            .build();
        {
            let cb = Rc::clone(&callbacks.on_open_auth_url);
            browser_auth_btn.connect_clicked(move |_| cb());
        }
        hero_card.append(&browser_auth_btn);

        // Metrics Strip (IP | Uptime | Traffic)
        let metrics_box = gtk4::Box::builder()
            .orientation(gtk4::Orientation::Horizontal)
            .spacing(tokens::SPACE_6)
            .homogeneous(true)
            .visible(false)
            .build();

        let (ip_col, ip_value) = build_metric_tile("VPN IP", "—");
        let (uptime_col, uptime_value) = build_metric_tile("Duration", "00:00");
        let (traffic_col, traffic_value) = build_metric_tile("↓ / ↑", "0 B / 0 B");
        metrics_box.append(&ip_col);
        metrics_box.append(&uptime_col);
        metrics_box.append(&traffic_col);
        hero_card.append(&metrics_box);

        let primary_btn = gtk4::Button::builder()
            .label("Connect")
            .css_classes(["suggested-action", "pill"])
            .hexpand(true)
            .sensitive(false)
            .build();
        {
            let cb = Rc::clone(&callbacks.on_primary_action);
            primary_btn.connect_clicked(move |_| cb());
        }
        hero_card.append(&primary_btn);
        root_box.append(&hero_card);

        // Profiles Section
        let profiles_group = adw::PreferencesGroup::builder()
            .title("Profiles")
            .margin_top(tokens::SPACE_2)
            .margin_bottom(tokens::PAGE_MARGIN)
            .margin_start(tokens::PAGE_MARGIN)
            .margin_end(tokens::PAGE_MARGIN)
            .build();

        let profiles_scroll = gtk4::ScrolledWindow::builder()
            .hscrollbar_policy(gtk4::PolicyType::Never)
            .vexpand(true)
            .propagate_natural_height(false)
            .child(&profiles_group)
            .build();

        let empty_status = adw::StatusPage::builder()
            .icon_name("network-vpn-symbolic")
            .title("No VPN Profiles")
            .description("Import a VPN profile or add one manually.")
            .vexpand(true)
            .margin_start(tokens::PAGE_MARGIN)
            .margin_end(tokens::PAGE_MARGIN)
            .margin_bottom(tokens::SPACE_12)
            .css_classes(["compact"])
            .build();

        let empty_actions = gtk4::Box::builder()
            .orientation(gtk4::Orientation::Horizontal)
            .spacing(tokens::SPACE_8)
            .halign(gtk4::Align::Center)
            .build();
        let empty_import_btn = gtk4::Button::builder()
            .label("Import Profile")
            .css_classes(["suggested-action", "pill"])
            .build();
        let empty_add_btn = gtk4::Button::builder()
            .label("Add Manually")
            .css_classes(["pill"])
            .build();
        {
            let cb = Rc::clone(&callbacks.on_import_profile);
            empty_import_btn.connect_clicked(move |_| cb());
        }
        {
            let cb = Rc::clone(&callbacks.on_add_manual);
            empty_add_btn.connect_clicked(move |_| cb());
        }
        empty_actions.append(&empty_import_btn);
        empty_actions.append(&empty_add_btn);
        empty_status.set_child(Some(&empty_actions));

        root_box.append(&profiles_scroll);
        root_box.append(&empty_status);

        let page = adw::NavigationPage::builder()
            .title("Cat VPN")
            .tag("main")
            .child(&root_box)
            .build();

        Self {
            page,
            profile_title,
            status_title,
            status_detail,
            browser_auth_btn,
            metrics_box,
            ip_value,
            uptime_value,
            traffic_value,
            hero_card,
            traffic_chart: OnceCell::new(),
            history,
            primary_btn,
            profiles_group,
            profiles_rows: Rc::new(RefCell::new(Vec::new())),
            empty_status,
            profiles_scroll,
            callbacks,
        }
    }

    pub fn bind_window_actions(&self, window: &gtk4::ApplicationWindow) {
        let import_act = gio::SimpleAction::new("import-ovpn", None);
        {
            let cb = Rc::clone(&self.callbacks.on_import_profile);
            import_act.connect_activate(move |_, _| cb());
        }
        let add_act = gio::SimpleAction::new("add-manual", None);
        {
            let cb = Rc::clone(&self.callbacks.on_add_manual);
            add_act.connect_activate(move |_, _| cb());
        }
        let logs_act = gio::SimpleAction::new("open-logs", None);
        {
            let cb = Rc::clone(&self.callbacks.on_open_logs);
            logs_act.connect_activate(move |_, _| cb());
        }
        let settings_act = gio::SimpleAction::new("open-settings", None);
        {
            let cb = Rc::clone(&self.callbacks.on_open_settings);
            settings_act.connect_activate(move |_, _| cb());
        }
        let about_act = gio::SimpleAction::new("open-about", None);
        {
            let cb = Rc::clone(&self.callbacks.on_open_about);
            about_act.connect_activate(move |_, _| cb());
        }

        window.add_action(&import_act);
        window.add_action(&add_act);
        window.add_action(&logs_act);
        window.add_action(&settings_act);
        window.add_action(&about_act);
    }

    pub fn update_profiles(
        &self,
        profiles: &[VpnProfile],
        selected_id: Option<Uuid>,
        sessions: &BTreeMap<u64, StatusSnapshot>,
    ) {
        {
            let mut old = self.profiles_rows.borrow_mut();
            for row in old.drain(..) {
                self.profiles_group.remove(&row);
            }
        }

        let has_profiles = !profiles.is_empty();
        self.profiles_scroll.set_visible(has_profiles);
        self.empty_status.set_visible(!has_profiles);

        let mut rows = self.profiles_rows.borrow_mut();
        for profile in profiles {
            let pid = profile.id;
            let is_selected = selected_id == Some(pid);
            let pid_str = pid.to_string();
            let session = sessions
                .values()
                .filter(|s| s.profile_id.as_deref() == Some(pid_str.as_str()))
                .max_by_key(|s| (u8::from(s.state.is_active()), s.session_id));
            let active = session.is_some_and(|s| s.state.is_active());
            let subtitle = match session {
                Some(s) if s.state != ConnectionState::Disconnected => {
                    format!("{} • {}", profile.subtitle(), s.state.display_title())
                }
                _ => profile.subtitle(),
            };

            let row = adw::ActionRow::builder()
                .title(&profile.name)
                .subtitle(&subtitle)
                .activatable(true)
                .title_lines(1)
                .subtitle_lines(1)
                .build();

            let check_icon = gtk4::Image::builder()
                .icon_name(if is_selected {
                    "object-select-symbolic"
                } else {
                    "network-vpn-symbolic"
                })
                .opacity(if is_selected || active { 1.0 } else { 0.45 })
                .build();
            row.add_prefix(&check_icon);

            let menu_btn = self.build_profile_row_menu(
                pid,
                session
                    .filter(|s| s.state.is_active())
                    .map(|s| s.session_id),
            );
            row.add_suffix(&menu_btn);

            let on_select = Rc::clone(&self.callbacks.on_select_profile);
            row.connect_activated(move |_| on_select(pid));

            self.profiles_group.add(&row);
            rows.push(row);
        }
    }

    fn build_profile_row_menu(&self, pid: Uuid, session_id: Option<u64>) -> gtk4::MenuButton {
        let (popover, vbox) = menu::menu_popover();

        let action_btn = if session_id.is_some() {
            menu::menu_item_button("Disconnect", true)
        } else {
            menu::menu_item_button("Connect", false)
        };
        let edit_btn = menu::menu_item_button("Edit", false);
        let dup_btn = menu::menu_item_button("Duplicate", false);
        let del_btn = menu::menu_item_button("Delete", true);

        if let Some(sid) = session_id {
            let pop = popover.downgrade();
            let cb = Rc::clone(&self.callbacks.on_disconnect_session);
            action_btn.connect_clicked(move |_| {
                if let Some(pop) = pop.upgrade() {
                    pop.popdown();
                }
                cb(sid);
            });
        } else {
            let pop = popover.downgrade();
            let cb = Rc::clone(&self.callbacks.on_connect_profile);
            action_btn.connect_clicked(move |_| {
                if let Some(pop) = pop.upgrade() {
                    pop.popdown();
                }
                cb(pid);
            });
        }
        {
            let pop = popover.downgrade();
            let cb = Rc::clone(&self.callbacks.on_edit_profile);
            edit_btn.connect_clicked(move |_| {
                if let Some(pop) = pop.upgrade() {
                    pop.popdown();
                }
                cb(pid);
            });
        }
        {
            let pop = popover.downgrade();
            let cb = Rc::clone(&self.callbacks.on_duplicate_profile);
            dup_btn.connect_clicked(move |_| {
                if let Some(pop) = pop.upgrade() {
                    pop.popdown();
                }
                cb(pid);
            });
        }
        {
            let pop = popover.downgrade();
            let cb = Rc::clone(&self.callbacks.on_delete_profile);
            del_btn.connect_clicked(move |_| {
                if let Some(pop) = pop.upgrade() {
                    pop.popdown();
                }
                cb(pid);
            });
        }

        vbox.append(&action_btn);
        vbox.append(&edit_btn);
        vbox.append(&dup_btn);
        vbox.append(&del_btn);

        menu::menu_button("view-more-symbolic", "Profile Actions", &popover)
    }

    pub fn refresh_traffic(&self) {
        if let Some(chart) = self.traffic_chart.get() {
            chart.refresh();
        }
    }

    pub fn update_uptime(&self, snapshot: &StatusSnapshot, now_epoch: u64) {
        let secs = snapshot
            .connected_since_epoch
            .map(|s| now_epoch.saturating_sub(s))
            .unwrap_or(0);
        let duration = format_duration(secs);
        if self.uptime_value.text() != duration {
            self.uptime_value.set_text(&duration);
        }
    }

    pub fn update_status(
        &self,
        snapshot: &StatusSnapshot,
        selected_profile: Option<&VpnProfile>,
        now_epoch: u64,
    ) {
        let selected_name = selected_profile.map(|profile| profile.name.as_str());
        let profile_name = if snapshot.state == ConnectionState::Disconnected {
            selected_name
        } else {
            snapshot.profile_name.as_deref().or(selected_name)
        }
        .unwrap_or("No VPN Profile");
        if self.profile_title.text() != profile_name {
            self.profile_title.set_text(profile_name);
            self.profile_title.set_tooltip_text(Some(profile_name));
        }
        let state_class = state_color_class(snapshot.state);
        if !self.status_title.has_css_class(state_class) {
            self.status_title
                .set_css_classes(&["connection-status", state_class]);
        }
        if self.status_title.text() != snapshot.state.display_title() {
            self.status_title.set_text(snapshot.state.display_title());
        }

        let detail = match snapshot.state {
            ConnectionState::Error => snapshot
                .error_message
                .as_deref()
                .or(Some("Check connection logs for details"))
                .map(String::from),
            ConnectionState::Reconnecting if snapshot.reconnect_attempt > 0 => Some(format!(
                "Reconnecting (attempt {})…",
                snapshot.reconnect_attempt
            )),
            ConnectionState::Disconnecting => Some("Cleaning up tunnel and DNS…".into()),
            ConnectionState::WaitingForBrowserAuth => {
                Some("Complete sign-in in your browser…".into())
            }
            ConnectionState::Disconnected if selected_profile.is_none() => {
                Some("Select or import a VPN profile".into())
            }
            _ => None,
        };
        self.status_detail.set_visible(detail.is_some());
        if let Some(ref detail) = detail {
            if self.status_detail.text() != detail.as_str() {
                self.status_detail.set_text(detail);
                self.status_detail.set_tooltip_text(Some(detail));
            }
        }

        self.browser_auth_btn.set_visible(
            snapshot.state == ConnectionState::WaitingForBrowserAuth && snapshot.auth_url.is_some(),
        );

        let show_metrics = snapshot.state == ConnectionState::Connected;
        self.metrics_box.set_visible(show_metrics);
        if show_metrics {
            self.traffic_chart.get_or_init(|| {
                let chart = TrafficChart::new(self.history.clone());
                self.hero_card
                    .insert_child_after(chart.widget(), Some(&self.metrics_box));
                chart
            });
        }
        if let Some(chart) = self.traffic_chart.get() {
            chart.widget().set_visible(show_metrics);
        }
        if show_metrics {
            let ip = snapshot.vpn_ip.as_deref().unwrap_or("Assigned");
            if self.ip_value.text() != ip {
                self.ip_value.set_text(ip);
            }
            self.update_uptime(snapshot, now_epoch);
            let traffic = format!(
                "{} / {}",
                format_bytes(snapshot.bytes_in),
                format_bytes(snapshot.bytes_out)
            );
            if self.traffic_value.text() != traffic {
                self.traffic_value.set_text(&traffic);
            }
        }

        // Primary Action Button
        if snapshot.state.is_active() {
            let label = match snapshot.state {
                ConnectionState::Connected => "Disconnect",
                ConnectionState::Disconnecting => "Disconnecting…",
                _ => "Cancel",
            };
            if self.primary_btn.label().as_deref() != Some(label) {
                self.primary_btn.set_label(label);
            }
            if !self.primary_btn.has_css_class("destructive-action") {
                self.primary_btn
                    .set_css_classes(&["destructive-action", "pill"]);
            }
            self.primary_btn
                .set_sensitive(snapshot.state != ConnectionState::Disconnecting);
        } else {
            if self.primary_btn.label().as_deref() != Some("Connect") {
                self.primary_btn.set_label("Connect");
            }
            if !self.primary_btn.has_css_class("suggested-action") {
                self.primary_btn
                    .set_css_classes(&["suggested-action", "pill"]);
            }
            self.primary_btn.set_sensitive(selected_profile.is_some());
        }
    }
}

fn state_color_class(state: ConnectionState) -> &'static str {
    match state {
        ConnectionState::Disconnected => "disconnected",
        ConnectionState::Connecting
        | ConnectionState::WaitingForBrowserAuth
        | ConnectionState::Reconnecting
        | ConnectionState::Disconnecting => "connecting",
        ConnectionState::Connected => "connected",
        ConnectionState::Error => "error",
    }
}

fn build_metric_tile(label: &str, value: &str) -> (gtk4::Box, gtk4::Label) {
    let tile = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Vertical)
        .spacing(tokens::SPACE_2)
        .css_classes(["metric-box"])
        .build();
    let lbl = gtk4::Label::builder()
        .label(label)
        .xalign(0.0)
        .css_classes(["metric-label"])
        .build();
    let val = gtk4::Label::builder()
        .label(value)
        .xalign(0.0)
        .ellipsize(gtk4::pango::EllipsizeMode::End)
        .css_classes(["metric-value"])
        .build();
    tile.append(&lbl);
    tile.append(&val);
    (tile, val)
}

fn format_duration(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if h > 0 {
        format!("{h:02}:{m:02}:{s:02}")
    } else {
        format!("{m:02}:{s:02}")
    }
}

fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.1}G", b / GB)
    } else if b >= MB {
        format!("{:.1}M", b / MB)
    } else if b >= KB {
        format!("{:.0}K", b / KB)
    } else {
        format!("{bytes}B")
    }
}
