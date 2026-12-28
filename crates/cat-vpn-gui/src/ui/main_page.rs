use crate::i18n::{tr, trf};
use crate::traffic_history::TrafficHistory;
use crate::ui::dashboard_status::DashboardStatus;
use crate::ui::traffic_chart::TrafficChart;
use crate::ui::{menu, tokens};
use cat_vpn_core::{
    AuthMode, ConnectionState, IkeV2AuthMode, ProtocolConfig, StatusSnapshot, VpnProfile,
};
use gtk4::gio;
use gtk4::prelude::*;
use libadwaita as adw;
use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::rc::Rc;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ProfileSectionKind {
    Connected,
    Pinned,
    Recent,
}

impl ProfileSectionKind {
    fn label_key(self) -> &'static str {
        match self {
            Self::Connected => "section-connected",
            Self::Pinned => "section-pinned",
            Self::Recent => "section-recent",
        }
    }
}

pub(super) struct ProfileSection<'a> {
    pub kind: ProfileSectionKind,
    pub rows: Vec<(&'a VpnProfile, Option<&'a StatusSnapshot>)>,
}

/// Groups profiles into mutually exclusive dashboard sections ordered by
/// `Connected > Pinned > Recent`, omitting empty sections.
///
/// Only profiles whose active session is `ConnectionState::Connected` enter
/// `Connected`; in-progress or failed states stay in `Pinned` or `Recent`.
pub(super) fn partition_profiles<'a>(
    profiles: &'a [VpnProfile],
    sessions: &'a BTreeMap<u64, StatusSnapshot>,
) -> Vec<ProfileSection<'a>> {
    let mut connected = Vec::new();
    let mut pinned = Vec::new();
    let mut recent = Vec::new();

    for profile in profiles {
        let pid = profile.id.to_string();
        let session = sessions
            .values()
            .filter(|s| s.profile_id.as_deref() == Some(pid.as_str()))
            .max_by_key(|s| (u8::from(s.state.is_active()), s.session_id));

        if session.is_some_and(|s| s.state == ConnectionState::Connected) {
            connected.push((profile, session));
        } else if profile.pinned {
            pinned.push((profile, session));
        } else {
            recent.push((profile, session));
        }
    }

    connected.sort_by(|(a, _), (b, _)| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.id.cmp(&b.id))
    });
    pinned.sort_by(|(a, _), (b, _)| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.id.cmp(&b.id))
    });
    recent.sort_by(|(a, _), (b, _)| {
        Reverse(a.last_connected_at)
            .cmp(&Reverse(b.last_connected_at))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut sections = Vec::with_capacity(3);
    for (kind, rows) in [
        (ProfileSectionKind::Connected, connected),
        (ProfileSectionKind::Pinned, pinned),
        (ProfileSectionKind::Recent, recent),
    ] {
        if !rows.is_empty() {
            sections.push(ProfileSection { kind, rows });
        }
    }
    sections
}

#[derive(Clone)]
pub struct MainPageCallbacks {
    pub on_open_drawer: Rc<dyn Fn()>,
    pub on_import_profile: Rc<dyn Fn()>,
    pub on_add_manual: Rc<dyn Fn()>,
    pub on_open_logs: Rc<dyn Fn()>,
    pub on_open_settings: Rc<dyn Fn()>,
    pub on_open_about: Rc<dyn Fn()>,
    pub on_toggle_details: Rc<dyn Fn(Uuid)>,
    pub on_connect_profile: Rc<dyn Fn(Uuid)>,
    pub on_disconnect_session: Rc<dyn Fn(u64)>,
    pub on_edit_profile: Rc<dyn Fn(Uuid)>,
    pub on_toggle_pin: Rc<dyn Fn(Uuid)>,
    pub on_toggle_auto_connect: Rc<dyn Fn(Uuid)>,
    pub on_duplicate_profile: Rc<dyn Fn(Uuid)>,
    pub on_delete_profile: Rc<dyn Fn(Uuid)>,
}

#[derive(Clone)]
struct DetailWidgets {
    profile_id: Uuid,
    ip_value: gtk4::Label,
    uptime_value: gtk4::Label,
    traffic_value: gtk4::Label,
    chart: TrafficChart,
}

#[derive(Clone)]
pub struct MainPage {
    pub page: adw::NavigationPage,
    _dashboard_status: Rc<DashboardStatus>,
    profiles_list: gtk4::Box,
    profiles_scroll: gtk4::ScrolledWindow,
    empty_status: adw::StatusPage,
    details: RefCell<Option<DetailWidgets>>,
    history: Rc<RefCell<TrafficHistory>>,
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
            .tooltip_text(tr("menu"))
            .css_classes(["flat"])
            .build();
        {
            let cb = Rc::clone(&callbacks.on_open_drawer);
            menu_btn.connect_clicked(move |_| cb());
        }

        let dashboard_status = DashboardStatus::new();

        let (add_popover, add_items) = menu::menu_popover();
        for (label, callback) in [
            ("import-file-action", &callbacks.on_import_profile),
            ("add-manually", &callbacks.on_add_manual),
        ] {
            let item = menu::menu_item_button(&tr(label), false);
            let popover = add_popover.downgrade();
            let cb = Rc::clone(callback);
            item.connect_clicked(move |_| {
                if let Some(popover) = popover.upgrade() {
                    popover.popdown();
                }
                cb();
            });
            add_items.append(&item);
        }
        let add_btn = menu::menu_button("list-add-symbolic", &tr("add-profile"), &add_popover);

        let about_btn = gtk4::Button::builder()
            .icon_name("help-about-symbolic")
            .tooltip_text(tr("about"))
            .css_classes(["flat"])
            .build();
        {
            let cb = Rc::clone(&callbacks.on_open_about);
            about_btn.connect_clicked(move |_| cb());
        }

        action_strip.append(&menu_btn);
        action_strip.append(&dashboard_status.widget);
        action_strip.append(&add_btn);
        action_strip.append(&about_btn);
        root_box.append(&action_strip);

        let profiles_list = gtk4::Box::builder()
            .orientation(gtk4::Orientation::Vertical)
            .spacing(tokens::SPACE_12)
            .margin_start(tokens::PAGE_MARGIN)
            .margin_end(tokens::PAGE_MARGIN)
            .margin_bottom(tokens::PAGE_MARGIN)
            .hexpand(true)
            .build();

        let profiles_scroll = gtk4::ScrolledWindow::builder()
            .hscrollbar_policy(gtk4::PolicyType::Never)
            .vexpand(true)
            .propagate_natural_height(false)
            .child(&profiles_list)
            .build();

        let empty_status = adw::StatusPage::builder()
            .icon_name("network-vpn-symbolic")
            .title(tr("empty-profiles"))
            .description(tr("empty-profiles-hint"))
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
            .label(tr("import-file-action"))
            .css_classes(["suggested-action", "pill"])
            .build();
        let empty_add_btn = gtk4::Button::builder()
            .label(tr("add-manually"))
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
            _dashboard_status: dashboard_status,
            profiles_list,
            profiles_scroll,
            empty_status,
            details: RefCell::new(None),
            history,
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
        expanded_id: Option<Uuid>,
        sessions: &BTreeMap<u64, StatusSnapshot>,
    ) {
        while let Some(child) = self.profiles_list.first_child() {
            self.profiles_list.remove(&child);
        }
        let previously_expanded = self.details.borrow_mut().take().map(|d| d.profile_id);

        let has_profiles = !profiles.is_empty();
        self.profiles_scroll.set_visible(has_profiles);
        self.empty_status.set_visible(!has_profiles);

        let sections = partition_profiles(profiles, sessions);

        let mut new_details = None;
        let mut scroll_target: Option<gtk4::Box> = None;
        for section in sections {
            let section_box = gtk4::Box::builder()
                .orientation(gtk4::Orientation::Vertical)
                .spacing(tokens::SPACE_6)
                .build();

            let header = gtk4::Box::builder()
                .orientation(gtk4::Orientation::Horizontal)
                .spacing(tokens::SPACE_6)
                .margin_start(tokens::SPACE_2)
                .build();
            let heading = gtk4::Label::builder()
                .label(tr(section.kind.label_key()))
                .xalign(0.0)
                .css_classes(["dim-label", "section-heading"])
                .build();
            let count_badge = gtk4::Label::builder()
                .label(section.rows.len().to_string())
                .valign(gtk4::Align::Center)
                .css_classes(["dim-label", "section-count"])
                .build();
            header.append(&heading);
            header.append(&count_badge);
            section_box.append(&header);

            let section_card = gtk4::Box::builder()
                .orientation(gtk4::Orientation::Vertical)
                .hexpand(true)
                .css_classes(["card"])
                .build();

            for (index, (profile, session)) in section.rows.into_iter().enumerate() {
                if index > 0 {
                    section_card.append(&gtk4::Separator::new(gtk4::Orientation::Horizontal));
                }

                let pid = profile.id;
                let state = session.map(|s| s.state);
                let connected = state == Some(ConnectionState::Connected);
                let expanded = connected && expanded_id == Some(pid);

                let item = gtk4::Box::builder()
                    .orientation(gtk4::Orientation::Vertical)
                    .spacing(tokens::SPACE_8)
                    .margin_top(tokens::SPACE_10)
                    .margin_bottom(tokens::SPACE_10)
                    .margin_start(tokens::SPACE_12)
                    .margin_end(tokens::SPACE_12)
                    .build();
                let row = gtk4::Box::builder()
                    .orientation(gtk4::Orientation::Horizontal)
                    .spacing(tokens::SPACE_10)
                    .build();

                let prefix = build_profile_prefix(state);
                prefix.set_valign(gtk4::Align::Center);
                row.append(&prefix);

                let text_box = gtk4::Box::builder()
                    .orientation(gtk4::Orientation::Vertical)
                    .spacing(tokens::SPACE_2)
                    .hexpand(true)
                    .valign(gtk4::Align::Center)
                    .build();
                let title = gtk4::Label::builder()
                    .label(&profile.name)
                    .xalign(0.0)
                    .ellipsize(gtk4::pango::EllipsizeMode::End)
                    .css_classes(["heading"])
                    .build();
                let subtitle = gtk4::Label::builder()
                    .label(profile_subtitle(profile, session))
                    .xalign(0.0)
                    .ellipsize(gtk4::pango::EllipsizeMode::End)
                    .css_classes(["dim-label", "caption"])
                    .build();
                text_box.append(&title);
                text_box.append(&subtitle);
                row.append(&text_box);

                let actions = gtk4::Box::builder()
                    .orientation(gtk4::Orientation::Horizontal)
                    .valign(gtk4::Align::Center)
                    .css_classes(["linked", "profile-actions"])
                    .build();
                let action = profile_action(state);
                let action_btn = gtk4::Button::builder()
                    .label(action.label())
                    .tooltip_text(action.tooltip())
                    .build();
                match action {
                    ProfileAction::Connect => action_btn.add_css_class("suggested-action"),
                    ProfileAction::Disconnect | ProfileAction::Disconnecting => {
                        action_btn.add_css_class("destructive-action");
                    }
                    ProfileAction::Connecting => {}
                }
                if action == ProfileAction::Disconnecting {
                    action_btn.set_sensitive(false);
                } else if let Some(session_id) = session
                    .filter(|s| s.state.is_active())
                    .map(|s| s.session_id)
                {
                    let cb = Rc::clone(&self.callbacks.on_disconnect_session);
                    action_btn.connect_clicked(move |_| cb(session_id));
                } else {
                    let cb = Rc::clone(&self.callbacks.on_connect_profile);
                    action_btn.connect_clicked(move |_| cb(pid));
                }
                actions.append(&action_btn);

                let menu_btn = self.build_profile_row_menu(
                    pid,
                    profile.pinned,
                    profile.policy.auto_connect_on_startup,
                );
                menu_btn.remove_css_class("flat");
                actions.append(&menu_btn);
                if connected {
                    let (icon, tooltip) = if expanded {
                        ("pan-up-symbolic", "hide-details")
                    } else {
                        ("pan-down-symbolic", "show-details")
                    };
                    let tooltip = tr(tooltip);
                    let details_btn = gtk4::Button::builder()
                        .icon_name(icon)
                        .tooltip_text(&tooltip)
                        .build();
                    details_btn.update_property(&[gtk4::accessible::Property::Label(&tooltip)]);
                    details_btn.update_state(&[gtk4::accessible::State::Expanded(Some(expanded))]);
                    let cb = Rc::clone(&self.callbacks.on_toggle_details);
                    details_btn.connect_clicked(move |_| cb(pid));
                    actions.append(&details_btn);
                }
                row.append(&actions);
                item.append(&row);

                if expanded {
                    let (details_box, widgets) = self.build_details(pid);
                    item.append(&details_box);
                    new_details = Some(widgets);
                    if previously_expanded != Some(pid) {
                        scroll_target = Some(item.clone());
                    }
                }

                section_card.append(&item);
            }

            section_box.append(&section_card);
            self.profiles_list.append(&section_box);
        }
        if let Some(target) = scroll_target {
            if let Some(viewport) = self.profiles_list.parent().and_downcast::<gtk4::Viewport>() {
                viewport.scroll_to(&target, None);
            }
        }
        self.details.replace(new_details);
    }

    fn build_profile_row_menu(
        &self,
        pid: Uuid,
        pinned: bool,
        auto_connect: bool,
    ) -> gtk4::MenuButton {
        let (popover, vbox) = menu::menu_popover();

        let pin_btn = menu::menu_toggle_item(&tr("pin"), pinned);
        let auto_connect_btn = menu::menu_toggle_item(&tr("auto-connect"), auto_connect);
        let edit_btn = menu::menu_item_button(&tr("edit"), false);
        let dup_btn = menu::menu_item_button(&tr("duplicate"), false);
        let del_btn = menu::menu_item_button(&tr("delete"), true);

        {
            let pop = popover.downgrade();
            let cb = Rc::clone(&self.callbacks.on_toggle_pin);
            pin_btn.connect_clicked(move |_| {
                if let Some(pop) = pop.upgrade() {
                    pop.popdown();
                }
                cb(pid);
            });
        }
        {
            let pop = popover.downgrade();
            let cb = Rc::clone(&self.callbacks.on_toggle_auto_connect);
            auto_connect_btn.connect_clicked(move |_| {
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

        vbox.append(&pin_btn);
        vbox.append(&auto_connect_btn);
        vbox.append(&edit_btn);
        vbox.append(&dup_btn);
        vbox.append(&del_btn);

        menu::menu_button("view-more-symbolic", &tr("profile-actions"), &popover)
    }

    fn build_details(&self, profile_id: Uuid) -> (gtk4::Box, DetailWidgets) {
        let details_box = gtk4::Box::builder()
            .orientation(gtk4::Orientation::Vertical)
            .spacing(tokens::SPACE_8)
            .build();

        let metrics_box = gtk4::Box::builder()
            .orientation(gtk4::Orientation::Horizontal)
            .spacing(tokens::SPACE_6)
            .homogeneous(true)
            .build();
        let (ip_col, ip_value) = build_metric_tile(&tr("ip-address"), "—");
        let (uptime_col, uptime_value) = build_metric_tile(&tr("duration"), "00:00");
        let (traffic_col, traffic_value) = build_metric_tile("↓ / ↑", "0 B / 0 B");
        metrics_box.append(&ip_col);
        metrics_box.append(&uptime_col);
        metrics_box.append(&traffic_col);
        details_box.append(&metrics_box);

        let chart = TrafficChart::new(self.history.clone());
        chart.widget().set_visible(true);
        details_box.append(chart.widget());

        (
            details_box,
            DetailWidgets {
                profile_id,
                ip_value,
                uptime_value,
                traffic_value,
                chart,
            },
        )
    }

    pub fn refresh_traffic(&self) {
        if let Some(details) = self.details.borrow().as_ref() {
            details.chart.refresh();
        }
    }

    pub fn update_uptime(&self, snapshot: &StatusSnapshot, now_epoch: u64) {
        let details = self.details.borrow();
        let Some(details) = details.as_ref() else {
            return;
        };
        if snapshot.state != ConnectionState::Connected || !details_matches(details, snapshot) {
            return;
        }
        set_duration(&details.uptime_value, snapshot, now_epoch);
    }

    pub fn update_status(&self, snapshot: &StatusSnapshot, now_epoch: u64) {
        let details = self.details.borrow();
        let Some(details) = details.as_ref() else {
            return;
        };
        if snapshot.state != ConnectionState::Connected || !details_matches(details, snapshot) {
            return;
        }

        let ip = snapshot
            .vpn_ip
            .as_deref()
            .map_or_else(|| tr("assigned"), str::to_owned);
        if details.ip_value.text() != ip {
            details.ip_value.set_text(&ip);
        }
        let traffic = format!(
            "{} / {}",
            format_bytes(snapshot.bytes_in),
            format_bytes(snapshot.bytes_out)
        );
        if details.traffic_value.text() != traffic {
            details.traffic_value.set_text(&traffic);
        }
        set_duration(&details.uptime_value, snapshot, now_epoch);
        details.chart.refresh();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProfileAction {
    Connect,
    Connecting,
    Disconnect,
    Disconnecting,
}

impl ProfileAction {
    fn label(self) -> String {
        tr(match self {
            Self::Connect => "connect",
            Self::Connecting => "connecting",
            Self::Disconnect | Self::Disconnecting => "disconnect",
        })
    }

    fn tooltip(self) -> String {
        tr(match self {
            Self::Connect => "connect",
            Self::Connecting => "cancel-connection",
            Self::Disconnect => "disconnect",
            Self::Disconnecting => "disconnecting",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProfilePrefix {
    Globe,
    Spinner,
    Check,
}

fn profile_action(state: Option<ConnectionState>) -> ProfileAction {
    match state {
        Some(ConnectionState::Connected) => ProfileAction::Disconnect,
        Some(
            ConnectionState::Connecting
            | ConnectionState::WaitingForBrowserAuth
            | ConnectionState::Reconnecting,
        ) => ProfileAction::Connecting,
        Some(ConnectionState::Disconnecting) => ProfileAction::Disconnecting,
        Some(ConnectionState::Disconnected | ConnectionState::Error) | None => {
            ProfileAction::Connect
        }
    }
}

fn profile_prefix_kind(state: Option<ConnectionState>) -> ProfilePrefix {
    match state {
        Some(ConnectionState::Connected) => ProfilePrefix::Check,
        Some(
            ConnectionState::Connecting
            | ConnectionState::WaitingForBrowserAuth
            | ConnectionState::Reconnecting
            | ConnectionState::Disconnecting,
        ) => ProfilePrefix::Spinner,
        Some(ConnectionState::Disconnected | ConnectionState::Error) | None => ProfilePrefix::Globe,
    }
}

fn build_profile_prefix(state: Option<ConnectionState>) -> gtk4::Widget {
    match profile_prefix_kind(state) {
        ProfilePrefix::Globe => gtk4::Image::builder()
            .icon_name("web-browser-symbolic")
            .pixel_size(tokens::NAV_ICON_SIZE)
            .build()
            .upcast(),
        ProfilePrefix::Spinner => {
            let spinner = gtk4::Spinner::new();
            spinner.set_spinning(true);
            spinner.set_size_request(tokens::NAV_ICON_SIZE, tokens::NAV_ICON_SIZE);
            spinner.upcast()
        }
        ProfilePrefix::Check => gtk4::Image::builder()
            .icon_name("object-select-symbolic")
            .pixel_size(tokens::NAV_ICON_SIZE)
            .build()
            .upcast(),
    }
}

fn profile_subtitle(profile: &VpnProfile, session: Option<&StatusSnapshot>) -> String {
    let protocol = profile.protocol.display_name();
    let subtitle = match &profile.config {
        ProtocolConfig::OpenVpn(ovpn) => {
            let remote = ovpn.remote_host.trim();
            let host = if remote.is_empty() {
                tr("custom-remote")
            } else {
                remote.to_owned()
            };
            let port = ovpn.remote_port;
            let auth = tr(match ovpn.auth_mode {
                AuthMode::WebAuthSaml => "auth-sso-short",
                AuthMode::UserPass => "auth-user-pass-short",
                AuthMode::Certificate => "auth-certificate-short",
                AuthMode::UserPassCert => "auth-combined-short",
            });
            format!("{protocol} • {host}:{port} • {auth}")
        }
        ProtocolConfig::WireGuard(wg) => {
            let endpoint = wg.endpoint.trim();
            let endpoint = if endpoint.is_empty() {
                tr("no-endpoint")
            } else {
                endpoint.to_owned()
            };
            let address = wg
                .addresses
                .first()
                .cloned()
                .unwrap_or_else(|| tr("unassigned"));
            format!("{protocol} • {endpoint} • {address}")
        }
        ProtocolConfig::IkeV2(ike) => {
            let remote = ike.remote_host.trim();
            let host = if remote.is_empty() {
                tr("custom-remote")
            } else {
                remote.to_owned()
            };
            let auth = tr(match ike.auth_mode {
                IkeV2AuthMode::EapMschapv2 => "ikev2-auth-eap-mschapv2-short",
                IkeV2AuthMode::Psk => "ikev2-auth-psk-short",
                IkeV2AuthMode::Certificate => "ikev2-auth-certificate-short",
                IkeV2AuthMode::EapTls => "ikev2-auth-eap-tls-short",
            });
            format!("{protocol} • {host} • {auth}")
        }
    };
    let Some(session) = session else {
        return subtitle;
    };
    let status = match session.state {
        ConnectionState::Disconnected => return subtitle,
        ConnectionState::Connecting => tr("connecting-progress"),
        ConnectionState::WaitingForBrowserAuth => tr("waiting-sign-in"),
        ConnectionState::Connected => tr("connected"),
        ConnectionState::Error => session
            .error_message
            .clone()
            .unwrap_or_else(|| tr("connection-failed")),
        ConnectionState::Reconnecting if session.reconnect_attempt > 0 => {
            trf!("profile-retry", attempt = session.reconnect_attempt)
        }
        ConnectionState::Reconnecting => tr("reconnecting"),
        ConnectionState::Disconnecting => tr("disconnecting"),
    };
    format!("{subtitle} • {status}")
}

fn details_matches(details: &DetailWidgets, snapshot: &StatusSnapshot) -> bool {
    snapshot
        .profile_id
        .as_deref()
        .and_then(|id| Uuid::parse_str(id).ok())
        == Some(details.profile_id)
}

fn set_duration(label: &gtk4::Label, snapshot: &StatusSnapshot, now_epoch: u64) {
    let secs = snapshot
        .connected_since_epoch
        .map(|s| now_epoch.saturating_sub(s))
        .unwrap_or(0);
    let duration = format_duration(secs);
    if label.text() != duration {
        label.set_text(&duration);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_action_tracks_connection_state() {
        assert_eq!(profile_action(None), ProfileAction::Connect);
        assert_eq!(
            profile_action(Some(ConnectionState::Disconnected)),
            ProfileAction::Connect
        );
        assert_eq!(
            profile_action(Some(ConnectionState::Error)),
            ProfileAction::Connect
        );
        assert_eq!(
            profile_action(Some(ConnectionState::Connecting)),
            ProfileAction::Connecting
        );
        assert_eq!(
            profile_action(Some(ConnectionState::WaitingForBrowserAuth)),
            ProfileAction::Connecting
        );
        assert_eq!(
            profile_action(Some(ConnectionState::Reconnecting)),
            ProfileAction::Connecting
        );
        assert_eq!(
            profile_action(Some(ConnectionState::Connected)),
            ProfileAction::Disconnect
        );
        assert_eq!(
            profile_action(Some(ConnectionState::Disconnecting)),
            ProfileAction::Disconnecting
        );
        assert_eq!(ProfileAction::Connect.label(), "Connect");
        assert_eq!(ProfileAction::Connecting.label(), "Connecting");
        assert_eq!(ProfileAction::Disconnect.label(), "Disconnect");
        assert_eq!(ProfileAction::Disconnecting.label(), "Disconnect");
    }

    #[test]
    fn profile_prefix_shows_globe_spinner_or_check() {
        assert_eq!(profile_prefix_kind(None), ProfilePrefix::Globe);
        assert_eq!(
            profile_prefix_kind(Some(ConnectionState::Disconnected)),
            ProfilePrefix::Globe
        );
        assert_eq!(
            profile_prefix_kind(Some(ConnectionState::Error)),
            ProfilePrefix::Globe
        );
        assert_eq!(
            profile_prefix_kind(Some(ConnectionState::Connecting)),
            ProfilePrefix::Spinner
        );
        assert_eq!(
            profile_prefix_kind(Some(ConnectionState::WaitingForBrowserAuth)),
            ProfilePrefix::Spinner
        );
        assert_eq!(
            profile_prefix_kind(Some(ConnectionState::Reconnecting)),
            ProfilePrefix::Spinner
        );
        assert_eq!(
            profile_prefix_kind(Some(ConnectionState::Disconnecting)),
            ProfilePrefix::Spinner
        );
        assert_eq!(
            profile_prefix_kind(Some(ConnectionState::Connected)),
            ProfilePrefix::Check
        );
    }

    #[test]
    fn partition_profiles_groups_connected_pinned_recent_and_sorts_recency() {
        let mut p_conn_pinned = VpnProfile::new_manual("Zebra".into(), Default::default());
        p_conn_pinned.pinned = true;
        let p_conn_other = VpnProfile::new_manual("Alpha".into(), Default::default());

        let mut p_pinned_connecting = VpnProfile::new_manual("Beta".into(), Default::default());
        p_pinned_connecting.pinned = true;
        let mut p_pinned_idle = VpnProfile::new_manual("Gamma".into(), Default::default());
        p_pinned_idle.pinned = true;

        let mut p_recent_old = VpnProfile::new_manual("Delta".into(), Default::default());
        p_recent_old.last_connected_at = Some(100);
        let mut p_recent_new = VpnProfile::new_manual("Omega".into(), Default::default());
        p_recent_new.last_connected_at = Some(200);
        let p_never_b = VpnProfile::new_manual("Charlie".into(), Default::default());
        let p_never_a = VpnProfile::new_manual("Bravo".into(), Default::default());

        let sessions = BTreeMap::from([
            (
                1,
                StatusSnapshot {
                    session_id: 1,
                    state: ConnectionState::Connected,
                    profile_id: Some(p_conn_pinned.id.to_string()),
                    ..Default::default()
                },
            ),
            (
                2,
                StatusSnapshot {
                    session_id: 2,
                    state: ConnectionState::Connected,
                    profile_id: Some(p_conn_other.id.to_string()),
                    ..Default::default()
                },
            ),
            (
                3,
                StatusSnapshot {
                    session_id: 3,
                    state: ConnectionState::Connecting,
                    profile_id: Some(p_pinned_connecting.id.to_string()),
                    ..Default::default()
                },
            ),
            (
                4,
                StatusSnapshot {
                    session_id: 4,
                    state: ConnectionState::Error,
                    profile_id: Some(p_recent_old.id.to_string()),
                    ..Default::default()
                },
            ),
        ]);

        let profiles = vec![
            p_conn_pinned,
            p_conn_other,
            p_pinned_connecting,
            p_pinned_idle,
            p_recent_old,
            p_recent_new,
            p_never_b,
            p_never_a,
        ];
        let sections = partition_profiles(&profiles, &sessions);
        assert_eq!(sections.len(), 3);

        assert_eq!(sections[0].kind, ProfileSectionKind::Connected);
        let conn_names: Vec<&str> = sections[0]
            .rows
            .iter()
            .map(|(p, _)| p.name.as_str())
            .collect();
        assert_eq!(conn_names, vec!["Alpha", "Zebra"]);

        assert_eq!(sections[1].kind, ProfileSectionKind::Pinned);
        let pin_names: Vec<&str> = sections[1]
            .rows
            .iter()
            .map(|(p, _)| p.name.as_str())
            .collect();
        assert_eq!(pin_names, vec!["Beta", "Gamma"]);

        assert_eq!(sections[2].kind, ProfileSectionKind::Recent);
        let recent_names: Vec<&str> = sections[2]
            .rows
            .iter()
            .map(|(p, _)| p.name.as_str())
            .collect();
        assert_eq!(recent_names, vec!["Omega", "Delta", "Bravo", "Charlie"]);
    }

    #[test]
    fn partition_profiles_omits_empty_sections() {
        let profiles = [VpnProfile::new_manual("Only".into(), Default::default())];
        let sessions = BTreeMap::new();
        let sections = partition_profiles(&profiles, &sessions);
        assert_eq!(sections.len(), 1);
        assert_eq!(sections[0].kind, ProfileSectionKind::Recent);
        assert_eq!(sections[0].rows.len(), 1);
    }
}
