use crate::desktop_theme::DesktopTheme;
use crate::i18n::{tr, trf, LANGUAGES};
use crate::ui::tokens;
use cat_vpn_core::{
    AppSettings, EngineInstallState, EngineProgressEvent, EngineStatusInfo, ThemePreference,
};
use gtk4::prelude::*;
use libadwaita as adw;
use libadwaita::prelude::*;
use std::cell::RefCell;
use std::rc::Rc;

#[derive(Clone)]
pub struct EngineActionCallbacks {
    pub on_refresh: Rc<dyn Fn()>,
    pub on_install: Rc<dyn Fn(String)>,
    pub on_repair: Rc<dyn Fn(String)>,
    pub on_uninstall: Rc<dyn Fn(String)>,
}

struct ProgressDialogWidgets {
    dialog: adw::Dialog,
    spinner: gtk4::Spinner,
    title_label: gtk4::Label,
    buffer: gtk4::TextBuffer,
    text_view: gtk4::TextView,
    close_btn: gtk4::Button,
}

pub struct SettingsPage {
    pub page: adw::NavigationPage,
    window: gtk4::ApplicationWindow,
    engines_group: adw::PreferencesGroup,
    engine_rows: RefCell<Vec<adw::ActionRow>>,
    engine_cbs: EngineActionCallbacks,
    progress_dlg: Rc<RefCell<Option<ProgressDialogWidgets>>>,
}

impl SettingsPage {
    pub fn new(
        window: &gtk4::ApplicationWindow,
        initial: AppSettings,
        on_change: Rc<dyn Fn(AppSettings)>,
        engine_cbs: EngineActionCallbacks,
    ) -> Self {
        let state = Rc::new(RefCell::new(initial.clone()));

        let toolbar_view = adw::ToolbarView::new();
        let header = adw::HeaderBar::builder()
            .show_start_title_buttons(false)
            .show_end_title_buttons(false)
            .build();
        toolbar_view.add_top_bar(&header);

        let prefs_page = adw::PreferencesPage::new();

        // Appearance
        let appearance_group = adw::PreferencesGroup::builder()
            .title(tr("appearance"))
            .build();
        let theme_model = gtk4::StringList::new(&[&tr("follow-system"), &tr("light"), &tr("dark")]);
        let theme_row = adw::ComboRow::builder()
            .title(tr("color-scheme"))
            .model(&theme_model)
            .selected(initial.theme.to_index())
            .build();
        appearance_group.add(&theme_row);
        let language_names: Vec<_> = LANGUAGES.iter().map(|language| language.name).collect();
        let language_model = gtk4::StringList::new(&language_names);
        let language_row = adw::ComboRow::builder()
            .title(tr("language"))
            .subtitle(tr("language-restart"))
            .model(&language_model)
            .selected(
                LANGUAGES
                    .iter()
                    .position(|language| initial.language.as_deref() == Some(language.code))
                    .unwrap_or_default() as u32,
            )
            .build();
        appearance_group.add(&language_row);
        prefs_page.add(&appearance_group);

        // Behavior
        let behavior_group = adw::PreferencesGroup::builder()
            .title(tr("behavior"))
            .build();

        let tray_row = adw::SwitchRow::builder()
            .title(tr("minimize-to-tray"))
            .subtitle(tr("minimize-to-tray-hint"))
            .active(initial.minimize_to_tray)
            .build();
        let notif_row = adw::SwitchRow::builder()
            .title(tr("desktop-notifications"))
            .subtitle(tr("desktop-notifications-hint"))
            .active(initial.notifications)
            .build();
        let autoconnect_row = adw::SwitchRow::builder()
            .title(tr("auto-connect"))
            .subtitle(tr("auto-connect-hint"))
            .active(initial.auto_connect_on_startup)
            .build();
        let default_autoreconnect_row = adw::SwitchRow::builder()
            .title(tr("default-auto-reconnect"))
            .subtitle(tr("default-auto-reconnect-hint"))
            .active(initial.default_auto_reconnect)
            .build();
        let autostart_row = adw::SwitchRow::builder()
            .title(tr("start-on-login"))
            .subtitle(tr("start-on-login-hint"))
            .active(initial.autostart_on_login)
            .build();

        behavior_group.add(&tray_row);
        behavior_group.add(&notif_row);
        behavior_group.add(&autoconnect_row);
        behavior_group.add(&default_autoreconnect_row);
        behavior_group.add(&autostart_row);
        prefs_page.add(&behavior_group);

        // VPN Engines
        let refresh_btn = gtk4::Button::builder()
            .icon_name("view-refresh-symbolic")
            .tooltip_text(tr("refresh-engines"))
            .css_classes(["flat"])
            .build();
        {
            let cb = Rc::clone(&engine_cbs.on_refresh);
            refresh_btn.connect_clicked(move |_| cb());
        }
        let engines_group = adw::PreferencesGroup::builder()
            .title(tr("vpn-engines"))
            .description(tr("vpn-engines-hint"))
            .header_suffix(&refresh_btn)
            .build();

        let loading_row = adw::ActionRow::builder()
            .title(tr("checking-engines"))
            .build();
        engines_group.add(&loading_row);
        prefs_page.add(&engines_group);

        let scrolled = gtk4::ScrolledWindow::builder()
            .hscrollbar_policy(gtk4::PolicyType::Never)
            .vexpand(true)
            .child(&prefs_page)
            .build();

        toolbar_view.set_content(Some(&scrolled));

        {
            let st = Rc::clone(&state);
            let cb = Rc::clone(&on_change);
            language_row.connect_selected_notify(move |row| {
                if let Some(language) = LANGUAGES.get(row.selected() as usize) {
                    let mut s = st.borrow_mut();
                    s.language = Some(language.code.to_owned());
                    cb(s.clone());
                }
            });
        }
        {
            let st = Rc::clone(&state);
            let cb = Rc::clone(&on_change);
            theme_row.connect_selected_notify(move |row| {
                let pref = ThemePreference::from_index(row.selected());
                let mut s = st.borrow_mut();
                s.theme = pref;
                cb(s.clone());
            });
        }
        {
            let st = Rc::clone(&state);
            let cb = Rc::clone(&on_change);
            tray_row.connect_active_notify(move |row| {
                let mut s = st.borrow_mut();
                s.minimize_to_tray = row.is_active();
                cb(s.clone());
            });
        }
        {
            let st = Rc::clone(&state);
            let cb = Rc::clone(&on_change);
            notif_row.connect_active_notify(move |row| {
                let mut s = st.borrow_mut();
                s.notifications = row.is_active();
                cb(s.clone());
            });
        }
        {
            let st = Rc::clone(&state);
            let cb = Rc::clone(&on_change);
            autoconnect_row.connect_active_notify(move |row| {
                let mut s = st.borrow_mut();
                s.auto_connect_on_startup = row.is_active();
                cb(s.clone());
            });
        }
        {
            let st = Rc::clone(&state);
            let cb = Rc::clone(&on_change);
            default_autoreconnect_row.connect_active_notify(move |row| {
                let mut s = st.borrow_mut();
                s.default_auto_reconnect = row.is_active();
                cb(s.clone());
            });
        }
        {
            let st = Rc::clone(&state);
            let cb = Rc::clone(&on_change);
            autostart_row.connect_active_notify(move |row| {
                let enabled = row.is_active();
                sync_autostart_desktop(enabled);
                let mut s = st.borrow_mut();
                s.autostart_on_login = enabled;
                cb(s.clone());
            });
        }

        let page = adw::NavigationPage::builder()
            .title(tr("settings"))
            .tag("settings")
            .child(&toolbar_view)
            .build();

        Self {
            page,
            window: window.clone(),
            engines_group,
            engine_rows: RefCell::new(vec![loading_row]),
            engine_cbs,
            progress_dlg: Rc::new(RefCell::new(None)),
        }
    }

    pub fn update_engines(self: &Rc<Self>, engines: &[EngineStatusInfo]) {
        {
            let mut old = self.engine_rows.borrow_mut();
            for row in old.drain(..) {
                self.engines_group.remove(&row);
            }
        }

        let mut rows = self.engine_rows.borrow_mut();
        for eng in engines {
            let eid = eng.manifest.id.clone();
            let display = if eng.manifest.implemented {
                eng.manifest.display_name.clone()
            } else {
                trf!("engine-preview", name = eng.manifest.display_name.as_str())
            };

            let subtitle = match &eng.state {
                EngineInstallState::Installed { version, .. } => {
                    trf!("engine-installed", version = version.as_str())
                }
                EngineInstallState::NotInstalled => {
                    let description = match eid.as_str() {
                        "openvpn" => tr("engine-openvpn-description"),
                        "wireguard" => tr("engine-wireguard-description"),
                        _ => eng.manifest.description.clone(),
                    };
                    trf!("engine-not-installed", description = description)
                }
                EngineInstallState::Broken { reason } => {
                    trf!("engine-needs-repair", reason = reason.as_str())
                }
            };

            let row = adw::ActionRow::builder()
                .use_markup(false)
                .title(&display)
                .subtitle(&subtitle)
                .subtitle_lines(2)
                .build();

            let btn_box = gtk4::Box::builder()
                .orientation(gtk4::Orientation::Horizontal)
                .spacing(tokens::SPACE_4)
                .valign(gtk4::Align::Center)
                .build();

            match &eng.state {
                EngineInstallState::Installed { .. } => {
                    let repair_btn = gtk4::Button::builder()
                        .icon_name("emblem-synchronizing-symbolic")
                        .tooltip_text(tr("engine-repair-tooltip"))
                        .css_classes(["flat"])
                        .build();
                    {
                        let page = Rc::downgrade(self);
                        let id_c = eid.clone();
                        let name_c = eng.manifest.display_name.clone();
                        repair_btn.connect_clicked(move |_| {
                            let Some(page_c) = page.upgrade() else {
                                return;
                            };
                            page_c.open_progress_dialog(&trf!(
                                "engine-repairing",
                                name = name_c.as_str()
                            ));
                            (page_c.engine_cbs.on_repair)(id_c.clone());
                        });
                    }

                    let uninstall_btn = gtk4::Button::builder()
                        .icon_name("user-trash-symbolic")
                        .tooltip_text(tr("engine-uninstall-tooltip"))
                        .css_classes(["flat", "error"])
                        .build();
                    {
                        let page = Rc::downgrade(self);
                        let id_c = eid.clone();
                        let name_c = eng.manifest.display_name.clone();
                        uninstall_btn.connect_clicked(move |_| {
                            let Some(page_c) = page.upgrade() else {
                                return;
                            };
                            page_c.confirm_uninstall(&id_c, &name_c);
                        });
                    }

                    btn_box.append(&repair_btn);
                    btn_box.append(&uninstall_btn);
                }
                EngineInstallState::NotInstalled | EngineInstallState::Broken { .. } => {
                    let label = match &eng.state {
                        EngineInstallState::Broken { .. } => "repair",
                        _ => "install",
                    };
                    let install_btn = gtk4::Button::builder()
                        .label(tr(label))
                        .css_classes(["suggested-action"])
                        .build();
                    {
                        let page = Rc::downgrade(self);
                        let id_c = eid.clone();
                        let name_c = eng.manifest.display_name.clone();
                        let is_broken = matches!(eng.state, EngineInstallState::Broken { .. });
                        install_btn.connect_clicked(move |_| {
                            let Some(page_c) = page.upgrade() else {
                                return;
                            };
                            if is_broken {
                                page_c.open_progress_dialog(&trf!(
                                    "engine-repairing",
                                    name = name_c.as_str()
                                ));
                                (page_c.engine_cbs.on_repair)(id_c.clone());
                            } else {
                                page_c.open_progress_dialog(&trf!(
                                    "engine-installing",
                                    name = name_c.as_str()
                                ));
                                (page_c.engine_cbs.on_install)(id_c.clone());
                            }
                        });
                    }
                    btn_box.append(&install_btn);
                }
            }

            row.add_suffix(&btn_box);
            self.engines_group.add(&row);
            rows.push(row);
        }
    }

    fn confirm_uninstall(self: &Rc<Self>, engine_id: &str, display_name: &str) {
        let dialog = adw::AlertDialog::builder()
            .heading(trf!("engine-uninstall-title", name = display_name))
            .body(tr("engine-uninstall-body"))
            .build();
        dialog.add_responses(&[("cancel", &tr("cancel")), ("uninstall", &tr("uninstall"))]);
        dialog.set_response_appearance("uninstall", adw::ResponseAppearance::Destructive);
        dialog.set_default_response(Some("cancel"));
        dialog.set_close_response("cancel");

        let page = Rc::downgrade(self);
        let eid = engine_id.to_string();
        let dname = display_name.to_string();
        dialog.connect_response(None, move |_, resp| {
            if resp == "uninstall" {
                let Some(page_c) = page.upgrade() else {
                    return;
                };
                page_c.open_progress_dialog(&trf!("engine-uninstalling", name = dname.as_str()));
                (page_c.engine_cbs.on_uninstall)(eid.clone());
            }
        });
        dialog.present(Some(&self.window));
    }

    fn open_progress_dialog(&self, title: &str) {
        let dialog = adw::Dialog::builder()
            .title(title)
            .content_width(tokens::DIALOG_WIDTH)
            .can_close(false)
            .build();

        let vbox = gtk4::Box::builder()
            .orientation(gtk4::Orientation::Vertical)
            .spacing(tokens::SPACE_10)
            .margin_top(tokens::DIALOG_MARGIN)
            .margin_bottom(tokens::DIALOG_MARGIN)
            .margin_start(tokens::DIALOG_MARGIN)
            .margin_end(tokens::DIALOG_MARGIN)
            .build();

        let top_row = gtk4::Box::builder()
            .orientation(gtk4::Orientation::Horizontal)
            .spacing(tokens::SPACE_10)
            .valign(gtk4::Align::Center)
            .build();
        let spinner = gtk4::Spinner::builder().spinning(true).build();
        let title_label = gtk4::Label::builder()
            .label(title)
            .xalign(0.0)
            .css_classes(["title-4"])
            .build();
        top_row.append(&spinner);
        top_row.append(&title_label);
        vbox.append(&top_row);

        let buffer = gtk4::TextBuffer::new(None);
        buffer.set_enable_undo(false);
        let text_view = gtk4::TextView::builder()
            .buffer(&buffer)
            .editable(false)
            .cursor_visible(false)
            .monospace(true)
            .wrap_mode(gtk4::WrapMode::WordChar)
            .css_classes(["log-view"])
            .build();
        let scrolled = gtk4::ScrolledWindow::builder()
            .min_content_height(tokens::PROGRESS_LOG_MIN_HEIGHT)
            .hscrollbar_policy(gtk4::PolicyType::Never)
            .child(&text_view)
            .build();
        vbox.append(&scrolled);

        let close_btn = gtk4::Button::builder()
            .label(tr("close"))
            .sensitive(false)
            .halign(gtk4::Align::End)
            .build();
        {
            let dlg = dialog.downgrade();
            close_btn.connect_clicked(move |_| {
                if let Some(dlg) = dlg.upgrade() {
                    dlg.force_close();
                }
            });
            let slot = Rc::downgrade(&self.progress_dlg);
            dialog.connect_closed(move |dialog| {
                if let Some(slot) = slot.upgrade() {
                    slot.borrow_mut().take_if(|w| w.dialog == *dialog);
                }
            });
        }
        vbox.append(&close_btn);

        dialog.set_child(Some(&vbox));
        dialog.present(Some(&self.window));

        *self.progress_dlg.borrow_mut() = Some(ProgressDialogWidgets {
            dialog,
            spinner,
            title_label,
            buffer,
            text_view,
            close_btn,
        });
    }

    pub fn has_progress_dialog(&self) -> bool {
        self.progress_dlg.borrow().is_some()
    }

    pub fn append_engine_progress(&self, ev: &EngineProgressEvent) {
        let guard = self.progress_dlg.borrow();
        let Some(ref w) = *guard else {
            return;
        };
        let mut end = w.buffer.end_iter();
        w.buffer.insert(&mut end, &format!("{}\n", ev.line));
        // Keep the most recent 500 lines, even during a verbose package repair.
        let excess = w.buffer.line_count() - 501;
        if excess > 0 {
            if let Some(mut cut) = w.buffer.iter_at_line(excess) {
                w.buffer.delete(&mut w.buffer.start_iter(), &mut cut);
            }
        }
        let mut end2 = w.buffer.end_iter();
        w.text_view.scroll_to_iter(&mut end2, 0.0, false, 0.0, 1.0);

        if ev.done {
            w.spinner.set_spinning(false);
            w.spinner.set_visible(false);
            w.title_label.set_text(&tr(if ev.ok {
                "operation-completed"
            } else {
                "operation-failed"
            }));
            w.close_btn.set_sensitive(true);
            w.dialog.set_can_close(true);
            (self.engine_cbs.on_refresh)();
        }
    }
}

pub fn apply_theme(pref: ThemePreference, desktop: Option<&DesktopTheme>) {
    let style_mgr = adw::StyleManager::default();
    let scheme = match pref {
        ThemePreference::Light => adw::ColorScheme::ForceLight,
        ThemePreference::Dark => adw::ColorScheme::ForceDark,
        ThemePreference::System => match desktop {
            Some(d) if d.source != "default" => {
                if d.is_dark {
                    adw::ColorScheme::ForceDark
                } else {
                    adw::ColorScheme::ForceLight
                }
            }
            _ => adw::ColorScheme::Default,
        },
    };
    style_mgr.set_color_scheme(scheme);
}

pub fn sync_autostart_desktop(enabled: bool) {
    let Some(cfg_dir) = dirs::config_dir() else {
        return;
    };
    let autostart_dir = cfg_dir.join("autostart");
    let desktop_path = autostart_dir.join("cat-vpn.desktop");
    if enabled {
        if std::fs::create_dir_all(&autostart_dir).is_ok() {
            let content = "[Desktop Entry]\nType=Application\nName=Cat VPN\nExec=cat-vpn\nIcon=io.github.catvpn\nTerminal=false\nCategories=Network;VPN;\nX-GNOME-Autostart-enabled=true\n";
            let _ = std::fs::write(desktop_path, content);
        }
    } else if desktop_path.exists() {
        let _ = std::fs::remove_file(desktop_path);
    }
}
