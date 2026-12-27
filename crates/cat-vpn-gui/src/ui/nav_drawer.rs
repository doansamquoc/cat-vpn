use crate::i18n::tr;
use crate::ui::tokens;
use gtk4::prelude::*;
use std::rc::Rc;

#[derive(Clone)]
pub struct NavDrawerCallbacks {
    pub on_close: Rc<dyn Fn()>,
    pub on_go_home: Rc<dyn Fn()>,
    pub on_open_logs: Rc<dyn Fn()>,
    pub on_open_settings: Rc<dyn Fn()>,
    pub on_open_about: Rc<dyn Fn()>,
    pub on_import_profile: Rc<dyn Fn()>,
    pub on_add_manual: Rc<dyn Fn()>,
}

#[derive(Clone)]
pub struct NavDrawer {
    root: gtk4::Box,
    listbox: gtk4::ListBox,
    row_home: gtk4::ListBoxRow,
    row_logs: gtk4::ListBoxRow,
    row_settings: gtk4::ListBoxRow,
    logs_badge: gtk4::Label,
}

impl NavDrawer {
    pub fn new(callbacks: NavDrawerCallbacks) -> Self {
        let root = gtk4::Box::builder()
            .orientation(gtk4::Orientation::Vertical)
            .width_request(tokens::DRAWER_WIDTH)
            .css_classes(["drawer-panel"])
            .build();

        // Brand Header
        let header = gtk4::Box::builder()
            .orientation(gtk4::Orientation::Horizontal)
            .spacing(tokens::SPACE_10)
            .valign(gtk4::Align::Center)
            .css_classes(["drawer-header"])
            .build();

        let brand_text = gtk4::Box::builder()
            .orientation(gtk4::Orientation::Vertical)
            .spacing(tokens::SPACE_1)
            .hexpand(true)
            .build();
        let brand_title = gtk4::Label::builder()
            .label("Cat VPN")
            .xalign(0.0)
            .css_classes(["heading"])
            .build();
        let brand_sub = gtk4::Label::builder()
            .label(tr("vpn-manager"))
            .xalign(0.0)
            .css_classes(["dim-label", "caption"])
            .build();
        brand_text.append(&brand_title);
        brand_text.append(&brand_sub);

        let close_btn = gtk4::Button::builder()
            .icon_name("window-close-symbolic")
            .tooltip_text(tr("close-menu"))
            .css_classes(["flat"])
            .valign(gtk4::Align::Center)
            .build();
        {
            let cb = Rc::clone(&callbacks.on_close);
            close_btn.connect_clicked(move |_| cb());
        }

        header.append(&brand_text);
        header.append(&close_btn);
        root.append(&header);
        root.append(&gtk4::Separator::new(gtk4::Orientation::Horizontal));

        // Navigation List
        let listbox = gtk4::ListBox::builder()
            .selection_mode(gtk4::SelectionMode::Single)
            .activate_on_single_click(true)
            .vexpand(true)
            .css_classes(["navigation-sidebar"])
            .build();

        let (row_home, _) = build_nav_row("main", "go-home-symbolic", &tr("back-home"), false);
        let (row_logs, logs_badge_opt) = build_nav_row(
            "logs",
            "utilities-terminal-symbolic",
            &tr("connection-logs"),
            true,
        );
        let (row_settings, _) =
            build_nav_row("settings", "emblem-system-symbolic", &tr("settings"), false);
        let (row_about, _) = build_nav_row("about", "help-about-symbolic", &tr("about"), false);

        let logs_badge = logs_badge_opt.expect("logs row badge exists");

        listbox.append(&row_home);
        listbox.append(&row_logs);
        listbox.append(&row_settings);
        listbox.append(&row_about);
        listbox.select_row(Some(&row_home));

        {
            let cb_home = Rc::clone(&callbacks.on_go_home);
            let cb_logs = Rc::clone(&callbacks.on_open_logs);
            let cb_settings = Rc::clone(&callbacks.on_open_settings);
            let cb_about = Rc::clone(&callbacks.on_open_about);
            let cb_close = Rc::clone(&callbacks.on_close);
            let row_home_ref = row_home.clone();
            listbox.connect_row_activated(move |lb, row| {
                let tag = row.widget_name();
                cb_close();
                match tag.as_str() {
                    "main" => cb_home(),
                    "logs" => cb_logs(),
                    "settings" => cb_settings(),
                    "about" => {
                        lb.select_row(Some(&row_home_ref));
                        cb_about();
                    }
                    _ => {}
                }
            });
        }

        let nav_scroll = gtk4::ScrolledWindow::builder()
            .hscrollbar_policy(gtk4::PolicyType::Never)
            .vexpand(true)
            .child(&listbox)
            .build();
        root.append(&nav_scroll);

        root.append(&gtk4::Separator::new(gtk4::Orientation::Horizontal));

        // Footer Quick Actions
        let footer = gtk4::Box::builder()
            .orientation(gtk4::Orientation::Vertical)
            .spacing(tokens::SPACE_6)
            .margin_top(tokens::DRAWER_FOOTER_MARGIN_TOP)
            .margin_bottom(tokens::DRAWER_FOOTER_MARGIN_BOTTOM)
            .margin_start(tokens::DRAWER_FOOTER_MARGIN_SIDE)
            .margin_end(tokens::DRAWER_FOOTER_MARGIN_SIDE)
            .build();

        let import_btn = gtk4::Button::builder()
            .label(tr("import-file-action"))
            .css_classes(["suggested-action", "pill"])
            .hexpand(true)
            .build();
        {
            let cb_close = Rc::clone(&callbacks.on_close);
            let cb_imp = Rc::clone(&callbacks.on_import_profile);
            import_btn.connect_clicked(move |_| {
                cb_close();
                cb_imp();
            });
        }

        let add_btn = gtk4::Button::builder()
            .label(tr("add-manually"))
            .css_classes(["flat"])
            .hexpand(true)
            .build();
        {
            let cb_close = Rc::clone(&callbacks.on_close);
            let cb_add = Rc::clone(&callbacks.on_add_manual);
            add_btn.connect_clicked(move |_| {
                cb_close();
                cb_add();
            });
        }

        footer.append(&import_btn);
        footer.append(&add_btn);
        root.append(&footer);

        Self {
            root,
            listbox,
            row_home,
            row_logs,
            row_settings,
            logs_badge,
        }
    }

    pub fn widget(&self) -> &gtk4::Box {
        &self.root
    }

    pub fn set_active_tag(&self, tag: &str) {
        let row = match tag {
            "logs" => &self.row_logs,
            "settings" => &self.row_settings,
            _ => &self.row_home,
        };
        self.listbox.select_row(Some(row));
    }

    pub fn set_logs_count(&self, count: usize) {
        if count == 0 {
            self.logs_badge.set_visible(false);
        } else {
            let text = count.to_string();
            if self.logs_badge.text() != text {
                self.logs_badge.set_text(&text);
            }
            self.logs_badge.set_visible(true);
        }
    }
}

fn build_nav_row(
    tag: &str,
    icon_name: &str,
    label_text: &str,
    with_badge: bool,
) -> (gtk4::ListBoxRow, Option<gtk4::Label>) {
    let hbox = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Horizontal)
        .spacing(tokens::SPACE_10)
        .margin_top(tokens::NAV_ROW_MARGIN_V)
        .margin_bottom(tokens::NAV_ROW_MARGIN_V)
        .margin_start(tokens::NAV_ROW_MARGIN_H)
        .margin_end(tokens::NAV_ROW_MARGIN_H)
        .build();

    let icon = gtk4::Image::builder()
        .icon_name(icon_name)
        .pixel_size(tokens::NAV_ICON_SIZE)
        .build();
    let label = gtk4::Label::builder()
        .label(label_text)
        .xalign(0.0)
        .hexpand(true)
        .build();

    hbox.append(&icon);
    hbox.append(&label);

    let badge_opt = if with_badge {
        let badge = gtk4::Label::builder()
            .css_classes(["drawer-badge"])
            .visible(false)
            .valign(gtk4::Align::Center)
            .build();
        hbox.append(&badge);
        Some(badge)
    } else {
        None
    };

    let row = gtk4::ListBoxRow::builder().name(tag).child(&hbox).build();
    (row, badge_opt)
}
