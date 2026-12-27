use crate::dbus_client::{run_dbus_bridge, HelperCommand, HelperEvent};
use crate::desktop_theme::{detect_desktop_env, start_theme_watcher, DesktopTheme};
use crate::global_menu::{start_global_menu, GlobalMenuCommand};
use crate::i18n::{self, tr};
use crate::tray::{spawn_tray, TrayCommand};
use crate::ui::tokens;
use crate::ui::window::MainController;
use cat_vpn_core::ProfileStore;
use gtk4::gdk;
use gtk4::gio;
use gtk4::prelude::*;
use libadwaita as adw;
use std::cell::RefCell;
use std::rc::Rc;
use tracing::error;

pub(crate) const APP_ID: &str = "io.github.catvpn";
const STYLE_CSS: &str = include_str!("style.css");

pub fn run() -> gtk4::glib::ExitCode {
    let store = match ProfileStore::new_default() {
        Ok(store) => store,
        Err(e) => {
            error!("Failed to initialize profile store: {e}");
            return gtk4::glib::ExitCode::FAILURE;
        }
    };
    i18n::init(
        store
            .load_settings()
            .unwrap_or_default()
            .language
            .as_deref(),
    );

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("Failed to initialize Tokio runtime");
    let rt_handle = rt.handle().clone();

    let (helper_cmd_tx, helper_cmd_rx) = async_channel::unbounded::<HelperCommand>();
    // The bridge awaits sends. Apply backpressure during log bursts instead of
    // queueing unlimited strings while GTK is busy rebuilding a window.
    let (helper_evt_tx, helper_evt_rx) = async_channel::bounded::<HelperEvent>(256);
    let (tray_cmd_tx, tray_cmd_rx) = async_channel::unbounded::<TrayCommand>();
    let (menu_cmd_tx, menu_cmd_rx) = async_channel::unbounded::<GlobalMenuCommand>();
    let (theme_tx, theme_rx) = async_channel::unbounded::<DesktopTheme>();

    rt_handle.spawn(run_dbus_bridge(helper_cmd_rx, helper_evt_tx));
    start_theme_watcher(&rt_handle, theme_tx);

    let tray_handle = rt.block_on(spawn_tray(tray_cmd_tx));
    let global_menu_handle = rt.block_on(start_global_menu(menu_cmd_tx));
    let has_dbus_global_menu = global_menu_handle.is_some();

    let app = adw::Application::builder()
        .application_id(APP_ID)
        .flags(gio::ApplicationFlags::FLAGS_NONE)
        .build();

    let controller_cell: Rc<RefCell<Option<Rc<MainController>>>> = Rc::new(RefCell::new(None));
    let tray_cell = RefCell::new(tray_handle);
    let menu_handle_cell = RefCell::new(global_menu_handle);
    let helper_rx_cell = RefCell::new(Some(helper_evt_rx));
    let tray_rx_cell = RefCell::new(Some(tray_cmd_rx));
    let menu_rx_cell = RefCell::new(Some(menu_cmd_rx));
    let theme_rx_cell = RefCell::new(Some(theme_rx));

    app.connect_startup(move |app| {
        load_css();
        setup_accels(app);
        let is_x11 = gdk::Display::default()
            .and_then(|d| d.downcast::<gdk4_x11::X11Display>().ok())
            .is_some();
        if !has_dbus_global_menu || !is_x11 {
            setup_gtk_menubar_fallback(app);
        }
    });

    {
        let ctrl_cell = Rc::clone(&controller_cell);
        app.connect_activate(move |app| {
            if let Some(existing) = ctrl_cell.borrow().as_ref() {
                existing.present();
                return;
            }
            let Some(h_rx) = helper_rx_cell.borrow_mut().take() else {
                return;
            };
            let Some(t_rx) = tray_rx_cell.borrow_mut().take() else {
                return;
            };
            let Some(m_rx) = menu_rx_cell.borrow_mut().take() else {
                return;
            };
            let Some(th_rx) = theme_rx_cell.borrow_mut().take() else {
                return;
            };
            let t_handle = tray_cell.borrow_mut().take();
            let gm_handle = menu_handle_cell.borrow_mut().take();

            let controller = MainController::new(
                app,
                store.clone(),
                helper_cmd_tx.clone(),
                h_rx,
                t_rx,
                t_handle,
                m_rx,
                gm_handle,
                th_rx,
                rt_handle.clone(),
            );
            controller.present();
            *ctrl_cell.borrow_mut() = Some(controller);
        });
    }

    let exit_code = app.run();
    drop(rt);
    exit_code
}

fn setup_accels(app: &adw::Application) {
    app.set_accels_for_action("win.import-ovpn", &["<Primary>o"]);
    app.set_accels_for_action("win.add-manual", &["<Primary>n"]);
    app.set_accels_for_action("win.open-logs", &["<Primary>l"]);
    app.set_accels_for_action("win.export-logs", &["<Primary>e"]);
    app.set_accels_for_action("win.open-settings", &["<Primary>comma"]);
    app.set_accels_for_action("win.quit", &["<Primary>q"]);
}

pub(crate) fn setup_gtk_menubar_fallback(app: &adw::Application) {
    let menubar = gio::Menu::new();

    let file_menu = gio::Menu::new();
    file_menu.append(Some(&tr("import-file-action")), Some("win.import-ovpn"));
    file_menu.append(Some(&tr("add-manually")), Some("win.add-manual"));
    let quit_section = gio::Menu::new();
    quit_section.append(Some(&tr("quit")), Some("win.quit"));
    file_menu.append_section(None, &quit_section);
    menubar.append_submenu(Some(&tr("menu-file")), &file_menu);

    let conn_menu = gio::Menu::new();
    conn_menu.append(Some(&tr("connection-logs")), Some("win.open-logs"));
    conn_menu.append(Some(&tr("export-logs")), Some("win.export-logs"));
    menubar.append_submenu(Some(&tr("menu-connection")), &conn_menu);

    let view_menu = gio::Menu::new();
    view_menu.append(Some(&tr("settings")), Some("win.open-settings"));
    menubar.append_submenu(Some(&tr("menu-view")), &view_menu);

    let help_menu = gio::Menu::new();
    help_menu.append(Some(&tr("about")), Some("win.open-about"));
    menubar.append_submenu(Some(&tr("menu-help")), &help_menu);

    app.set_menubar(Some(&menubar));
}

fn load_css() {
    let provider = gtk4::CssProvider::new();
    provider.load_from_string(STYLE_CSS);
    if let Some(display) = gdk::Display::default() {
        gtk4::style_context_add_provider_for_display(
            &display,
            &provider,
            gtk4::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );

        if detect_desktop_env()
            .to_ascii_lowercase()
            .contains("cutefish")
        {
            // Cutefish uses a compositor-drawn titlebar with its own palette.
            let palette = gtk4::CssProvider::new();
            gtk4::style_context_add_provider_for_display(
                &display,
                &palette,
                gtk4::STYLE_PROVIDER_PRIORITY_APPLICATION + 1,
            );

            let style = adw::StyleManager::default();
            update_cutefish_palette(&style, &palette);
            let dark_palette = palette.clone();
            style.connect_dark_notify(move |style| update_cutefish_palette(style, &dark_palette));
            style.connect_high_contrast_notify(move |style| {
                update_cutefish_palette(style, &palette);
            });
        }
    }
}

fn update_cutefish_palette(style: &adw::StyleManager, palette: &gtk4::CssProvider) {
    let css = if style.is_high_contrast() {
        String::new()
    } else if style.is_dark() {
        format!(
            "@define-color window_bg_color {};\n@define-color card_bg_color {};",
            tokens::CUTEFISH_DARK_WINDOW_BG,
            tokens::CUTEFISH_DARK_CARD_BG
        )
    } else {
        format!(
            "@define-color window_bg_color {};\n@define-color card_bg_color {};",
            tokens::CUTEFISH_LIGHT_WINDOW_BG,
            tokens::CUTEFISH_LIGHT_CARD_BG
        )
    };
    palette.load_from_string(&css);
}
