use crate::dbus_client::{run_dbus_bridge, HelperCommand, HelperEvent};
use crate::desktop_theme::{
    detect_desktop_env, detect_initial_theme_fast, start_theme_watcher, DesktopTheme,
};
use crate::global_menu::{start_global_menu, GlobalMenuCommand};
use crate::tray::{spawn_tray, TrayCommand};
use crate::ui::window::MainController;
use cat_vpn_core::ProfileStore;
use gtk4::gdk;
use gtk4::gio;
use gtk4::prelude::*;
use libadwaita as adw;
use std::cell::RefCell;
use std::rc::Rc;
use tracing::error;

const APP_ID: &str = "io.github.catvpn";
const STYLE_CSS: &str = include_str!("style.css");

pub fn run() -> gtk4::glib::ExitCode {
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

    let tray_preference = ProfileStore::new_default()
        .and_then(|store| store.load_settings())
        .unwrap_or_default()
        .tray_icon;
    let use_white_icon = detect_initial_theme_fast().tray_prefers_white(tray_preference);
    let tray_handle = rt.block_on(spawn_tray(tray_cmd_tx, use_white_icon));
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
            let store = match ProfileStore::new_default() {
                Ok(s) => s,
                Err(e) => {
                    error!("Failed to initialize profile store: {e}");
                    return;
                }
            };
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
                store,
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

fn setup_gtk_menubar_fallback(app: &adw::Application) {
    let menubar = gio::Menu::new();

    let file_menu = gio::Menu::new();
    file_menu.append(Some("Import VPN Profile…"), Some("win.import-ovpn"));
    file_menu.append(Some("Add Manually…"), Some("win.add-manual"));
    let quit_section = gio::Menu::new();
    quit_section.append(Some("Quit"), Some("win.quit"));
    file_menu.append_section(None, &quit_section);
    menubar.append_submenu(Some("_File"), &file_menu);

    let conn_menu = gio::Menu::new();
    conn_menu.append(Some("Connection Logs"), Some("win.open-logs"));
    conn_menu.append(Some("Export Logs…"), Some("win.export-logs"));
    menubar.append_submenu(Some("_Connection"), &conn_menu);

    let view_menu = gio::Menu::new();
    view_menu.append(Some("Settings"), Some("win.open-settings"));
    menubar.append_submenu(Some("_View"), &view_menu);

    let help_menu = gio::Menu::new();
    help_menu.append(Some("About Cat VPN"), Some("win.open-about"));
    menubar.append_submenu(Some("_Help"), &help_menu);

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
        ""
    } else if style.is_dark() {
        "@define-color window_bg_color #2c2c2d;
         @define-color card_bg_color #3c3c3e;"
    } else {
        "@define-color window_bg_color #ffffff;
         @define-color card_bg_color #f1f2f5;"
    };
    palette.load_from_string(css);
}
