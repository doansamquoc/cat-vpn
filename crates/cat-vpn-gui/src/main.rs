mod app;
mod dbus_client;
mod desktop_theme;
mod global_menu;
mod secrets;
mod tray;
mod ui;
mod x11_hints;

fn main() -> gtk4::glib::ExitCode {
    // Force Server-Side Decorations (native compositor titlebar) on X11/XWayland desktops.
    if std::env::var_os("GTK_CSD").is_none() {
        std::env::set_var("GTK_CSD", "0");
    }

    // Route GTK4 through XWayland on Cutefish & KDE Plasma when DISPLAY is available
    // so the compositor draws its native SSD titlebar instead of Wayland fallback CSD.
    let desktop = desktop_theme::detect_desktop_env();
    let has_display = std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty());
    let gdk_backend_set = std::env::var_os("GDK_BACKEND").is_some();
    if desktop_theme::should_prefer_xwayland(&desktop, has_display, gdk_backend_set) {
        std::env::set_var("GDK_BACKEND", "x11");
    }

    // The small, mostly static window does not need a GL renderer in VirtualBox.
    // Keep the default renderer on other systems and honor explicit overrides.
    if has_display
        && desktop.to_ascii_lowercase().contains("cutefish")
        && std::env::var_os("GSK_RENDERER").is_none()
        && std::fs::read_to_string("/sys/class/dmi/id/product_name")
            .is_ok_and(|name| name.trim().eq_ignore_ascii_case("VirtualBox"))
    {
        std::env::set_var("GSK_RENDERER", "cairo");
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "cat_vpn_gui=info".into()),
        )
        .init();

    app::run()
}
