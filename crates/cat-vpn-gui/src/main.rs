mod app;
mod dbus_client;
mod desktop_theme;
mod global_menu;
mod i18n;
mod secrets;
mod traffic_history;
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

    // Software GL can retain a large renderer cache after the window is gone.
    // Leave hardware desktops and explicit renderer selections alone.
    if has_display && std::env::var_os("GSK_RENDERER").is_none() {
        let product = std::fs::read_to_string("/sys/class/dmi/id/product_name").unwrap_or_default();
        let software_gl = std::env::var("LIBGL_ALWAYS_SOFTWARE").is_ok_and(|v| v == "1");
        if prefer_cairo(&product, software_gl) {
            std::env::set_var("GSK_RENDERER", "cairo");
            // GTK 4.14 still probes EGL when using Cairo. Skip that extra
            // driver allocation only for this automatic software fallback.
            if gtk4::minor_version() == 14 && std::env::var_os("GDK_DEBUG").is_none() {
                std::env::set_var("GDK_DEBUG", "gl-disable:vulkan-disable");
            }
        }
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "cat_vpn_gui=info".into()),
        )
        .init();

    app::run()
}

fn prefer_cairo(product: &str, software_gl: bool) -> bool {
    product.trim().eq_ignore_ascii_case("VirtualBox") || software_gl
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cairo_fallback_is_limited_to_virtualbox_or_forced_software_gl() {
        assert!(prefer_cairo("VirtualBox\n", false));
        assert!(prefer_cairo("", true));
        assert!(!prefer_cairo("", false));
        assert!(!prefer_cairo("Laptop", false));
    }
}
