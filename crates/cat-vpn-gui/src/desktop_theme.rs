use cat_vpn_core::TrayIconPreference;
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};
use zbus::zvariant::OwnedValue;

const THEME_REL_PATHS: [&str; 7] = [
    "cutefishos/theme.conf",
    "cutefish/theme.conf",
    "cutefish-compositor/theme.conf",
    "kdeglobals",
    "gtk-4.0/settings.ini",
    "gtk-3.0/settings.ini",
    "plasmarc",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopTheme {
    pub desktop_env: String,
    pub source: String,
    pub is_dark: bool,
    // A panel-specific color hint, when the desktop exposes one.
    pub panel_prefers_white: Option<bool>,
    pub symbolic_tray: bool,
}

impl Default for DesktopTheme {
    fn default() -> Self {
        Self {
            desktop_env: detect_desktop_env(),
            source: "default".to_string(),
            is_dark: false,
            panel_prefers_white: None,
            symbolic_tray: false,
        }
    }
}

impl DesktopTheme {
    pub fn tray_prefers_white(&self, preference: TrayIconPreference) -> bool {
        match preference {
            TrayIconPreference::Auto => self.panel_prefers_white.unwrap_or(self.is_dark),
            TrayIconPreference::White => true,
            TrayIconPreference::Black => false,
        }
    }

    pub fn tray_appearance(&self, preference: TrayIconPreference) -> (bool, bool) {
        (
            self.tray_prefers_white(preference),
            preference == TrayIconPreference::Auto && self.symbolic_tray,
        )
    }
}

pub fn detect_desktop_env() -> String {
    std::env::var("XDG_CURRENT_DESKTOP")
        .or_else(|_| std::env::var("DESKTOP_SESSION"))
        .unwrap_or_else(|_| "Unknown".to_string())
}

/// Prefer XWayland (`GDK_BACKEND=x11`) on Cutefish and KDE Plasma when `DISPLAY` is set
/// and the user has not explicitly configured `GDK_BACKEND`, so the compositor renders
/// its native SSD titlebar & window controls instead of GTK4's fallback Wayland CSD.
pub fn should_prefer_xwayland(
    desktop_env: &str,
    has_x11_display: bool,
    gdk_backend_already_set: bool,
) -> bool {
    if gdk_backend_already_set || !has_x11_display {
        return false;
    }
    let lower = desktop_env.to_ascii_lowercase();
    lower.contains("cutefish") || lower.contains("kde") || lower.contains("plasma")
}

#[derive(Debug, Default)]
struct PartialTheme {
    source: Option<String>,
    is_dark: Option<bool>,
}

impl PartialTheme {
    fn merge_from(&mut self, other: PartialTheme) {
        if self.is_dark.is_none() && other.is_dark.is_some() {
            self.is_dark = other.is_dark;
            self.source = other.source;
        }
    }

    fn into_desktop_theme(self, desktop_env: String, cfg_dir: Option<&PathBuf>) -> DesktopTheme {
        let panel_prefers_white = if is_plasma(&desktop_env) {
            plasma_palette_path(cfg_dir)
                .and_then(|path| std::fs::read_to_string(path).ok())
                .and_then(|colors| plasma_prefers_white(&colors))
        } else {
            None
        };
        DesktopTheme {
            desktop_env,
            source: self.source.unwrap_or_else(|| "default".to_string()),
            is_dark: self.is_dark.unwrap_or(false),
            panel_prefers_white,
            symbolic_tray: false,
        }
    }
}

fn xdg_config_home() -> Option<PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
}

fn is_plasma(desktop_env: &str) -> bool {
    let lower = desktop_env.to_ascii_lowercase();
    lower.contains("kde") || lower.contains("plasma")
}

fn ini_value<'a>(content: &'a str, section: &str, key: &str) -> Option<&'a str> {
    let mut current_section = "";
    for line in content.lines().map(str::trim) {
        if let Some(name) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            current_section = name;
        } else if current_section == section {
            if let Some((k, v)) = line.split_once('=') {
                if k.trim() == key {
                    return Some(v.trim());
                }
            }
        }
    }
    None
}

fn plasma_palette_path(cfg_dir: Option<&PathBuf>) -> Option<PathBuf> {
    let config = std::fs::read_to_string(cfg_dir?.join("plasmarc")).ok();
    let name = config
        .as_deref()
        .and_then(|s| ini_value(s, "Theme", "name"))
        .unwrap_or("default");
    // A style name is a directory name, not an arbitrary filesystem path.
    let mut components = Path::new(name).components();
    if !matches!(components.next(), Some(Component::Normal(_))) || components.next().is_some() {
        return None;
    }
    let user_dir = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")));
    let system_dirs =
        std::env::var_os("XDG_DATA_DIRS").unwrap_or_else(|| "/usr/local/share:/usr/share".into());
    user_dir
        .into_iter()
        .chain(std::env::split_paths(&system_dirs))
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join("plasma/desktoptheme").join(name).join("colors"))
        .find(|path| path.is_file())
}

fn plasma_prefers_white(colors: &str) -> Option<bool> {
    // Plasma Style defines the text color for standard panel elements separately
    // from the application color scheme. Use that semantic foreground as a hint.
    let color = ini_value(colors, "Colors:Window", "ForegroundNormal")?;
    let mut channels = color.split(',').map(|s| s.trim().parse::<u8>().ok());
    let [r, g, b] = [channels.next()??, channels.next()??, channels.next()??];
    if channels.next().is_some() {
        return None;
    }
    let brightness = 299 * u32::from(r) + 587 * u32::from(g) + 114 * u32::from(b);
    Some(brightness >= 128_000)
}

fn collect_config_mtimes(cfg_dir: Option<&PathBuf>, plasma: bool) -> [Option<SystemTime>; 8] {
    let mut out = [None; 8];
    let Some(dir) = cfg_dir else {
        return out;
    };
    for (idx, rel) in THEME_REL_PATHS.iter().enumerate() {
        out[idx] = std::fs::metadata(dir.join(rel))
            .and_then(|m| m.modified())
            .ok();
    }
    if plasma {
        out[7] = plasma_palette_path(Some(dir))
            .and_then(|path| std::fs::metadata(path).ok())
            .and_then(|metadata| metadata.modified().ok());
    }
    out
}

fn read_config_files_theme(cfg_dir: Option<&PathBuf>) -> PartialTheme {
    let mut merged = PartialTheme::default();
    let Some(dir) = cfg_dir else {
        return merged;
    };

    for rel in [
        "cutefishos/theme.conf",
        "cutefish/theme.conf",
        "cutefish-compositor/theme.conf",
    ] {
        if let Ok(content) = std::fs::read_to_string(dir.join(rel)) {
            merged.merge_from(parse_cutefish_theme_conf(&content));
            if merged.is_dark.is_some() {
                return merged;
            }
        }
    }

    if let Ok(content) = std::fs::read_to_string(dir.join("kdeglobals")) {
        merged.merge_from(parse_kdeglobals(&content));
        if merged.is_dark.is_some() {
            return merged;
        }
    }

    for rel in ["gtk-4.0/settings.ini", "gtk-3.0/settings.ini"] {
        if let Ok(content) = std::fs::read_to_string(dir.join(rel)) {
            merged.merge_from(parse_gtk_settings_ini(&content));
            if merged.is_dark.is_some() {
                return merged;
            }
        }
    }

    merged
}

/// Fast non-blocking startup snapshot from local config files.
pub fn detect_initial_theme_fast() -> DesktopTheme {
    let desktop_env = detect_desktop_env();
    let cfg_dir = xdg_config_home();
    read_config_files_theme(cfg_dir.as_ref()).into_desktop_theme(desktop_env, cfg_dir.as_ref())
}

#[zbus::proxy(
    interface = "org.freedesktop.portal.Settings",
    default_service = "org.freedesktop.portal.Desktop",
    default_path = "/org/freedesktop/portal/desktop"
)]
trait PortalSettings {
    #[zbus(name = "ReadOne")]
    async fn read_one(&self, namespace: &str, key: &str) -> zbus::Result<OwnedValue>;

    #[zbus(signal, name = "SettingChanged")]
    async fn setting_changed(
        &self,
        namespace: String,
        key: String,
        value: OwnedValue,
    ) -> zbus::Result<()>;
}

async fn next_stream_item<S: zbus::export::futures_core::Stream + Unpin>(
    stream: &mut S,
) -> Option<S::Item> {
    std::future::poll_fn(|cx| std::pin::Pin::new(&mut *stream).poll_next(cx)).await
}

async fn query_cutefish_dbus_async(conn: &zbus::Connection) -> Option<PartialTheme> {
    let proxy = zbus::Proxy::new(
        conn,
        "com.cutefish.Settings",
        "/Theme",
        "com.cutefish.Theme",
    )
    .await
    .ok()?;

    let is_dark = proxy.get_property::<bool>("isDarkMode").await.ok()?;
    Some(PartialTheme {
        source: Some("cutefish_dbus".to_string()),
        is_dark: Some(is_dark),
    })
}

async fn query_xdg_portal_async(conn: &zbus::Connection) -> Option<PartialTheme> {
    let proxy = PortalSettingsProxy::new(conn).await.ok()?;
    let val = proxy
        .read_one("org.freedesktop.appearance", "color-scheme")
        .await
        .ok()?;

    let scheme = u32::try_from(&val)
        .ok()
        .or_else(|| match zbus::zvariant::Value::from(val) {
            zbus::zvariant::Value::Value(inner) => u32::try_from(&*inner).ok(),
            other => u32::try_from(&other).ok(),
        })?;

    match scheme {
        1 => Some(PartialTheme {
            source: Some("xdg_portal".to_string()),
            is_dark: Some(true),
        }),
        2 => Some(PartialTheme {
            source: Some("xdg_portal".to_string()),
            is_dark: Some(false),
        }),
        _ => None,
    }
}

async fn gnome_supports_symbolic_tray(conn: &zbus::Connection) -> bool {
    // AppIndicator v50 added host theme-node colorization of symbolic icons.
    let Ok(proxy) = zbus::Proxy::new(
        conn,
        "org.gnome.Shell.Extensions",
        "/org/gnome/Shell/Extensions",
        "org.gnome.Shell.Extensions",
    )
    .await
    else {
        return false;
    };
    for uuid in [
        "appindicatorsupport@rgcjonas.gmail.com",
        "ubuntu-appindicators@ubuntu.com",
    ] {
        let Ok(info) = proxy
            .call::<_, _, HashMap<String, OwnedValue>>("GetExtensionInfo", &(uuid,))
            .await
        else {
            continue;
        };
        let number = |key: &str| {
            info.get(key).and_then(|v| {
                f64::try_from(v)
                    .ok()
                    .or_else(|| u32::try_from(v).ok().map(f64::from))
                    .or_else(|| i32::try_from(v).ok().map(f64::from))
            })
        };
        if number("state") == Some(1.0) && number("version").is_some_and(|version| version >= 50.0)
        {
            return true;
        }
    }
    false
}

async fn evaluate_dark_mode(
    conn: Option<&zbus::Connection>,
    cfg_dir: Option<&PathBuf>,
) -> DesktopTheme {
    let desktop_env = detect_desktop_env();
    let mut merged = PartialTheme::default();

    if let Some(c) = conn {
        if let Some(dbus_theme) = query_cutefish_dbus_async(c).await {
            merged.merge_from(dbus_theme);
        }
    }

    if merged.is_dark.is_none() {
        merged.merge_from(read_config_files_theme(cfg_dir));
    }

    if merged.is_dark.is_none() {
        if let Some(c) = conn {
            if let Some(portal_theme) = query_xdg_portal_async(c).await {
                merged.merge_from(portal_theme);
            }
        }
    }

    let mut theme = merged.into_desktop_theme(desktop_env, cfg_dir);
    if theme.desktop_env.to_ascii_lowercase().contains("gnome")
        && Path::new("/usr/share/icons/hicolor/symbolic/apps/cat-vpn-tray-symbolic.svg").is_file()
    {
        if let Some(conn) = conn {
            theme.symbolic_tray =
                tokio::time::timeout(Duration::from_secs(1), gnome_supports_symbolic_tray(conn))
                    .await
                    .unwrap_or(false);
        }
    }
    theme
}

/// Watches Cutefish/KDE/XDG Dark/Light changes and emits updates when they differ.
pub fn start_theme_watcher(
    rt_handle: &tokio::runtime::Handle,
    tx: async_channel::Sender<DesktopTheme>,
) {
    rt_handle.spawn(async move {
        let cfg_dir = xdg_config_home();
        let plasma = is_plasma(&detect_desktop_env());
        let gnome = detect_desktop_env().to_ascii_lowercase().contains("gnome");
        let conn = zbus::Connection::session().await.ok();

        let mut last = evaluate_dark_mode(conn.as_ref(), cfg_dir.as_ref()).await;
        if last.source != "default" || last.panel_prefers_white.is_some() || last.symbolic_tray {
            let _ = tx.send(last.clone()).await;
        }

        let mut portal_signals = match conn.as_ref() {
            Some(c) => match PortalSettingsProxy::new(c).await {
                Ok(p) => p.receive_setting_changed().await.ok(),
                Err(_) => None,
            },
            None => None,
        };

        let mut cutefish_prop_signals = match conn.as_ref() {
            Some(c) => match zbus::fdo::PropertiesProxy::builder(c)
                .destination("com.cutefish.Settings")
                .and_then(|b| b.path("/Theme"))
            {
                Ok(builder) => match builder.build().await {
                    Ok(p) => p.receive_properties_changed().await.ok(),
                    Err(_) => None,
                },
                Err(_) => None,
            },
            None => None,
        };

        let mut gnome_extension_signals = match conn.as_ref().filter(|_| gnome) {
            Some(c) => match zbus::Proxy::new(c, "org.gnome.Shell.Extensions", "/org/gnome/Shell/Extensions", "org.gnome.Shell.Extensions").await {
                Ok(proxy) => proxy.receive_signal("ExtensionStateChanged").await.ok(),
                Err(_) => None,
            },
            None => None,
        };

        let has_dbus_signals = portal_signals.is_some() || cutefish_prop_signals.is_some();
        let mut last_mtimes = collect_config_mtimes(cfg_dir.as_ref(), plasma);
        let mut fallback_ticker = tokio::time::interval(Duration::from_secs(15));
        fallback_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            let should_refresh = tokio::select! {
                _ = async {
                    if has_dbus_signals && !plasma {
                        std::future::pending::<()>().await;
                    } else {
                        fallback_ticker.tick().await;
                    }
                } => {
                    let current_mtimes = collect_config_mtimes(cfg_dir.as_ref(), plasma);
                    if current_mtimes != last_mtimes {
                        last_mtimes = current_mtimes;
                        true
                    } else {
                        false
                    }
                }
                Some(sig) = async {
                    match portal_signals.as_mut() {
                        Some(s) => next_stream_item(s).await,
                        None => std::future::pending().await,
                    }
                } => {
                    sig.args()
                        .map(|a| a.namespace == "org.freedesktop.appearance" && a.key == "color-scheme")
                        .unwrap_or(true)
                }
                Some(_) = async {
                    match cutefish_prop_signals.as_mut() {
                        Some(s) => next_stream_item(s).await,
                        None => std::future::pending().await,
                    }
                } => {
                    true
                }
                Some(_) = async {
                    match gnome_extension_signals.as_mut() {
                        Some(s) => next_stream_item(s).await,
                        None => std::future::pending().await,
                    }
                } => {
                    true
                }
            };

            if should_refresh {
                let next = evaluate_dark_mode(conn.as_ref(), cfg_dir.as_ref()).await;
                if next != last {
                    last = next.clone();
                    if tx.send(next).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
}

fn parse_cutefish_theme_conf(content: &str) -> PartialTheme {
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        if k.trim() == "DarkMode" {
            if let Some(b) = parse_bool(v) {
                return PartialTheme {
                    source: Some("cutefish_conf".to_string()),
                    is_dark: Some(b),
                };
            }
        }
    }
    PartialTheme::default()
}

fn parse_kdeglobals(content: &str) -> PartialTheme {
    let mut section = "";
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim();
            continue;
        }
        if section == "General" {
            if let Some((k, v)) = line.split_once('=') {
                if k.trim() == "ColorScheme" {
                    let lower = v.trim().to_ascii_lowercase();
                    if lower.contains("dark") {
                        return PartialTheme {
                            source: Some("kdeglobals".to_string()),
                            is_dark: Some(true),
                        };
                    } else if lower.contains("light") {
                        return PartialTheme {
                            source: Some("kdeglobals".to_string()),
                            is_dark: Some(false),
                        };
                    }
                }
            }
        }
    }
    PartialTheme::default()
}

fn parse_gtk_settings_ini(content: &str) -> PartialTheme {
    let mut out = PartialTheme::default();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        match k.trim() {
            "gtk-application-prefer-dark-theme" => {
                if let Some(b) = parse_bool(v) {
                    return PartialTheme {
                        source: Some("gtk_settings".to_string()),
                        is_dark: Some(b),
                    };
                }
            }
            "gtk-theme-name"
                if out.is_dark.is_none() && v.trim().to_ascii_lowercase().contains("dark") =>
            {
                out = PartialTheme {
                    source: Some("gtk_settings".to_string()),
                    is_dark: Some(true),
                };
            }
            _ => {}
        }
    }
    out
}

fn parse_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Some(true),
        "false" | "0" | "no" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_plasma_style_foreground_independently_of_application_theme() {
        let dark_panel = "[Colors:Window]\nForegroundNormal=240, 240, 240\n[Colors:View]\nForegroundNormal=10,10,10\n";
        let light_panel = "[Colors:Window]\nForegroundNormal=20,20,20\n";
        assert_eq!(plasma_prefers_white(dark_panel), Some(true));
        assert_eq!(plasma_prefers_white(light_panel), Some(false));
        assert_eq!(
            plasma_prefers_white("[Colors:Window]\nForegroundNormal=invalid"),
            None
        );
        assert_eq!(
            plasma_prefers_white("[Colors:View]\nForegroundNormal=20,20,20"),
            None
        );
    }

    #[test]
    fn tray_appearance_prefers_panel_and_respects_manual_overrides() {
        let mut theme = DesktopTheme {
            is_dark: false,
            panel_prefers_white: Some(true),
            ..Default::default()
        };
        assert_eq!(
            theme.tray_appearance(TrayIconPreference::Auto),
            (true, false)
        );
        assert_eq!(
            theme.tray_appearance(TrayIconPreference::Black),
            (false, false)
        );
        assert_eq!(
            theme.tray_appearance(TrayIconPreference::White),
            (true, false)
        );
        theme.panel_prefers_white = None;
        assert_eq!(
            theme.tray_appearance(TrayIconPreference::Auto),
            (false, false)
        );
        theme.symbolic_tray = true;
        assert_eq!(
            theme.tray_appearance(TrayIconPreference::Auto),
            (false, true)
        );
        assert_eq!(
            theme.tray_appearance(TrayIconPreference::White),
            (true, false)
        );
        assert_eq!(
            theme.tray_appearance(TrayIconPreference::Black),
            (false, false)
        );
    }

    #[test]
    fn selects_xwayland_on_cutefish_and_kde_plasma_only() {
        assert!(should_prefer_xwayland("Cutefish", true, false));
        assert!(should_prefer_xwayland("cutefish-wayland", true, false));
        assert!(should_prefer_xwayland("KDE", true, false));
        assert!(should_prefer_xwayland("plasma", true, false));
        assert!(should_prefer_xwayland("KDE:Plasma", true, false));
        assert!(!should_prefer_xwayland("Cutefish", false, false));
        assert!(!should_prefer_xwayland("Cutefish", true, true));
        assert!(!should_prefer_xwayland("GNOME", true, false));
        assert!(!should_prefer_xwayland("Hyprland", true, false));
    }

    #[test]
    fn parses_cutefish_theme_conf_dark_mode_only() {
        let conf = "[General]\nDarkMode=true\nAccentColor=3\n";
        let parsed = parse_cutefish_theme_conf(conf);
        assert_eq!(parsed.source.as_deref(), Some("cutefish_conf"));
        assert_eq!(parsed.is_dark, Some(true));

        let light_conf = "DarkMode=false\n";
        let parsed2 = parse_cutefish_theme_conf(light_conf);
        assert_eq!(parsed2.is_dark, Some(false));
    }

    #[test]
    fn parses_kdeglobals_color_scheme() {
        let kde = "[General]\nColorScheme=CutefishDark\n";
        let parsed = parse_kdeglobals(kde);
        assert_eq!(parsed.source.as_deref(), Some("kdeglobals"));
        assert_eq!(parsed.is_dark, Some(true));

        let light = "[General]\nColorScheme=BreezeLight\n";
        assert_eq!(parse_kdeglobals(light).is_dark, Some(false));
    }

    #[test]
    fn parses_gtk_settings_ini_dark_flag() {
        let ini = "[Settings]\ngtk-theme-name=Cutefish-Dark\ngtk-application-prefer-dark-theme=1\n";
        let parsed = parse_gtk_settings_ini(ini);
        assert_eq!(parsed.source.as_deref(), Some("gtk_settings"));
        assert_eq!(parsed.is_dark, Some(true));
    }
}
