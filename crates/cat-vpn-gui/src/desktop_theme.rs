use std::path::PathBuf;
use std::time::{Duration, SystemTime};
use zbus::zvariant::OwnedValue;

const THEME_REL_PATHS: [&str; 6] = [
    "cutefishos/theme.conf",
    "cutefish/theme.conf",
    "cutefish-compositor/theme.conf",
    "kdeglobals",
    "gtk-4.0/settings.ini",
    "gtk-3.0/settings.ini",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopTheme {
    pub desktop_env: String,
    pub source: String,
    pub is_dark: bool,
}

impl Default for DesktopTheme {
    fn default() -> Self {
        Self {
            desktop_env: detect_desktop_env(),
            source: "default".to_string(),
            is_dark: false,
        }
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

    fn into_desktop_theme(self, desktop_env: String) -> DesktopTheme {
        DesktopTheme {
            desktop_env,
            source: self.source.unwrap_or_else(|| "default".to_string()),
            is_dark: self.is_dark.unwrap_or(false),
        }
    }
}

fn xdg_config_home() -> Option<PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
}

fn collect_config_mtimes(cfg_dir: Option<&PathBuf>) -> [Option<SystemTime>; 6] {
    let mut out = [None; 6];
    let Some(dir) = cfg_dir else {
        return out;
    };
    for (idx, rel) in THEME_REL_PATHS.iter().enumerate() {
        out[idx] = std::fs::metadata(dir.join(rel))
            .and_then(|m| m.modified())
            .ok();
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
    read_config_files_theme(cfg_dir.as_ref()).into_desktop_theme(desktop_env)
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

    merged.into_desktop_theme(desktop_env)
}

/// Watches Cutefish/KDE/XDG Dark/Light changes and emits updates when they differ.
pub fn start_theme_watcher(
    rt_handle: &tokio::runtime::Handle,
    tx: async_channel::Sender<DesktopTheme>,
) {
    rt_handle.spawn(async move {
        let cfg_dir = xdg_config_home();
        let conn = zbus::Connection::session().await.ok();

        let mut last = evaluate_dark_mode(conn.as_ref(), cfg_dir.as_ref()).await;
        if last.source != "default" {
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

        let has_dbus_signals = portal_signals.is_some() || cutefish_prop_signals.is_some();
        let mut last_mtimes = collect_config_mtimes(cfg_dir.as_ref());
        let mut fallback_ticker = tokio::time::interval(Duration::from_secs(15));
        fallback_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            let should_refresh = tokio::select! {
                _ = async {
                    if has_dbus_signals {
                        std::future::pending::<()>().await;
                    } else {
                        fallback_ticker.tick().await;
                    }
                } => {
                    let current_mtimes = collect_config_mtimes(cfg_dir.as_ref());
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
