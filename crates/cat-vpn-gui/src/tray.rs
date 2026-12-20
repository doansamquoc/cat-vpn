use cat_vpn_core::ConnectionState;
use gtk4::{gdk_pixbuf::Pixbuf, gio, glib};
use ksni::menu::{CheckmarkItem, StandardItem, SubMenu};
use ksni::{Handle, Icon, MenuItem, Tray, TrayMethods};
use tracing::warn;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub enum TrayCommand {
    ToggleWindow,
    ConnectOrDisconnect,
    SelectAndConnect(Uuid),
    Quit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayProfileItem {
    pub id: Uuid,
    pub name: String,
    pub active: bool,
}

#[derive(Debug, Clone)]
pub struct CatTray {
    pub state: ConnectionState,
    pub use_white_icon: bool,
    pub use_symbolic_icon: bool,
    pub active_profile_name: Option<String>,
    pub profiles: Vec<TrayProfileItem>,
    pub window_visible: bool,
    pub tx: async_channel::Sender<TrayCommand>,
    black_icons: TrayIcons,
    white_icons: TrayIcons,
}

#[derive(Debug, Clone)]
struct TrayIcons {
    disconnected: Vec<Icon>,
    connecting: Vec<Icon>,
    connected: Vec<Icon>,
}

impl TrayIcons {
    fn new(use_white_icon: bool) -> Self {
        if !use_white_icon {
            return Self {
                disconnected: load_pixmaps(include_bytes!("../../../assets/icons/tray-dark.svg")),
                connecting: load_pixmaps(include_bytes!(
                    "../../../assets/icons/tray-connecting-dark.svg"
                )),
                connected: load_pixmaps(include_bytes!(
                    "../../../assets/icons/tray-connected-dark.svg"
                )),
            };
        }
        Self {
            disconnected: load_pixmaps(include_bytes!("../../../assets/icons/tray.svg")),
            connecting: load_pixmaps(include_bytes!("../../../assets/icons/tray-connecting.svg")),
            connected: load_pixmaps(include_bytes!("../../../assets/icons/tray-connected.svg")),
        }
    }

    fn for_state(&self, state: ConnectionState) -> &[Icon] {
        match state {
            ConnectionState::Connected => &self.connected,
            ConnectionState::Connecting
            | ConnectionState::WaitingForBrowserAuth
            | ConnectionState::Reconnecting
            | ConnectionState::Disconnecting => &self.connecting,
            ConnectionState::Disconnected | ConnectionState::Error => &self.disconnected,
        }
    }
}

impl CatTray {
    fn current_icons(&self) -> &TrayIcons {
        if self.use_white_icon {
            &self.white_icons
        } else {
            &self.black_icons
        }
    }
}

fn load_pixmaps(svg: &'static [u8]) -> Vec<Icon> {
    // Render once and retain the alpha channel for system tray hosts at different scales.
    [16, 22, 24, 32, 48]
        .into_iter()
        .filter_map(|size| {
            let stream = gio::MemoryInputStream::from_bytes(&glib::Bytes::from_static(svg));
            let pixbuf = match Pixbuf::from_stream_at_scale(
                &stream,
                size,
                size,
                true,
                gio::Cancellable::NONE,
            ) {
                Ok(pixbuf) => pixbuf,
                Err(e) => {
                    warn!("Unable to render tray icon: {e}");
                    return None;
                }
            };
            if !pixbuf.has_alpha() || pixbuf.n_channels() != 4 {
                return None;
            }

            let width = pixbuf.width() as usize;
            let height = pixbuf.height() as usize;
            let stride = pixbuf.rowstride() as usize;
            let pixels = pixbuf.read_pixel_bytes();
            let mut data = Vec::with_capacity(width * height * 4);
            for row in 0..height {
                let row_start = row * stride;
                for rgba in pixels[row_start..row_start + width * 4].as_chunks::<4>().0 {
                    // StatusNotifierItem uses ARGB32 in network byte order.
                    data.extend_from_slice(&[rgba[3], rgba[0], rgba[1], rgba[2]]);
                }
            }
            Some(Icon {
                width: width as i32,
                height: height as i32,
                data,
            })
        })
        .collect()
}

impl Tray for CatTray {
    fn id(&self) -> String {
        "cat-vpn".into()
    }

    fn title(&self) -> String {
        match (&self.state, &self.active_profile_name) {
            (ConnectionState::Connected, Some(name)) => format!("Cat VPN — Connected ({name})"),
            (ConnectionState::WaitingForBrowserAuth, _) => {
                "Cat VPN — Waiting for Browser Sign-in".into()
            }
            (ConnectionState::Connecting | ConnectionState::Reconnecting, Some(name)) => {
                format!("Cat VPN — Connecting ({name})")
            }
            (ConnectionState::Disconnecting, _) => "Cat VPN — Disconnecting".into(),
            _ => "Cat VPN — Disconnected".into(),
        }
    }

    fn icon_name(&self) -> String {
        // Prefer the transparent pixmap over icon-theme lookup and decoration.
        if !self.use_symbolic_icon && !self.current_icons().for_state(self.state).is_empty() {
            return String::new();
        }
        let name = match self.state {
            ConnectionState::Connected => "cat-vpn-tray-connected",
            ConnectionState::Connecting
            | ConnectionState::WaitingForBrowserAuth
            | ConnectionState::Reconnecting
            | ConnectionState::Disconnecting => "cat-vpn-tray-connecting",
            ConnectionState::Disconnected | ConnectionState::Error => "cat-vpn-tray",
        };
        if self.use_symbolic_icon {
            format!("{name}-symbolic")
        } else if self.use_white_icon {
            name.into()
        } else {
            format!("{name}-dark")
        }
    }

    fn icon_pixmap(&self) -> Vec<Icon> {
        self.current_icons().for_state(self.state).to_vec()
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        let _ = self.tx.try_send(TrayCommand::ToggleWindow);
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let toggle_label = if self.window_visible {
            "Hide Cat VPN"
        } else {
            "Show Cat VPN"
        };

        let connect_label = if self.state.is_active() {
            "Disconnect"
        } else {
            "Connect"
        };
        let has_profiles = !self.profiles.is_empty();

        let profile_items: Vec<MenuItem<Self>> = self
            .profiles
            .iter()
            .map(|p| {
                let id = p.id;
                MenuItem::Checkmark(CheckmarkItem {
                    label: p.name.clone(),
                    checked: p.active,
                    activate: Box::new(move |tray: &mut Self| {
                        let _ = tray.tx.try_send(TrayCommand::SelectAndConnect(id));
                    }),
                    ..Default::default()
                })
            })
            .collect();

        let mut items = vec![
            MenuItem::Standard(StandardItem {
                label: toggle_label.into(),
                activate: Box::new(|tray: &mut Self| {
                    let _ = tray.tx.try_send(TrayCommand::ToggleWindow);
                }),
                ..Default::default()
            }),
            MenuItem::Separator,
            MenuItem::Standard(StandardItem {
                label: connect_label.into(),
                enabled: self.state.is_active() || has_profiles,
                activate: Box::new(|tray: &mut Self| {
                    let _ = tray.tx.try_send(TrayCommand::ConnectOrDisconnect);
                }),
                ..Default::default()
            }),
        ];

        if !profile_items.is_empty() {
            items.push(MenuItem::SubMenu(SubMenu {
                label: "Profiles".into(),
                submenu: profile_items,
                ..Default::default()
            }));
        }

        items.push(MenuItem::Separator);
        items.push(MenuItem::Standard(StandardItem {
            label: "Quit".into(),
            activate: Box::new(|tray: &mut Self| {
                let _ = tray.tx.try_send(TrayCommand::Quit);
            }),
            ..Default::default()
        }));

        items
    }
}

pub async fn spawn_tray(
    tx: async_channel::Sender<TrayCommand>,
    use_white_icon: bool,
) -> Option<Handle<CatTray>> {
    let tray = CatTray {
        state: ConnectionState::Disconnected,
        use_white_icon,
        use_symbolic_icon: false,
        active_profile_name: None,
        profiles: Vec::new(),
        window_visible: true,
        tx,
        black_icons: TrayIcons::new(false),
        white_icons: TrayIcons::new(true),
    };
    match tray.spawn().await {
        Ok(handle) => Some(handle),
        Err(e) => {
            warn!("System tray unavailable (StatusNotifierWatcher not present): {e}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_pixmaps_preserve_transparent_background_and_state_colors() {
        for use_white_icon in [false, true] {
            let icons = TrayIcons::new(use_white_icon);
            let body_color = if use_white_icon { 255 } else { 0 };
            for state in [
                ConnectionState::Disconnected,
                ConnectionState::Connecting,
                ConnectionState::Connected,
            ] {
                let pixmaps = icons.for_state(state);
                assert_eq!(pixmaps.len(), 5);
                for icon in pixmaps {
                    assert_eq!(icon.data.len(), (icon.width * icon.height * 4) as usize);
                    assert_eq!(icon.data[0], 0, "background corner must be transparent");
                    assert!(icon
                        .data
                        .as_chunks::<4>()
                        .0
                        .contains(&[255, body_color, body_color, body_color]));
                }
            }
            assert_ne!(icons.connected[2].data, icons.connecting[2].data);
            assert_ne!(icons.disconnected[2].data, icons.connected[2].data);
            assert_eq!(
                icons.for_state(ConnectionState::WaitingForBrowserAuth)[2].data,
                icons.connecting[2].data
            );
            assert_eq!(
                icons.for_state(ConnectionState::Reconnecting)[2].data,
                icons.connecting[2].data
            );
            assert_eq!(
                icons.for_state(ConnectionState::Error)[2].data,
                icons.disconnected[2].data
            );
        }
    }

    #[test]
    fn tray_switches_icon_theme_while_window_is_hidden() {
        let (tx, _) = async_channel::unbounded();
        let mut tray = CatTray {
            state: ConnectionState::Connected,
            use_white_icon: false,
            use_symbolic_icon: false,
            active_profile_name: None,
            profiles: Vec::new(),
            window_visible: false,
            tx,
            black_icons: TrayIcons::new(false),
            white_icons: TrayIcons::new(true),
        };
        let light = tray.icon_pixmap();
        assert!(tray.icon_name().is_empty());
        tray.use_white_icon = true;
        let dark = tray.icon_pixmap();
        assert!(tray.icon_name().is_empty());
        assert_ne!(light[2].data, dark[2].data);
        assert_eq!(dark[2].data, tray.white_icons.connected[2].data);
        tray.use_white_icon = false;
        assert_eq!(tray.icon_pixmap()[2].data, light[2].data);
        tray.use_symbolic_icon = true;
        assert_eq!(tray.icon_name(), "cat-vpn-tray-connected-symbolic");
        tray.state = ConnectionState::Connecting;
        assert_eq!(tray.icon_name(), "cat-vpn-tray-connecting-symbolic");
        tray.state = ConnectionState::Disconnected;
        assert_eq!(tray.icon_name(), "cat-vpn-tray-symbolic");
        assert_eq!(tray.icon_pixmap().len(), 5);
    }
}
