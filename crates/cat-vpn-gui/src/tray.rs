use cat_vpn_core::ConnectionState;
use ksni::menu::{CheckmarkItem, StandardItem, SubMenu};
use ksni::{Handle, MenuItem, Tray, TrayMethods};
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
    pub connected_count: usize,
    pub active_profile_name: Option<String>,
    pub profiles: Vec<TrayProfileItem>,
    pub window_visible: bool,
    pub tx: async_channel::Sender<TrayCommand>,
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
        crate::app::APP_ID.into()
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
            "Disconnect All"
        } else {
            "Connect"
        };
        let profiles_label = if self.connected_count == 0 {
            "Profiles".into()
        } else {
            format!("Profiles ({} connected)", self.connected_count)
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

        vec![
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
            MenuItem::SubMenu(SubMenu {
                label: profiles_label,
                enabled: has_profiles,
                submenu: profile_items,
                ..Default::default()
            }),
            MenuItem::Separator,
            MenuItem::Standard(StandardItem {
                label: "Quit".into(),
                activate: Box::new(|tray: &mut Self| {
                    let _ = tray.tx.try_send(TrayCommand::Quit);
                }),
                ..Default::default()
            }),
        ]
    }
}

pub async fn spawn_tray(tx: async_channel::Sender<TrayCommand>) -> Option<Handle<CatTray>> {
    let tray = CatTray {
        state: ConnectionState::Disconnected,
        connected_count: 0,
        active_profile_name: None,
        profiles: Vec::new(),
        window_visible: true,
        tx,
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
    fn changing_connection_updates_the_tray_title_and_keeps_the_app_icon() {
        let (tx, rx) = async_channel::unbounded();
        let mut tray = CatTray {
            state: ConnectionState::Disconnected,
            connected_count: 0,
            active_profile_name: Some("Office".into()),
            profiles: Vec::new(),
            window_visible: false,
            tx,
        };
        for (state, title) in [
            (ConnectionState::Disconnected, "Cat VPN — Disconnected"),
            (ConnectionState::Connecting, "Cat VPN — Connecting (Office)"),
            (ConnectionState::Connected, "Cat VPN — Connected (Office)"),
        ] {
            tray.state = state;
            assert_eq!(tray.icon_name(), "io.github.catvpn");
            assert_eq!(tray.title(), title);
        }
        tray.activate(0, 0);
        assert!(matches!(rx.try_recv(), Ok(TrayCommand::ToggleWindow)));
    }

    #[test]
    fn tray_counts_connected_vpns_and_labels_the_global_disconnect() {
        let (tx, _rx) = async_channel::unbounded();
        let mut tray = CatTray {
            state: ConnectionState::Disconnected,
            connected_count: 0,
            active_profile_name: None,
            profiles: Vec::new(),
            window_visible: false,
            tx,
        };
        for (state, count, profiles_label, action_label) in [
            (ConnectionState::Disconnected, 0, "Profiles", "Connect"),
            (ConnectionState::Connecting, 0, "Profiles", "Disconnect All"),
            (
                ConnectionState::Connected,
                2,
                "Profiles (2 connected)",
                "Disconnect All",
            ),
        ] {
            tray.state = state;
            tray.connected_count = count;
            let menu = tray.menu();
            assert!(menu.iter().any(
                |item| matches!(item, MenuItem::SubMenu(item) if item.label == profiles_label)
            ));
            assert!(menu.iter().any(
                |item| matches!(item, MenuItem::Standard(item) if item.label == action_label)
            ));
        }
    }
}
