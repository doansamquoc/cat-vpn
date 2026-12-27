use crate::i18n::tr;
use crate::tray::TrayProfileItem;
use cat_vpn_core::ConnectionState;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::Mutex;
use tracing::{debug, warn};
use uuid::Uuid;
use x11rb::connection::Connection as X11Connection;
use x11rb::protocol::xproto::{AtomEnum, ConnectionExt as X11ProtoExt, PropMode};
use zbus::object_server::SignalContext;
use zbus::zvariant::{ObjectPath, OwnedValue, StructureBuilder, Value};
use zbus::{interface, Connection};

pub const MENU_OBJECT_PATH: &str = "/com/canonical/menu/1";

const ID_ROOT: i32 = 0;
const ID_FILE: i32 = 1;
const ID_CONNECTION: i32 = 2;
const ID_VIEW: i32 = 3;
const ID_HELP: i32 = 4;

const ID_FILE_IMPORT: i32 = 101;
const ID_FILE_ADD_MANUAL: i32 = 102;
const ID_FILE_SEP: i32 = 103;
const ID_FILE_QUIT: i32 = 104;

const ID_CONN_DISCONNECT_ALL: i32 = 201;
const ID_CONN_PROFILES: i32 = 202;
const ID_CONN_SEP: i32 = 203;
const ID_CONN_LOGS: i32 = 204;
const ID_CONN_EXPORT_LOGS: i32 = 205;

const ID_VIEW_SETTINGS: i32 = 301;
const ID_HELP_ABOUT: i32 = 401;

const ID_PROFILE_BASE: i32 = 1000;

pub type MenuItemWire = (i32, HashMap<String, OwnedValue>, Vec<OwnedValue>);

#[derive(Debug, Clone)]
pub enum GlobalMenuCommand {
    ImportProfile,
    AddManual,
    DisconnectAll,
    ToggleProfile(Uuid),
    OpenLogs,
    ExportLogs,
    OpenSettings,
    OpenAbout,
    Quit,
}

#[derive(Debug)]
struct MenuNode {
    id: i32,
    props: HashMap<String, OwnedValue>,
    children: Vec<MenuNode>,
}

struct MenuSnapshot {
    revision: u32,
    state: ConnectionState,
    profiles: Vec<TrayProfileItem>,
    language: &'static str,
}

impl MenuSnapshot {
    fn apply(
        &mut self,
        state: ConnectionState,
        profiles: Vec<TrayProfileItem>,
        language: &'static str,
    ) -> Option<u32> {
        if self.state == state && self.profiles == profiles && self.language == language {
            return None;
        }
        self.revision = self.revision.wrapping_add(1).max(1);
        self.state = state;
        self.profiles = profiles;
        self.language = language;
        Some(self.revision)
    }
}

pub struct GlobalMenuServer {
    snapshot: Arc<Mutex<MenuSnapshot>>,
    tx: async_channel::Sender<GlobalMenuCommand>,
}

#[derive(Clone)]
pub struct GlobalMenuHandle {
    conn: Connection,
    snapshot: Arc<Mutex<MenuSnapshot>>,
    registered_xid: Arc<Mutex<Option<u32>>>,
}

impl GlobalMenuHandle {
    pub async fn update(&self, state: ConnectionState, profiles: Vec<TrayProfileItem>) {
        let language = crate::i18n::current_language_code();
        let rev = {
            let mut st = self.snapshot.lock().await;
            let Some(rev) = st.apply(state, profiles, language) else {
                return;
            };
            rev
        };
        if let Ok(ctxt) = SignalContext::new(&self.conn, MENU_OBJECT_PATH) {
            let _ = GlobalMenuServer::layout_updated(&ctxt, rev, ID_ROOT).await;
        }
    }

    pub async fn register_x11_window(&self, xid: u32) {
        *self.registered_xid.lock().await = Some(xid);
        if let Some(unique_name) = self.conn.unique_name() {
            let service_name = unique_name.as_str().to_string();
            let _ = tokio::task::spawn_blocking(move || {
                if let Err(e) = set_x11_appmenu_properties(xid, &service_name, MENU_OBJECT_PATH) {
                    debug!("Skipped X11 appmenu atom setup for xid {xid}: {e}");
                }
            })
            .await;
        }

        match zbus::Proxy::new(
            &self.conn,
            "com.canonical.AppMenu.Registrar",
            "/com/canonical/AppMenu/Registrar",
            "com.canonical.AppMenu.Registrar",
        )
        .await
        {
            Ok(proxy) => {
                if let Ok(path) = ObjectPath::try_from(MENU_OBJECT_PATH) {
                    if let Err(e) = proxy.call::<_, _, ()>("RegisterWindow", &(xid, path)).await {
                        debug!("AppMenu.Registrar RegisterWindow skipped: {e}");
                    }
                }
            }
            Err(e) => debug!("AppMenu.Registrar proxy unavailable: {e}"),
        }
    }

    pub async fn unregister_x11_window(&self, xid: u32) {
        let mut guard = self.registered_xid.lock().await;
        if *guard == Some(xid) {
            *guard = None;
        }
        drop(guard);
        if let Ok(proxy) = zbus::Proxy::new(
            &self.conn,
            "com.canonical.AppMenu.Registrar",
            "/com/canonical/AppMenu/Registrar",
            "com.canonical.AppMenu.Registrar",
        )
        .await
        {
            let _ = proxy.call::<_, _, ()>("UnregisterWindow", &(xid,)).await;
        }
    }
}

pub async fn start_global_menu(
    tx: async_channel::Sender<GlobalMenuCommand>,
) -> Option<GlobalMenuHandle> {
    let snapshot = Arc::new(Mutex::new(MenuSnapshot {
        revision: 1,
        state: ConnectionState::Disconnected,
        profiles: Vec::new(),
        language: crate::i18n::current_language_code(),
    }));
    let registered_xid = Arc::new(Mutex::new(None));

    let server = GlobalMenuServer {
        snapshot: Arc::clone(&snapshot),
        tx,
    };

    let conn = match zbus::ConnectionBuilder::session() {
        Ok(b) => match b.serve_at(MENU_OBJECT_PATH, server) {
            Ok(b2) => match b2.build().await {
                Ok(c) => c,
                Err(e) => {
                    warn!("Failed to build session D-Bus connection for Global Menu: {e}");
                    return None;
                }
            },
            Err(e) => {
                warn!("Failed to serve DBusMenu object: {e}");
                return None;
            }
        },
        Err(e) => {
            warn!("Session D-Bus unavailable for Global Menu: {e}");
            return None;
        }
    };

    let handle = GlobalMenuHandle {
        conn: conn.clone(),
        snapshot,
        registered_xid,
    };

    // Watch for AppMenu.Registrar appearing/restarting (e.g. cutefish-statusbar restart)
    let watch_handle = handle.clone();
    tokio::spawn(async move {
        if let Ok(dbus_proxy) = zbus::fdo::DBusProxy::new(&conn).await {
            if let Ok(mut stream) = dbus_proxy.receive_name_owner_changed().await {
                while let Some(sig) = next_noc(&mut stream).await {
                    if let Ok(args) = sig.args() {
                        if args.name().as_str() == "com.canonical.AppMenu.Registrar"
                            && args.new_owner().is_some()
                        {
                            if let Some(xid) = *watch_handle.registered_xid.lock().await {
                                debug!("AppMenu.Registrar appeared; re-registering XID {xid}");
                                watch_handle.register_x11_window(xid).await;
                            }
                        }
                    }
                }
            }
        }
    });

    Some(handle)
}

async fn next_noc<S: zbus::export::futures_core::Stream + Unpin>(
    stream: &mut S,
) -> Option<S::Item> {
    std::future::poll_fn(|cx| std::pin::Pin::new(&mut *stream).poll_next(cx)).await
}

#[interface(name = "com.canonical.dbusmenu")]
impl GlobalMenuServer {
    async fn get_layout(
        &self,
        parent_id: i32,
        recursion_depth: i32,
        property_names: Vec<String>,
    ) -> zbus::fdo::Result<(u32, MenuItemWire)> {
        let st = self.snapshot.lock().await;
        let root = build_menu_tree(st.state, &st.profiles);
        let node = find_node(&root, parent_id).ok_or_else(|| {
            zbus::fdo::Error::InvalidArgs(format!("Unknown menu item id {parent_id}"))
        })?;
        Ok((
            st.revision,
            node_to_wire(node, recursion_depth, &property_names),
        ))
    }

    async fn get_group_properties(
        &self,
        ids: Vec<i32>,
        property_names: Vec<String>,
    ) -> Vec<(i32, HashMap<String, OwnedValue>)> {
        let st = self.snapshot.lock().await;
        let root = build_menu_tree(st.state, &st.profiles);
        ids.into_iter()
            .filter_map(|id| {
                find_node(&root, id).map(|n| (id, filter_props(&n.props, &property_names)))
            })
            .collect()
    }

    async fn get_property(&self, id: i32, name: String) -> zbus::fdo::Result<OwnedValue> {
        let st = self.snapshot.lock().await;
        let root = build_menu_tree(st.state, &st.profiles);
        let node = find_node(&root, id)
            .ok_or_else(|| zbus::fdo::Error::InvalidArgs(format!("Unknown menu id {id}")))?;
        let val = node.props.get(&name).ok_or_else(|| {
            zbus::fdo::Error::InvalidArgs(format!("Property '{name}' not found on id {id}"))
        })?;
        val.try_clone()
            .map_err(|e| zbus::fdo::Error::Failed(format!("Failed to clone property: {e}")))
    }

    async fn event(&self, id: i32, event_id: String, _data: OwnedValue, _timestamp: u32) {
        if event_id == "clicked" {
            self.dispatch_click(id).await;
        }
    }

    async fn event_group(&self, events: Vec<(i32, String, OwnedValue, u32)>) -> Vec<i32> {
        for (id, event_id, _, _) in events {
            if event_id == "clicked" {
                self.dispatch_click(id).await;
            }
        }
        Vec::new()
    }

    async fn about_to_show(&self, _id: i32) -> bool {
        false
    }

    async fn about_to_show_group(&self, _ids: Vec<i32>) -> (Vec<i32>, Vec<i32>) {
        (Vec::new(), Vec::new())
    }

    #[zbus(property)]
    async fn version(&self) -> u32 {
        3
    }

    #[zbus(property)]
    async fn text_direction(&self) -> String {
        "ltr".to_string()
    }

    #[zbus(property)]
    async fn status(&self) -> String {
        "normal".to_string()
    }

    #[zbus(property)]
    async fn icon_theme_path(&self) -> Vec<String> {
        Vec::new()
    }

    #[zbus(signal)]
    async fn layout_updated(
        ctxt: &SignalContext<'_>,
        revision: u32,
        parent: i32,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn items_properties_updated(
        ctxt: &SignalContext<'_>,
        updated_props: Vec<(i32, HashMap<String, OwnedValue>)>,
        removed_props: Vec<(i32, Vec<String>)>,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn item_activation_requested(
        ctxt: &SignalContext<'_>,
        id: i32,
        timestamp: u32,
    ) -> zbus::Result<()>;
}

impl GlobalMenuServer {
    async fn dispatch_click(&self, id: i32) {
        let cmd = match id {
            ID_FILE_IMPORT => Some(GlobalMenuCommand::ImportProfile),
            ID_FILE_ADD_MANUAL => Some(GlobalMenuCommand::AddManual),
            ID_FILE_QUIT => Some(GlobalMenuCommand::Quit),
            ID_CONN_DISCONNECT_ALL => Some(GlobalMenuCommand::DisconnectAll),
            ID_CONN_LOGS => Some(GlobalMenuCommand::OpenLogs),
            ID_CONN_EXPORT_LOGS => Some(GlobalMenuCommand::ExportLogs),
            ID_VIEW_SETTINGS => Some(GlobalMenuCommand::OpenSettings),
            ID_HELP_ABOUT => Some(GlobalMenuCommand::OpenAbout),
            pid if pid >= ID_PROFILE_BASE => {
                let idx = (pid - ID_PROFILE_BASE) as usize;
                let st = self.snapshot.lock().await;
                st.profiles
                    .get(idx)
                    .map(|p| GlobalMenuCommand::ToggleProfile(p.id))
            }
            _ => None,
        };
        if let Some(c) = cmd {
            let _ = self.tx.try_send(c);
        }
    }
}

fn build_menu_tree(state: ConnectionState, profiles: &[TrayProfileItem]) -> MenuNode {
    let disconnecting = state == ConnectionState::Disconnecting;
    let disconnect_label = if disconnecting {
        "disconnecting"
    } else {
        "disconnect-all"
    };
    let can_disconnect = state.is_active() && !disconnecting;

    let profile_nodes: Vec<MenuNode> = profiles
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let mut props = base_item_props(&p.name, true);
            props.insert("toggle-type".into(), owned_str("checkmark"));
            props.insert(
                "toggle-state".into(),
                owned_i32(if p.active { 1 } else { 0 }),
            );
            MenuNode {
                id: ID_PROFILE_BASE + i as i32,
                props,
                children: Vec::new(),
            }
        })
        .collect();

    let mut file_import_props = base_item_props(&tr("import-file-action"), true);
    file_import_props.insert("shortcut".into(), owned_shortcut(&["Control", "o"]));

    let mut file_add_props = base_item_props(&tr("add-manually"), true);
    file_add_props.insert("shortcut".into(), owned_shortcut(&["Control", "n"]));

    let mut file_quit_props = base_item_props(&tr("quit"), true);
    file_quit_props.insert("shortcut".into(), owned_shortcut(&["Control", "q"]));

    let mut logs_props = base_item_props(&tr("connection-logs"), true);
    logs_props.insert("shortcut".into(), owned_shortcut(&["Control", "l"]));

    let mut export_logs_props = base_item_props(&tr("export-logs"), true);
    export_logs_props.insert("shortcut".into(), owned_shortcut(&["Control", "e"]));

    let mut settings_props = base_item_props(&tr("settings"), true);
    settings_props.insert("shortcut".into(), owned_shortcut(&["Control", "comma"]));

    let mut profiles_sub_props = base_item_props(&tr("profiles"), !profiles.is_empty());
    profiles_sub_props.insert("children-display".into(), owned_str("submenu"));

    MenuNode {
        id: ID_ROOT,
        props: HashMap::from([("children-display".into(), owned_str("submenu"))]),
        children: vec![
            MenuNode {
                id: ID_FILE,
                props: submenu_props(&tr("menu-file")),
                children: vec![
                    MenuNode {
                        id: ID_FILE_IMPORT,
                        props: file_import_props,
                        children: Vec::new(),
                    },
                    MenuNode {
                        id: ID_FILE_ADD_MANUAL,
                        props: file_add_props,
                        children: Vec::new(),
                    },
                    MenuNode {
                        id: ID_FILE_SEP,
                        props: separator_props(),
                        children: Vec::new(),
                    },
                    MenuNode {
                        id: ID_FILE_QUIT,
                        props: file_quit_props,
                        children: Vec::new(),
                    },
                ],
            },
            MenuNode {
                id: ID_CONNECTION,
                props: submenu_props(&tr("menu-connection")),
                children: vec![
                    MenuNode {
                        id: ID_CONN_DISCONNECT_ALL,
                        props: base_item_props(&tr(disconnect_label), can_disconnect),
                        children: Vec::new(),
                    },
                    MenuNode {
                        id: ID_CONN_PROFILES,
                        props: profiles_sub_props,
                        children: profile_nodes,
                    },
                    MenuNode {
                        id: ID_CONN_SEP,
                        props: separator_props(),
                        children: Vec::new(),
                    },
                    MenuNode {
                        id: ID_CONN_LOGS,
                        props: logs_props,
                        children: Vec::new(),
                    },
                    MenuNode {
                        id: ID_CONN_EXPORT_LOGS,
                        props: export_logs_props,
                        children: Vec::new(),
                    },
                ],
            },
            MenuNode {
                id: ID_VIEW,
                props: submenu_props(&tr("menu-view")),
                children: vec![MenuNode {
                    id: ID_VIEW_SETTINGS,
                    props: settings_props,
                    children: Vec::new(),
                }],
            },
            MenuNode {
                id: ID_HELP,
                props: submenu_props(&tr("menu-help")),
                children: vec![MenuNode {
                    id: ID_HELP_ABOUT,
                    props: base_item_props(&tr("about"), true),
                    children: Vec::new(),
                }],
            },
        ],
    }
}

fn find_node(node: &MenuNode, target_id: i32) -> Option<&MenuNode> {
    if node.id == target_id {
        return Some(node);
    }
    for child in &node.children {
        if let Some(found) = find_node(child, target_id) {
            return Some(found);
        }
    }
    None
}

fn node_to_wire(node: &MenuNode, depth: i32, property_names: &[String]) -> MenuItemWire {
    let props = filter_props(&node.props, property_names);
    let children = if depth == 0 {
        Vec::new()
    } else {
        let next_depth = if depth < 0 { -1 } else { depth - 1 };
        node.children
            .iter()
            .filter_map(|child| {
                let wire = node_to_wire(child, next_depth, property_names);
                wire_to_owned_value(wire)
            })
            .collect()
    };
    (node.id, props, children)
}

fn wire_to_owned_value(wire: MenuItemWire) -> Option<OwnedValue> {
    let (id, props, children) = wire;
    let children_val: Vec<Value<'_>> = children.into_iter().map(Value::from).collect();
    let structure = StructureBuilder::new()
        .add_field(id)
        .add_field(props)
        .add_field(children_val)
        .build();
    OwnedValue::try_from(Value::Structure(structure)).ok()
}

fn filter_props(
    props: &HashMap<String, OwnedValue>,
    names: &[String],
) -> HashMap<String, OwnedValue> {
    props
        .iter()
        .filter(|(k, _)| names.is_empty() || names.iter().any(|n| n == *k))
        .filter_map(|(k, v)| v.try_clone().ok().map(|cloned| (k.clone(), cloned)))
        .collect()
}

fn submenu_props(label: &str) -> HashMap<String, OwnedValue> {
    let mut m = base_item_props(label, true);
    m.insert("children-display".into(), owned_str("submenu"));
    m
}

fn base_item_props(label: &str, enabled: bool) -> HashMap<String, OwnedValue> {
    HashMap::from([
        ("label".into(), owned_str(label)),
        ("enabled".into(), owned_bool(enabled)),
        ("visible".into(), owned_bool(true)),
    ])
}

fn separator_props() -> HashMap<String, OwnedValue> {
    HashMap::from([
        ("type".into(), owned_str("separator")),
        ("visible".into(), owned_bool(true)),
    ])
}

fn owned_str(s: &str) -> OwnedValue {
    OwnedValue::try_from(Value::from(s)).expect("string Value converts to OwnedValue")
}

fn owned_bool(b: bool) -> OwnedValue {
    OwnedValue::from(b)
}

fn owned_i32(i: i32) -> OwnedValue {
    OwnedValue::from(i)
}

fn owned_shortcut(keys: &[&str]) -> OwnedValue {
    let inner: Vec<String> = keys.iter().map(|k| (*k).to_string()).collect();
    let outer: Vec<Vec<String>> = vec![inner];
    OwnedValue::try_from(Value::from(outer)).expect("shortcut array converts to OwnedValue")
}

fn set_x11_appmenu_properties(
    xid: u32,
    service_name: &str,
    object_path: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (conn, _) = x11rb::connect(None)?;
    let utf8_atom = conn
        .intern_atom(false, b"UTF8_STRING")?
        .reply()
        .map(|r| r.atom)
        .unwrap_or(AtomEnum::STRING.into());

    let service_atom = conn
        .intern_atom(false, b"_KDE_NET_WM_APPMENU_SERVICE_NAME")?
        .reply()?
        .atom;
    let path_atom = conn
        .intern_atom(false, b"_KDE_NET_WM_APPMENU_OBJECT_PATH")?
        .reply()?
        .atom;

    conn.change_property(
        PropMode::REPLACE,
        xid,
        service_atom,
        utf8_atom,
        8,
        service_name.len() as u32,
        service_name.as_bytes(),
    )?;
    conn.change_property(
        PropMode::REPLACE,
        xid,
        path_atom,
        utf8_atom,
        8,
        object_path.len() as u32,
        object_path.as_bytes(),
    )?;
    conn.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_dbusmenu_tree_with_dynamic_profiles_and_state() {
        let p1 = Uuid::new_v4();
        let p2 = Uuid::new_v4();
        let profiles = vec![
            TrayProfileItem {
                id: p1,
                name: "Work".into(),
                active: true,
            },
            TrayProfileItem {
                id: p2,
                name: "Home".into(),
                active: false,
            },
        ];

        let tree = build_menu_tree(ConnectionState::Connected, &profiles);
        assert_eq!(tree.children.len(), 4);
        assert_eq!(tree.children[0].id, ID_FILE);
        assert_eq!(tree.children[1].id, ID_CONNECTION);
        assert_eq!(tree.children[2].id, ID_VIEW);
        assert_eq!(tree.children[3].id, ID_HELP);

        let conn_disconnect = find_node(&tree, ID_CONN_DISCONNECT_ALL).unwrap();
        assert_eq!(
            conn_disconnect.props.get("label").unwrap(),
            &owned_str("Disconnect All")
        );
        assert_eq!(
            conn_disconnect.props.get("enabled").unwrap(),
            &owned_bool(true)
        );

        let idle_tree = build_menu_tree(ConnectionState::Disconnected, &profiles);
        let idle_disconnect = find_node(&idle_tree, ID_CONN_DISCONNECT_ALL).unwrap();
        assert_eq!(
            idle_disconnect.props.get("label").unwrap(),
            &owned_str("Disconnect All")
        );
        assert_eq!(
            idle_disconnect.props.get("enabled").unwrap(),
            &owned_bool(false)
        );

        let prof_sub = find_node(&tree, ID_CONN_PROFILES).unwrap();
        assert_eq!(prof_sub.children.len(), 2);
        assert!(find_node(&tree, ID_CONN_EXPORT_LOGS).is_some());
        assert_eq!(
            prof_sub.children[0].props.get("toggle-state").unwrap(),
            &owned_i32(1)
        );
        assert_eq!(
            prof_sub.children[1].props.get("toggle-state").unwrap(),
            &owned_i32(0)
        );

        let wire = node_to_wire(&tree, -1, &[]);
        assert_eq!(wire.0, ID_ROOT);
        assert_eq!(wire.2.len(), 4);
        for child in &wire.2 {
            assert_eq!(child.value_signature(), "(ia{sv}av)");
        }
    }

    #[test]
    fn snapshot_bumps_revision_when_language_changes() {
        let mut snapshot = MenuSnapshot {
            revision: 1,
            state: ConnectionState::Disconnected,
            profiles: Vec::new(),
            language: "en",
        };
        assert_eq!(
            snapshot.apply(ConnectionState::Disconnected, Vec::new(), "en"),
            None
        );
        assert_eq!(
            snapshot.apply(ConnectionState::Disconnected, Vec::new(), "vi"),
            Some(2)
        );
        assert_eq!(
            snapshot.apply(ConnectionState::Disconnected, Vec::new(), "vi"),
            None
        );
    }
}
