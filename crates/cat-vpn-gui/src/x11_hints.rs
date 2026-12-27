use std::cell::RefCell;
use x11rb::connection::Connection as X11Connection;
use x11rb::properties::WmSizeHints;
use x11rb::protocol::xproto::{AtomEnum, ConnectionExt as _, PropMode};
use x11rb::rust_connection::RustConnection;
use x11rb::wrapper::ConnectionExt as _;

const MWM_HINTS_FUNCTIONS: u32 = 1 << 0;
const MWM_HINTS_DECORATIONS: u32 = 1 << 1;

const MWM_FUNC_MOVE: u32 = 1 << 2;
const MWM_FUNC_MINIMIZE: u32 = 1 << 3;
const MWM_FUNC_CLOSE: u32 = 1 << 5;

const MWM_DECOR_BORDER: u32 = 1 << 1;
const MWM_DECOR_TITLE: u32 = 1 << 3;
const MWM_DECOR_MENU: u32 = 1 << 4;
const MWM_DECOR_MINIMIZE: u32 = 1 << 5;

thread_local! {
    static CACHED_X11_CONN: RefCell<Option<(RustConnection, u32)>> = const { RefCell::new(None) };
}

/// Builds Motif WM hints that allow move, minimize, and close while disabling resize and maximize.
pub fn build_fixed_motif_hints() -> [u32; 5] {
    let flags = MWM_HINTS_FUNCTIONS | MWM_HINTS_DECORATIONS;
    let functions = MWM_FUNC_MOVE | MWM_FUNC_MINIMIZE | MWM_FUNC_CLOSE;
    let decorations = MWM_DECOR_BORDER | MWM_DECOR_TITLE | MWM_DECOR_MENU | MWM_DECOR_MINIMIZE;
    [flags, functions, decorations, 0, 0]
}

/// ICCCM WM_CLASS (instance, class) set to the application id so XWayland
/// windows resolve to io.github.catvpn.desktop (StartupWMClass) in the shell.
fn wm_class_value() -> Vec<u8> {
    let id = crate::app::APP_ID.as_bytes();
    let mut value = Vec::with_capacity(id.len() * 2 + 2);
    value.extend_from_slice(id);
    value.push(0);
    value.extend_from_slice(id);
    value.push(0);
    value
}

fn apply_with_conn(
    conn: &RustConnection,
    motif_atom: u32,
    xid: u32,
    width_px: i32,
    height_px: i32,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    let mut changed = false;
    let desired_motif = build_fixed_motif_hints();

    let wm_class = wm_class_value();
    let current_class = conn
        .get_property(false, xid, AtomEnum::WM_CLASS, AtomEnum::STRING, 0, 64)?
        .reply()?;
    if current_class.value != wm_class {
        conn.change_property8(
            PropMode::REPLACE,
            xid,
            AtomEnum::WM_CLASS,
            AtomEnum::STRING,
            &wm_class,
        )?;
        changed = true;
    }

    let current_motif = conn
        .get_property(false, xid, motif_atom, motif_atom, 0, 5)?
        .reply()?;
    let motif_matches = current_motif
        .value32()
        .is_some_and(|vals| vals.collect::<Vec<u32>>() == desired_motif);
    if !motif_matches {
        conn.change_property32(
            PropMode::REPLACE,
            xid,
            motif_atom,
            motif_atom,
            &desired_motif,
        )?;
        changed = true;
    }

    let existing_size = WmSizeHints::get_normal_hints(conn, xid)?.reply()?;
    let target = (width_px, height_px);
    let size_matches = existing_size.is_some_and(|h| {
        h.min_size == Some(target) && h.max_size == Some(target) && h.base_size == Some(target)
    });
    if !size_matches {
        let mut size_hints = WmSizeHints::new();
        size_hints.min_size = Some(target);
        size_hints.max_size = Some(target);
        size_hints.base_size = Some(target);
        size_hints.set_normal_hints(conn, xid)?;
        changed = true;
    }

    if changed {
        conn.flush()?;
    }
    Ok(changed)
}

/// Applies `_MOTIF_WM_HINTS` and ICCCM `WM_NORMAL_HINTS` (`min_size == max_size == base_size`)
/// on an X11 window so Cutefish/KWin compositors disable the maximize button and disallow resizing.
/// Returns `Ok(true)` if any property was updated, `Ok(false)` if already up to date.
pub fn apply_fixed_non_maximizable_hints(
    xid: u32,
    width_px: i32,
    height_px: i32,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    CACHED_X11_CONN.with(|slot| {
        if let Some((ref conn, motif_atom)) = *slot.borrow() {
            if let Ok(changed) = apply_with_conn(conn, motif_atom, xid, width_px, height_px) {
                return Ok(changed);
            }
        }
        *slot.borrow_mut() = None;

        let (conn, _) = x11rb::connect(None)?;
        let motif_atom = conn.intern_atom(false, b"_MOTIF_WM_HINTS")?.reply()?.atom;
        let changed = apply_with_conn(&conn, motif_atom, xid, width_px, height_px)?;
        *slot.borrow_mut() = Some((conn, motif_atom));
        Ok(changed)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MWM_FUNC_RESIZE: u32 = 1 << 1;
    const MWM_FUNC_MAXIMIZE: u32 = 1 << 4;
    const MWM_DECOR_RESIZEH: u32 = 1 << 2;
    const MWM_DECOR_MAXIMIZE: u32 = 1 << 6;

    #[test]
    fn wm_class_matches_desktop_entry() {
        let expected = format!("{0}\0{0}\0", crate::app::APP_ID);
        assert_eq!(wm_class_value(), expected.into_bytes());
        let desktop = include_str!("../../../packaging/io.github.catvpn.desktop");
        let startup_class = desktop
            .lines()
            .find_map(|line| line.strip_prefix("StartupWMClass="));
        assert_eq!(startup_class, Some(crate::app::APP_ID));
    }

    #[test]
    fn fixed_motif_hints_exclude_resize_and_maximize() {
        let hints = build_fixed_motif_hints();
        assert_eq!(hints[0], MWM_HINTS_FUNCTIONS | MWM_HINTS_DECORATIONS);

        assert_ne!(hints[1] & MWM_FUNC_MOVE, 0);
        assert_ne!(hints[1] & MWM_FUNC_MINIMIZE, 0);
        assert_ne!(hints[1] & MWM_FUNC_CLOSE, 0);
        assert_eq!(hints[1] & MWM_FUNC_RESIZE, 0);
        assert_eq!(hints[1] & MWM_FUNC_MAXIMIZE, 0);

        assert_ne!(hints[2] & MWM_DECOR_BORDER, 0);
        assert_ne!(hints[2] & MWM_DECOR_TITLE, 0);
        assert_ne!(hints[2] & MWM_DECOR_MENU, 0);
        assert_ne!(hints[2] & MWM_DECOR_MINIMIZE, 0);
        assert_eq!(hints[2] & MWM_DECOR_RESIZEH, 0);
        assert_eq!(hints[2] & MWM_DECOR_MAXIMIZE, 0);
    }
}
