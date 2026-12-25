# Repository Guidelines

## Project Structure

Cat VPN is a Linux graphical VPN connection manager built with Rust 2021, GTK4, and libadwaita. The helper has backends for the system OpenVPN and WireGuard engines.

- `crates/cat-vpn-core/src/` owns profile storage, VPN configuration parsing and sanitization, engine manifests, and shared D-Bus types.
- `crates/cat-vpn-helper/src/` owns the privileged D-Bus service, PolicyKit authorization, package management, and VPN backends.
- `crates/cat-vpn-gui/src/` owns the desktop application, tray, and global menu. Place UI components in `ui/` and shared styling in `style.css`.
- `assets/icons/` contains the shared SVG application and tray icon. `packaging/` contains Debian scripts, systemd units, D-Bus configuration, and PolicyKit policies. Generated packages belong in `dist/`.

## Build and Development

Use stable Rust and Ubuntu 24.04 or a compatible Linux environment with GTK 4.14+, libadwaita 1.5+, `pkg-config`, and OpenVPN 2.6+ for connection testing. On Windows, build through the existing Ubuntu 24.04 WSL2 distribution. Use a persistent Linux-side Cargo target directory, such as `~/.cache/cat-vpn-target`, for faster rebuilds.

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --workspace --release
cargo deb -p cat-vpn-gui --no-build -o dist/
```

These commands mirror CI and produce the Debian package. Update the workspace beta timestamp version (`0.1.2-beta.YYYYMMDDHHMM`) before packaging a new build. Verify the resulting `.deb` using `dpkg-deb -I`. Run `cargo run -p cat-vpn-gui` for local GUI development.

## UI Design System

Keep every page, dialog, menu, and control visually consistent.

- **Design tokens:** shared colors are named GTK colors at the top of `crates/cat-vpn-gui/src/style.css` (`@app_accent`, `@app_success`, `@app_warning`, `@app_error`, surface/border and hover tokens). Use these tokens instead of raw colors or one-off `alpha(...)` values. Shared spacing, margins, sizes, radii, and chart colors live in `crates/cat-vpn-gui/src/ui/tokens.rs` (`SPACE_*` and semantic constants). GTK 4.14 CSS supports named colors but has no custom properties for lengths, so keep component rules in `style.css` in sync with the Rust geometry tokens; the token tests guard the mirrored values.
- **Menus and popovers:** build custom dropdown menus with `crates/cat-vpn-gui/src/ui/menu.rs` (`menu_popover`, `menu_item_button`, `menu_button`, `connect_action_item`) instead of constructing raw `gtk4::Popover`/`MenuButton` menus. All custom menu items use `.app-menu-item`: regular font weight, compact height/padding matching libadwaita menus, rounded corners, and no dividers. Pass `true` to `menu_item_button` for destructive or warning actions so only the label turns red (`@app_error`).
- **Native controls:** prefer libadwaita widgets (`adw::ComboRow`, `adw::AlertDialog`, `adw::EntryRow`, `adw::SwitchRow`, `adw::PreferencesGroup`, etc.) for standard selection, form, and confirmation flows.
- **Shared component classes:** reuse the semantic classes in `style.css` (`.card`/`.boxed-list`, `.connection-status.*`, `.metric-*`, `.traffic-*`, `.log-view`) and standard action classes (`suggested-action`, `destructive-action`, `flat`, `pill`). Add a shared token or class before introducing page-specific styling.

## Coding and Testing

Follow rustfmt defaults, four-space indentation, `snake_case` modules and functions, `PascalCase` types, and `SCREAMING_SNAKE_CASE` constants. Run `cargo fmt --all -- --check` and keep dependencies centralized where practical.

Use local `#[cfg(test)]` modules with `#[test]` or `#[tokio::test]`. Name tests after observable behavior. No numeric coverage threshold is configured. Add regression coverage for parsing, authentication, connection transitions, and traffic sampling. Test desktop changes in both light and dark mode, including closing to tray and reopening during a connection.

Keep background work event-driven. Update tray and global menu state only when it changes, suspend invisible UI updates, and bound log and chart history.

## Security and Contributions

Preserve the GUI/helper privilege boundary and validate untrusted VPN configuration. Keep credentials, private keys, and sensitive logs out of commits. Use short imperative commit subjects, describe PR changes and test results, and include screenshots for visible UI changes. See [README.md](README.md) for installation and usage instructions.
