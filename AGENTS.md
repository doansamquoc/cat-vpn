# Repository Guidelines

## Project Structure

Cat VPN is a Linux graphical VPN connection manager built with Rust 2021, GTK4, and libadwaita. The helper has backends for the system OpenVPN, WireGuard, and IKEv2/IPsec (strongSwan VICI + XFRM) engines.

- `crates/cat-vpn-core/src/` owns profile storage, VPN configuration parsing and sanitization, engine manifests, and shared D-Bus types.
- `crates/cat-vpn-helper/src/` owns the privileged D-Bus service, PolicyKit authorization, package management, and VPN backends. Sessions are keyed by a numeric `session_id`; keep the legacy single-session D-Bus methods/signals as wrappers over the multi-session API and state. The session manager enforces one active full-tunnel session, stops duplicate sessions for the same profile, and prefixes logs with `[profile #session_id]`.
- `crates/cat-vpn-gui/src/` owns the desktop application, tray, and global menu. Place UI components in `ui/` and shared styling in `style.css`. The window tracks multiple active sessions and routes authentication prompts by `session_id`.
- `assets/icons/` contains the shared SVG application and tray icon. `packaging/` contains Debian scripts, systemd units, D-Bus configuration, and PolicyKit policies. Generated packages belong in `dist/`.

## Build and Development

Use stable Rust and Ubuntu 24.04 or a compatible Linux environment with GTK 4.14+, libadwaita 1.5+, `pkg-config`, and OpenVPN 2.6+ for connection testing. On Windows, build through the existing Ubuntu 24.04 WSL2 distribution. Use a persistent Linux-side Cargo target directory, such as `~/.cache/cat-vpn-target`, for faster rebuilds.

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --workspace --release
cargo deb -p cat-vpn-gui --no-build -o dist/
```

These commands mirror CI (`.github/workflows/build-packages.yml`) and produce the Debian package. Update the workspace beta timestamp version (`0.1.2-beta.YYYYMMDDHHMM`) before packaging a new build, and move `[Unreleased]` entries in [CHANGELOG.md](CHANGELOG.md) under the new release heading (with date and GitHub compare link) when cutting a tagged release—on tag push, `build-packages.yml` extracts that section (falling back to `[Unreleased]`) as the GitHub Release notes. Verify the resulting `.deb` using `dpkg-deb -I`. Run `cargo run -p cat-vpn-gui` for local GUI development.

## UI Design System

Keep every page, dialog, menu, and control visually consistent.

- **Design tokens:** shared colors are named GTK colors at the top of `crates/cat-vpn-gui/src/style.css` (`@app_accent`, `@app_success`, `@app_warning`, `@app_error`, surface/border and hover tokens). Use these tokens instead of raw colors or one-off `alpha(...)` values. Shared spacing, margins, sizes, radii, and chart colors live in `crates/cat-vpn-gui/src/ui/tokens.rs` (`SPACE_*` and semantic constants). GTK 4.14 CSS supports named colors but has no custom properties for lengths, so keep component rules in `style.css` in sync with the Rust geometry tokens; the token tests guard the mirrored values.
- **Menus and popovers:** build custom dropdown menus with `crates/cat-vpn-gui/src/ui/menu.rs` (`menu_popover`, `menu_item_button`, `menu_toggle_item`, `menu_button`, `connect_action_item`) instead of constructing raw `gtk4::Popover`/`MenuButton` menus. All custom menu items use `.app-menu-item`: regular font weight, compact height/padding matching libadwaita menus, rounded corners, and no dividers. Pass `true` to `menu_item_button` for destructive or warning actions so only the label turns red (`@app_error`).
- **Native controls:** prefer libadwaita widgets (`adw::ComboRow`, `adw::AlertDialog`, `adw::EntryRow`, `adw::SwitchRow`, `adw::PreferencesGroup`, etc.) for standard selection, form, and confirmation flows. Floating `adw::Dialog` instances presented on `gtk4::ApplicationWindow` must guard `force_close()` with a once-flag and clear active dialog references on all close paths so a dialog is never force-closed twice.
- **Shared component classes:** reuse the semantic classes in `style.css` (`.card`/`.boxed-list`, `.section-heading`, `.section-count`, `.profile-actions`, `.metric-*`, `.traffic-*`, `.log-view`) and standard action classes (`suggested-action`, `destructive-action`, `flat`, `pill`). Add a shared token or class before introducing page-specific styling.

## Coding and Testing

Follow rustfmt defaults, four-space indentation, `snake_case` modules and functions, `PascalCase` types, and `SCREAMING_SNAKE_CASE` constants. Run `cargo fmt --all -- --check` and keep dependencies centralized where practical.

Use local `#[cfg(test)]` modules with `#[test]` or `#[tokio::test]`. Name tests after observable behavior. No numeric coverage threshold is configured. Add regression coverage for parsing, authentication, connection transitions, traffic sampling, multi-session lifecycle, full-tunnel conflict handling, and log redaction. Test desktop changes in both light and dark mode, including closing to tray and reopening during a connection.

The OpenVPN backend must not auto-reconnect when the server halts a session (`Halt command was pushed by server` / `EXITING,server-pushed-halt`); backends should classify it as a non-retryable failure. `Auto-reconnect on drop` retries unexpected exits only after the current session reached `Connected`, whereas startup auto-connect (`is_startup_auto_connect`) retries initial failures before first connect.

Keep background work event-driven. Update tray and global menu state only when it changes, suspend invisible UI updates, and bound log and chart history. Group dashboard profiles exclusively into `Connected > Pinned > Recent` (with `Recent` ordered by `last_connected_at` desc, then name) and mirror that order in the tray and global menu. Count only `Connected` sessions in the dashboard and tray, keep the dashboard header to mapped tip rotation only, and send connection notifications on state transitions.

Localize app-owned UI text through `crates/cat-vpn-gui/src/i18n.rs` and the Fluent catalogs in `crates/cat-vpn-gui/locales/`. Keep message IDs and variable names stable, use named arguments for dynamic sentences, and keep VPN/backend diagnostics and serialized values independent of UI language. Use `ui/about_dialog.rs` rather than `adw::AboutDialog`, whose labels follow the desktop locale instead of the app language.

## Security and Contributions

Preserve the GUI/helper privilege boundary and validate untrusted VPN configuration. Store VPN secrets (passwords, key passphrases, OpenVPN private/TLS keys, WireGuard keys, and IKEv2 PSK/private keys) in the desktop Secret Service keyring rather than plaintext files, use `cat_vpn_core::fs_util` for atomic owner-only (`0600`/`0700`) writes, stream WireGuard configs via stdin, send IKEv2 secrets/configs in memory over the strongSwan VICI Unix socket, zeroize in-memory secret buffers, gate engine package operations behind `io.github.catvpn.manage-engines`, and unicast authentication/`WEB_AUTH` D-Bus signals to the owning client. Keep credentials, private keys, and sensitive logs out of commits. Helper log output, session errors, and exported logs must redact management credentials, `WEB_AUTH`/`OPEN_URL` values, SAML `RelayState` values, and `auth-token-user`/`auth-token` values. The `logs/` directory is untracked and can contain sensitive test output; never commit it. Record all user-visible features, fixes, security improvements, and breaking changes under `## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md) (following Keep a Changelog sections: `Added`, `Changed`, `Fixed`, `Security`, `Documentation`). Use short imperative commit subjects, describe PR changes and test results, and include screenshots for visible UI changes. See [README.md](README.md) for installation and usage instructions.
