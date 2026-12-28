<p align="center">
  <img src="./assets/icons/icon.svg" alt="Cat VPN" width="200" />
</p>

# Cat VPN (cat-vpn)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
![Latest Release](https://img.shields.io/github/v/release/doansamquoc/cat-vpn?include_prereleases&label=Latest%20Release)
![Downloads](https://img.shields.io/github/downloads/doansamquoc/cat-vpn/total?label=Downloads)
[![Build Status](https://github.com/doansamquoc/cat-vpn/actions/workflows/build-packages.yml/badge.svg)](https://github.com/doansamquoc/cat-vpn/actions)
[![Website](https://img.shields.io/badge/Website-GitHub%20Pages-3584e4)](https://doansamquoc.github.io/cat-vpn/)
![GitHub Stars](https://img.shields.io/github/stars/doansamquoc/cat-vpn?style=social)

Cat VPN is a lightweight graphical VPN connection manager for Linux. It provides a convenient desktop interface for connecting to VPN profiles and managing VPN engines without using the terminal for everyday operations. Built with Rust and GTK4, it supports OpenVPN, WireGuard, and IKEv2/IPsec, including browser-based AWS Client VPN authentication.

## Features

- Import OpenVPN `.ovpn`, WireGuard `.conf`, and strongSwan `.sswan` files or create profiles manually.
- Manage multiple VPN profiles, connect several OpenVPN, WireGuard, or IKEv2/IPsec profiles at the same time, and control each session from the main window or system tray.
- OpenVPN authentication with username and password, client certificates, one-time passwords (OTP), and browser-based WEB_AUTH/SAML sign-in, including AWS Client VPN flows; IKEv2/IPsec authentication with EAP-MSCHAPv2, Pre-Shared Key (PSK), Certificate (Pubkey), and EAP-TLS.
- Live connection status, VPN IP, connection duration, traffic totals, and download/upload speed charts.
- English and Vietnamese interface languages, including the tray menu and connection notifications.
- Connection logs with copy, export, and clear actions. Logs are prefixed with the profile and session ID, and credentials, auth tokens, and sign-in URLs are redacted automatically.
- VPN engine management with package installation, repair, and removal through system authorization.
- System, light, and dark appearance options, with native window decoration and global menu integration on supported desktops.
- Close-to-tray behavior, desktop notifications, startup connection, and login autostart options. Cat VPN releases the window when possible and keeps the VPN session and recent traffic samples in memory.

## Supported VPN Engines

| Engine | Status |
| --- | --- |
| OpenVPN 2.6+ | Supported |
| WireGuard | Supported (built-in routing, DNS, and handshake watchdog) |
| IKEv2 / IPsec | Supported (strongSwan `charon-systemd` via VICI + Linux XFRM interfaces) |

### Adding an engine

Cat VPN manages system-installed engines. The helper resolves an engine ID to a built-in package manifest and installs the corresponding distribution packages. The session manager selects a backend for the profile's protocol. The window, tray and notifications consume the same connection events for every backend.

1. In `cat-vpn-core`, add the protocol to `VpnProtocol::all_supported` and declare its capabilities, import extensions, binary paths and distribution packages.
2. Define the typed configuration and connection payload, add its importer and validation, and map the configuration in `ConnectRequest::from_profile`. Preserve existing serialized tags.
3. In `cat-vpn-helper`, implement `DynVpnBackend` for the system engine and register it in `BackendRegistry::builtin`. Validate incoming configuration before using it with privileges.
4. For manual configuration, add the protocol editor under `ui/protocol_forms` and register it with the profile form. Register any secret kinds with the GUI keyring integration.

## Installation

Cat VPN targets Linux desktops with GTK 4.14 or newer, libadwaita 1.5 or newer, system D-Bus, and PolicyKit. A desktop Secret Service provider stores saved passwords, key passphrases, OpenVPN private/TLS keys, WireGuard keys, and IKEv2 PSK/private keys securely in the OS keyring. Engine management automatically detects `apt` (Debian/Ubuntu), `dnf5`/`dnf` (Fedora), and `pacman` (Arch Linux) and requires administrator authorization.

### Ubuntu / Debian

```sh
sudo apt install ./dist/cat-vpn_0.1.2~beta.202612271420-1_amd64.deb
```

### Fedora

```sh
sudo dnf install ./dist/cat-vpn-0.1.0~beta.202612191200-1.*.rpm
```

### Arch Linux

```sh
sudo pacman -U ./dist/cat-vpn-0.1.0.beta.202612191200-1-x86_64.pkg.tar.zst
```

Launch **Cat VPN** from your application menu, or run:

```sh
cat-vpn
```

## Quick Start

1. In **Settings**, install the engine for your VPN if needed. Click **+** and choose **Import From File…** or **Add Manually…**.
2. Click **Connect** next to a profile. Repeat for other profiles to run several VPN sessions concurrently.
3. Complete any credentials, OTP, certificate passphrase, or browser sign-in prompts requested by the server.
4. Connected profiles move to the top, and the latest connection opens its details and live traffic automatically. Use the arrow next to a connected profile to open or close its details. Use **Connection Logs** for troubleshooting.
5. Click **Disconnect** next to a profile to end that session.

The dashboard header shows a different tip every five seconds. When a VPN connects, the header shows the connected count immediately, then alternates between the count and tips.

Only one full-tunnel session can be active at a time. Connecting a second full-tunnel profile is rejected, while split-tunnel profiles can run alongside it. WireGuard sessions use per-session interfaces, routing tables, and firewall marks; IKEv2/IPsec sessions use per-session Linux XFRM interfaces (`catipsec*`) and strongSwan VICI; OpenVPN sessions run separate management sockets. If the VPN server halts a session (for example, another login with the same user replaced it), Cat VPN reports the reason and does not auto-reconnect that session.

Open **Settings** to manage the installed VPN engines, appearance, notifications, and startup behavior.

### Display language

In **Settings → Appearance → Language**, choose **English** or **Tiếng Việt**. The change applies immediately without restarting Cat VPN or interrupting active VPN sessions. English is the default for existing installations.

Trong **Cài đặt → Giao diện → Ngôn ngữ**, chọn **Tiếng Việt** hoặc **English**. Ngôn ngữ mới được áp dụng ngay mà không cần khởi động lại hay làm gián đoạn các phiên VPN đang kết nối.

Cat VPN translates its About dialog and its file-dialog titles and confirmation buttons. The system file picker's own controls and PolicyKit prompts follow the desktop language. The MIT license and VPN, engine, and package diagnostics keep their original text.

### System tray

The **Profiles** menu shows the connected count when at least one VPN is connected. Select a profile in that menu to connect or disconnect it. When at least one VPN is active, **Disconnect All** appears to stop all active sessions. With **Desktop Notifications** enabled, Cat VPN includes the profile name for connecting, connected, disconnected, sign-in, and error notifications, even when the window is closed.

With **Minimize to System Tray** enabled, closing the window keeps VPN sessions connected.

Closing Home, Connection Logs, or Settings to the tray normally frees the GTK window. Reopening it rebuilds the last page and may take a little longer. Cat VPN keeps unfinished profile edits, authentication prompts, file pickers, and package operations alive. It stores up to 2,000 connection log entries and 30 recent traffic samples in the desktop session. The package progress dialog shows the latest 500 lines.

When an X display is available, Cat VPN selects Cairo in VirtualBox or when `LIBGL_ALWAYS_SOFTWARE=1`. On GTK 4.14 the automatic fallback also skips GL and Vulkan initialization unless `GDK_DEBUG` is already set. An explicit `GSK_RENDERER` takes precedence. Other desktops keep their GTK defaults.

## Build from Source

Use Linux or WSL2 with Ubuntu 24.04. Install the system dependencies and ensure stable Rust is installed.

```sh
sudo apt update
sudo apt install build-essential pkg-config libgtk-4-dev libadwaita-1-dev openvpn
rustup component add rustfmt clippy
cargo install cargo-deb --locked
```

For this repository's Windows development environment, launch the Ubuntu WSL2 distribution and enter the mounted project directory.

```powershell
wsl -d ubuntu-24.04
```

```sh
cd /mnt/d/Projects/cat-vpn
export CARGO_TARGET_DIR="$HOME/.cache/cat-vpn-target"
```

For a source-only run, install the icon where the desktop panel can find it. Packaged installs already include it.

```sh
install -Dm644 assets/icons/icon.svg "${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/scalable/apps/io.github.catvpn.svg"
```

Run the checks and build the Debian package from the repository root.

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --workspace --release
cargo deb -p cat-vpn-gui --no-build -o dist/
```

The package is written to `dist/`. A release build packages both the desktop application and privileged helper alongside their service, authorization, and desktop integration files. GitHub Actions runs the same test, lint, build, and packaging steps on Ubuntu 24.04.

For GUI development on Linux, use `cargo run -p cat-vpn-gui`. Connection testing requires the installed helper service and OpenVPN. The supplied `Dockerfile` also builds a Debian package into `/out` within the image.

## Project Structure

```text
crates/
  cat-vpn-core/     Profile models, storage, engine manifests, shared VPN API
  cat-vpn-helper/   Privileged service, authorization, VPN backends
  cat-vpn-gui/      GTK4/libadwaita desktop interface, tray, global menu
assets/icons/       Shared application and tray icon
packaging/          Debian integration, systemd, D-Bus, and PolicyKit
dist/               Generated Debian packages
```

The GUI runs in the desktop session. A system D-Bus service performs privileged VPN operations after PolicyKit authorization. The OpenVPN backend uses the management interface for authentication, connection state, and traffic statistics.

The session controller in `crates/cat-vpn-gui/src/ui/window.rs` owns the event listeners and connection state. Its optional `WindowUi` in `ui/window/view.rs` owns the GTK widgets. The traffic sampler in `traffic_history.rs` runs on status events independently of the chart.

Run the window lifecycle test on a virtual display with `xvfb`, `xauth`, and `dbus-run-session` installed. The test uses temporary profiles and simulated helper events.

```sh
GTK_A11Y=none GSK_RENDERER=cairo xvfb-run -a dbus-run-session -- \
  cargo test -p cat-vpn-gui tray_releases -- --ignored
```

## Configuration and Troubleshooting

- Profiles are stored in `~/.local/share/cat-vpn/profiles/` by default. Settings are stored in `~/.config/cat-vpn/settings.json`. XDG directory overrides are respected. Profile and runtime files are written atomically with owner-only (`0600`/`0700`) permissions.
- Saved passwords, key passphrases, OpenVPN private and TLS keys, WireGuard private/preshared keys, and IKEv2 credentials/PSK/client keys are stored in the desktop Secret Service (OS keyring) rather than plaintext profile files. Legacy OpenVPN profiles with embedded private or TLS keys are migrated to the keyring automatically on startup when available.
- WireGuard configuration is streamed to `wg setconf` over standard input instead of temporary key files, IKEv2 credentials and connections are pushed in-memory to `charon-systemd` over the root-only VICI Unix socket (`/run/charon.vici`), authentication and `WEB_AUTH` D-Bus signals are unicast to the owning session client, and sensitive in-memory buffers are zeroized after use.
- Engine installation, repair, and removal use a separate PolicyKit action (`io.github.catvpn.manage-engines`) requiring administrator authentication, distinct from regular VPN session management (`io.github.catvpn.manage`).
- Use **Connection Logs** to inspect or export connection messages. Exported logs redact passwords, usernames, WEB_AUTH/SAML URLs, and auth tokens, and include the profile name and session ID on each line. For helper diagnostics, use `journalctl -u cat-vpn-helper.service` on a systemd-based installation.
- Profiles that use `redirect-gateway` (or WireGuard `0.0.0.0/0` / `::/0`, or IKEv2 remote subnet `0.0.0.0/0` / `::/0`) count as full-tunnel. Only one can be active at a time.
- Old exported log files may still contain sensitive data from before redaction was added; delete them before sharing and prefer exporting a fresh log.

## Contributing

See [AGENTS.md](AGENTS.md) for contributor guidelines, testing conventions, and packaging workflow. Record notable user-visible changes under `## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md) (following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)), and promote them to a dated release section when tagging a new version.

### Adding a language

UI translations use [Fluent](https://projectfluent.org/) and are embedded in the app binary. Add a locale file to [`crates/cat-vpn-gui/locales/`](crates/cat-vpn-gui/locales/) and register its language tag, native display name, and catalog in [`i18n.rs`](crates/cat-vpn-gui/src/i18n.rs). `en.ftl` is the English reference and runtime fallback. Keep message IDs and variable names stable; translate complete phrases so each language can place names and numbers naturally.

Use `tr("message-id")` for UI text and `trf!("message-id", name = value)` for messages with arguments. Run `cargo test --workspace` to check catalog coverage, then verify the language selector, profile forms, dashboard, tray, and notifications. Launcher and PolicyKit translations follow the desktop locale and live in `packaging/`.

## License

MIT, as declared in the workspace manifest.
