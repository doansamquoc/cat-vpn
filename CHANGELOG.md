# Changelog

All notable changes to Cat VPN are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- **Profile pinning and grouped dashboard sections** (`b5ebb61`):
  - Added **Pin** toggle in each profile's actions menu and grouped the dashboard into mutually exclusive **Connected**, **Pinned**, and **Recent** sections with per-section count labels.
  - Tracked `last_connected_at` on profiles to sort **Recent** by most recently connected and synchronized the `Connected > Pinned > Recent` order to the system tray and global menu.
- **IKEv2 / IPsec support** across core, helper, and GUI:
  - Core profile model (`VpnProtocol::IkeV2`, `IkeV2Config` for EAP-MSCHAPv2, PSK, Certificate, and EAP-TLS), field validation, and strongSwan `.sswan` importer (`c61ffb9`).
  - Helper pure-Rust async strongSwan VICI client, per-session XFRM interface and policy routing backend, strongSwan engine package management (`charon-systemd` + companion plugins), and system CA loading (`3201ed8`).
  - GUI manual/edit IKEv2 profile form, desktop keyring secret storage, English/Vietnamese localization, and updated Debian package metadata (`6790b90`, `41e1e86`).
- Instant UI language switching without restarting the application (`bb018dc`).
- Per-session desktop notifications naming the specific VPN profile on connect, disconnect, and error transitions (`a010dcb`).
- Bilingual (English and Vietnamese) GitHub Pages landing page under `website/` with Light/Dark themes, interactive protocol showcase, live GitHub Releases package downloads, and automated deployment via `.github/workflows/deploy-pages.yml`.

### Changed
- Renamed `.github/workflows/build-deb.yml` to `.github/workflows/build-packages.yml` and updated `publish-release` to attach release notes extracted from `CHANGELOG.md` (with fallback to `[Unreleased]` or GitHub auto-generated notes).
- Simplified the dashboard header bar to show rotating tips only, moving the connected VPN count to the **Connected** section label (`b5ebb61`).
- Moved **Auto-connect on Startup** directly onto individual profiles and removed legacy single-profile selection state (`f84b8c7`).

### Fixed
- Styled destructive menu item hover and active backgrounds with a subtle red tint instead of the neutral hover color.
- Restricted **Auto-reconnect on drop** to sessions that previously reached `Connected`, while allowing retry on initial failures for startup auto-connect (`e4bfc25`).
- Prevented `SIGSEGV` crashes when closing floating authentication and web-auth dialogs by guarding `AdwDialog::force_close()` with a once-flag and clearing active dialog references on all close paths (`dbe67da`).
- Set X11 `WM_CLASS` to the application ID (`io.github.catvpn`) (`e93e8ef`).

### Security
- Hardened credential storage, runtime files, IPC, and PolicyKit (`eabc8bb`):
  - Stored OpenVPN private and TLS keys in the desktop Secret Service keyring with automatic legacy migration and secret duplication when copying profiles.
  - Switched profile and runtime file writes to atomic owner-only (`0600`/`0700`) operations and streamed WireGuard configs via stdin instead of temp files.
  - Gated engine package operations behind `io.github.catvpn.manage-engines`, unicast auth/`WEB_AUTH` D-Bus signals to the owning client, and zeroized sensitive in-memory buffers.

### Documentation
- Documented IKEv2/IPsec support and strongSwan security (`478c246`), security hardening and dialog close guardrails (`c79e759`), instant language switching and notifications (`76d854f`), and added project badges to `README.md` (`9f72267`).

## [0.1.2-beta.202612271420] - 2026-12-27

### Added
- Multiple concurrent VPN sessions keyed by `session_id` with full-tunnel conflict enforcement and backwards-compatible single-session D-Bus wrappers (`991dc6d`).
- Fluent localization (`i18n`) with English and Vietnamese catalogs, language selector in Settings, and localized navigation, dashboard, tray, logs, auth dialogs, profile forms, desktop entry, and PolicyKit policy (`3c4a2a2`, `7de7fbd`, `edb6623`, `cec6d10`).
- Redesigned dashboard for concurrent VPN profiles with per-row connection controls, expandable live metrics/traffic charts, and rotating header status/tips (`e4f7fac`, `e3b0163`).
- Connected VPN counter and **Disconnect All** label in the system tray, plus desktop notifications when a VPN starts connecting (`9ebff49`, `9f73a01`).

### Fixed
- Stopped OpenVPN auto-reconnect on server-pushed halt (`Halt command was pushed by server` / `EXITING,server-pushed-halt`) and redacted credentials, `WEB_AUTH`/`OPEN_URL`, SAML `RelayState`, and auth tokens from helper logs and exports (`fa2be9b`).
- Removed extra vertical padding from VPN text panes (`5d0a37b`).

### Documentation
- Documented multi-session support, log redaction, dashboard/tray connection controls, language selection, and adding translations (`bbccbe6`, `e4c74f9`, `8d3eeac`, `27ab381`).

## [0.1.2-beta] - 2026-12-25

### Added
- Shared custom popover menu helpers, named GTK CSS color tokens, and Rust geometry tokens with consistent destructive menu styling (`af57c6d`).

### Changed
- Decoupled VPN profile management from engine backends (`2f15752`).
- Simplified the VPN status header and applied thin outlined transparent card/boxed-list styling across light and dark themes (`e376a05`).
- Unified the system tray icon to use the shared application icon across all VPN states and removed obsolete per-state tray SVGs (`9555359`).

### Fixed
- Fixed **Jump to Latest** scrolling for wrapped lines in Connection Logs (`23677b6`).

### Documentation
- Improved `README.md` discoverability and documented UI design tokens in `AGENTS.md` (`0bdf750`, `af57c6d`).

## [0.1.1-beta] - 2026-12-20

### Added
- Multi-protocol architecture and full WireGuard support (parser/sanitizer, auto-detecting importer, kernel backend, and GUI form) with backwards-compatible OpenVPN profile loading (`717fa74`).
- Privileged helper `SessionManager` (backoff reconnect, orphan recovery), `DnsManager`, `SystemMonitor`, and system engine package management for `apt`, `dnf`, and `pacman` (`717fa74`).
- Multi-distro packaging (Fedora RPM spec, Arch `PKGBUILD`, Dockerfiles, and CI jobs) and immutable GitHub Releases support (`717fa74`, `aa19c34`).
- Adaptive tray icon appearance settings (`9676098`).

### Changed
- Reduced system tray memory footprint by releasing idle GTK windows while preserving active VPN sessions and traffic history; preferred Cairo rendering on VirtualBox and forced software GL (`46c83d1`).
- Upgraded GitHub Actions workflows to Node 24 compatible versions (`cd8ce21`).

### Fixed
- Fixed AWS SAML early-cancel, uncancellable waits, and unexpected exit reporting in the OpenVPN backend (`717fa74`).
- Fixed `LICENSE` path and added RPM changelog in the Fedora spec (`4bea23d`).

## [0.1.0-beta.202612181418] - 2026-12-19

### Added
- Initial Cat VPN release: Rust 2021 + GTK4 + libadwaita desktop GUI and privileged D-Bus helper for OpenVPN (`88bdd0e`, `e453993`).
- Debian `.deb` packaging and automated GitHub Releases publishing workflow with `SHA256SUMS.txt` and tracked `Cargo.lock` (`d95af96`, `8499ca1`).

[Unreleased]: https://github.com/doansamquoc/cat-vpn/compare/0.1.2-beta.202612271420...HEAD
[0.1.2-beta.202612271420]: https://github.com/doansamquoc/cat-vpn/compare/0.1.2-beta...0.1.2-beta.202612271420
[0.1.2-beta]: https://github.com/doansamquoc/cat-vpn/compare/0.1.1-beta...0.1.2-beta
[0.1.1-beta]: https://github.com/doansamquoc/cat-vpn/compare/0.1.0-beta.202612181418...0.1.1-beta
[0.1.0-beta.202612181418]: https://github.com/doansamquoc/cat-vpn/releases/tag/0.1.0-beta.202612181418
