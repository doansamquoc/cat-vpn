pub mod dbus_api;
pub mod engine;
pub mod ovpn;
pub mod profile;
pub mod protocol;
pub mod store;

pub use dbus_api::{
    AuthPromptKind, AuthPromptRequest, ConnectionState, EngineProgressEvent, LogEntry,
    StatusSnapshot, DBUS_BUS_NAME, DBUS_INTERFACE, DBUS_OBJECT_PATH, POLKIT_ACTION_ID,
};
pub use engine::{
    builtin_engines, find_engine, EngineInstallState, EngineManifest, EngineStatusInfo,
    PackageSource,
};
pub use ovpn::{
    generate_ovpn, import_ovpn_file, parse_ovpn_summary, sanitize_for_helper, validate_auth_url,
    OvpnError, ParsedOvpnSummary, SanitizedOvpn,
};
pub use profile::{
    now_epoch_secs, validate_profile, AppSettings, OpenVpnConfig, ProfileSource, VpnProfile,
};
pub use protocol::{
    AuthMode, ThemePreference, TlsKeyMode, TransportProto, TrayIconPreference, VpnProtocol,
};
pub use store::{ProfileStore, StoreError};
