pub mod dbus_api;
pub mod engine;
pub mod importer;
pub mod ovpn;
pub mod profile;
pub mod protocol;
pub mod store;
pub mod wireguard;

pub use dbus_api::{
    AuthPromptKind, AuthPromptRequest, ConnectPayload, ConnectRequest, ConnectionState,
    EngineProgressEvent, LogEntry, StatusSnapshot, CONNECT_REQUEST_SCHEMA_VERSION, DBUS_BUS_NAME,
    DBUS_INTERFACE, DBUS_OBJECT_PATH, POLKIT_ACTION_ID,
};
pub use engine::{
    builtin_engines, find_engine, DistroKind, EngineInstallState, EngineManifest, EngineStatusInfo,
    PackageSource,
};
pub use importer::{
    import_profile_file, ImportError, ImportedProfile, SECRET_KEY_WG_PRESHARED,
    SECRET_KEY_WG_PRIVATE,
};
pub use ovpn::{
    generate_ovpn, import_ovpn_file, parse_ovpn_summary, sanitize_for_helper, validate_auth_url,
    OvpnError, ParsedOvpnSummary, SanitizedOvpn,
};
pub use profile::{
    now_epoch_secs, validate_profile, AppSettings, ConnectionPolicy, OpenVpnConfig, ProfileSource,
    ProtocolConfig, ValidationError, VpnProfile,
};
pub use protocol::{
    AuthMode, ProtocolCapabilities, ThemePreference, TlsKeyMode, TransportProto,
    TrayIconPreference, VpnProtocol,
};
pub use store::{ProfileStore, StoreError};
pub use wireguard::{
    generate_wg_conf, normalize_cidr, parse_wg_conf, sanitize_wg_for_helper, validate_cidr,
    validate_endpoint, validate_wg_key, ParsedWireGuardImport, SanitizedWireGuard, WireGuardConfig,
    WireGuardError,
};
