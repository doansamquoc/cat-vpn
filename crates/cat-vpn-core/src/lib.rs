pub mod dbus_api;
pub mod engine;
pub mod fs_util;
pub mod ikev2;
pub mod importer;
pub mod ovpn;
pub mod profile;
pub mod protocol;
pub mod store;
pub mod wireguard;

pub use dbus_api::{
    AuthPromptKind, AuthPromptRequest, ConnectPayload, ConnectRequest, ConnectionState,
    EngineProgressEvent, LogEntry, StatusSnapshot, CONNECT_REQUEST_SCHEMA_VERSION, DBUS_BUS_NAME,
    DBUS_INTERFACE, DBUS_OBJECT_PATH, POLKIT_ACTION_ID, POLKIT_ENGINE_ACTION_ID,
};
pub use engine::{
    builtin_engines, find_engine, DistroKind, EngineInstallState, EngineManifest, EngineStatusInfo,
    PackageSource,
};
pub use fs_util::{ensure_private_dir, write_private_file};
pub use ikev2::{
    is_full_tunnel_ikev2, parse_sswan, validate_dns_server, validate_ikev2_host,
    validate_ikev2_identity, validate_ikev2_proposals, validate_search_domain, IkeV2AuthMode,
    IkeV2Config, IkeV2Error, ParsedSswanImport, DEFAULT_IKEV2_PORT,
};
pub use importer::{
    import_profile_file, ImportError, ImportedProfile, SECRET_KEY_IKEV2_CLIENT_KEY,
    SECRET_KEY_IKEV2_KEY_PASSPHRASE, SECRET_KEY_IKEV2_PASSWORD, SECRET_KEY_IKEV2_PSK,
    SECRET_KEY_OVPN_CLIENT_KEY, SECRET_KEY_OVPN_EXTRA_SECRETS, SECRET_KEY_OVPN_KEY_PASSPHRASE,
    SECRET_KEY_OVPN_PASSWORD, SECRET_KEY_OVPN_TLS_KEY, SECRET_KEY_WG_PRESHARED,
    SECRET_KEY_WG_PRIVATE,
};
pub use ovpn::{
    extract_ovpn_secrets, extract_profile_openvpn_secrets, generate_ovpn, import_ovpn_file,
    ovpn_has_keyring_placeholders, parse_ovpn_summary, reinject_ovpn_secrets, sanitize_for_helper,
    validate_auth_url, ExtractedOvpnSecrets, OvpnError, ParsedOvpnSummary, SanitizedOvpn,
};
pub use profile::{
    now_epoch_secs, validate_profile, AppSettings, ConnectionPolicy, OpenVpnConfig, ProfileSource,
    ProtocolConfig, ValidationError, VpnProfile,
};
pub use protocol::{
    AuthMode, ProtocolCapabilities, ThemePreference, TlsKeyMode, TransportProto, VpnProtocol,
};
pub use store::{ProfileStore, StoreError};
pub use wireguard::{
    generate_wg_conf, normalize_cidr, parse_wg_conf, sanitize_wg_for_helper, validate_cidr,
    validate_endpoint, validate_wg_key, ParsedWireGuardImport, SanitizedWireGuard, WireGuardConfig,
    WireGuardError,
};
