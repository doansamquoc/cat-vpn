use crate::importer::{
    SECRET_KEY_OVPN_CLIENT_KEY, SECRET_KEY_OVPN_EXTRA_SECRETS, SECRET_KEY_OVPN_TLS_KEY,
};
use crate::profile::{
    now_epoch_secs, ConnectionPolicy, OpenVpnConfig, ProfileSource, ProtocolConfig, VpnProfile,
};
use crate::protocol::{AuthMode, TlsKeyMode, TransportProto, VpnProtocol};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;
use url::Url;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum OvpnError {
    #[error("Failed to read .ovpn file: {0}")]
    Io(#[from] std::io::Error),
    #[error("Referenced certificate/key file not found: {0}")]
    MissingReferencedFile(String),
    #[error("Invalid .ovpn file: {0}")]
    InvalidFormat(String),
    #[error("Invalid or unsafe authentication URL: {0}")]
    UnsafeAuthUrl(String),
    #[error("Missing OpenVPN secret '<{0}>' in system keyring (edit profile or re-import .ovpn)")]
    MissingSecret(String),
    #[error("OpenVPN secret '<{0}>' contains invalid XML/control characters")]
    InvalidSecret(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedOvpnSummary {
    pub remote_host: String,
    pub remote_port: u16,
    pub transport: TransportProto,
    pub auth_mode: AuthMode,
    pub is_aws_saml: bool,
    pub has_ca: bool,
    pub has_cert: bool,
    pub has_key: bool,
    pub has_tls_auth_or_crypt: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedOvpn {
    pub content: String,
    pub is_aws_saml: bool,
    pub stripped_directives: Vec<String>,
    pub required_secret_tags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedOvpnSecrets {
    pub sanitized_raw: String,
    pub secrets: HashMap<String, String>,
    pub extracted_tags: Vec<String>,
}

const FORBIDDEN_DIRECTIVES: &[&str] = &[
    "up",
    "down",
    "down-pre",
    "route-up",
    "route-pre-down",
    "ipchange",
    "client-connect",
    "client-disconnect",
    "learn-address",
    "tls-verify",
    "auth-user-pass-verify",
    "plugin",
    "script-security",
    "management",
    "management-hold",
    "management-query-passwords",
    "management-forget-disconnect",
    "management-client",
    "cd",
    "chroot",
    "writepid",
    "log",
    "log-append",
    "status",
    "daemon",
    "user",
    "group",
    "auth-federate",
    "block-outside-dns",
    "register-dns",
    "win-sys",
    "route-method",
    "ip-win32",
    "tap-sleep",
    "dhcp-renew",
    "dhcp-release",
    "ncp-disable",
    "auth-retry",
];

const BLOCKED_ENV_VARS: &[&str] = &[
    "path",
    "ld_preload",
    "ld_library_path",
    "ifs",
    "bash_env",
    "env",
];

const INLINE_TAGS: &[&str] = &[
    "ca",
    "cert",
    "key",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
    "dh",
    "secret",
    "extra-certs",
    "crl-verify",
    "connection",
    "pkcs12",
    "peer-fingerprint",
    "http-proxy-user-pass",
];

const SECRET_INLINE_TAGS: &[&str] = &[
    "key",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
    "secret",
    "pkcs12",
    "http-proxy-user-pass",
];

const KEYRING_PLACEHOLDER_PREFIX: &str = "# [cat-vpn:keyring:";

fn format_keyring_placeholder(tag: &str) -> String {
    format!("{KEYRING_PLACEHOLDER_PREFIX}{tag}]")
}

fn parse_keyring_placeholder(trimmed: &str) -> Option<&str> {
    let rest = trimmed.strip_prefix(KEYRING_PLACEHOLDER_PREFIX)?;
    let tag = rest.strip_suffix(']')?.trim();
    SECRET_INLINE_TAGS.contains(&tag).then_some(tag)
}

/// Returns true if the OpenVPN raw config references any secret stored in the OS keyring.
pub fn ovpn_has_keyring_placeholders(raw: &str) -> bool {
    raw.lines()
        .any(|line| parse_keyring_placeholder(line.trim()).is_some())
}

/// Extracts inline secret XML blocks (`<key>`, `<tls-auth>`, `<tls-crypt>`, etc.) out of
/// an OpenVPN configuration, replacing each block with a `# [cat-vpn:keyring:<tag>]` placeholder.
pub fn extract_ovpn_secrets(raw: &str) -> ExtractedOvpnSecrets {
    let raw = raw.trim_start_matches('\u{feff}');
    let mut kept_lines = Vec::new();
    let mut secrets = HashMap::new();
    let mut extra_secrets = BTreeMap::new();
    let mut extracted_tags = Vec::new();
    let mut active_secret_tag: Option<String> = None;
    let mut active_secret_lines: Vec<&str> = Vec::new();

    for raw_line in raw.lines() {
        let trimmed = raw_line.trim();
        if let Some(ref tag) = active_secret_tag {
            if trimmed.eq_ignore_ascii_case(&format!("</{tag}>")) {
                let body = active_secret_lines.join("\n").trim().to_string();
                if !body.is_empty() {
                    match tag.as_str() {
                        "key" => {
                            secrets.insert(SECRET_KEY_OVPN_CLIENT_KEY.to_string(), body);
                        }
                        "tls-auth" | "tls-crypt" | "tls-crypt-v2" => {
                            secrets.insert(SECRET_KEY_OVPN_TLS_KEY.to_string(), body);
                        }
                        _ => {
                            extra_secrets.insert(tag.clone(), body);
                        }
                    }
                    extracted_tags.push(tag.clone());
                    kept_lines.push(format_keyring_placeholder(tag));
                }
                active_secret_tag = None;
                active_secret_lines.clear();
            } else {
                active_secret_lines.push(raw_line);
            }
            continue;
        }

        if let Some(tag) = parse_opening_inline_tag(trimmed) {
            if SECRET_INLINE_TAGS.contains(&tag.as_str()) {
                active_secret_tag = Some(tag);
                active_secret_lines.clear();
                continue;
            }
        }

        kept_lines.push(raw_line.to_string());
    }

    if !extra_secrets.is_empty() {
        if let Ok(json) = serde_json::to_string(&extra_secrets) {
            secrets.insert(SECRET_KEY_OVPN_EXTRA_SECRETS.to_string(), json);
        }
    }

    let mut sanitized_raw = kept_lines.join("\n");
    if !sanitized_raw.is_empty() && !sanitized_raw.ends_with('\n') {
        sanitized_raw.push('\n');
    }

    ExtractedOvpnSecrets {
        sanitized_raw,
        secrets,
        extracted_tags,
    }
}

/// Extracts plaintext OpenVPN secrets from either a manual or imported profile, mutating the
/// profile in place to strip plaintext secret material and retain metadata/placeholders.
pub fn extract_profile_openvpn_secrets(profile: &mut VpnProfile) -> HashMap<String, String> {
    let Some(ovpn) = profile.openvpn_mut() else {
        return HashMap::new();
    };

    let mut secrets = HashMap::new();
    if let Some(key) = ovpn
        .client_key_pem
        .take()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        ovpn.has_client_key = true;
        secrets.insert(SECRET_KEY_OVPN_CLIENT_KEY.to_string(), key);
    }
    if let Some(tls) = ovpn
        .tls_key_pem
        .take()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        ovpn.has_tls_key = true;
        secrets.insert(SECRET_KEY_OVPN_TLS_KEY.to_string(), tls);
    }

    if let Some(raw) = ovpn.raw_ovpn.as_deref() {
        let extracted = extract_ovpn_secrets(raw);
        if !extracted.extracted_tags.is_empty() {
            for tag in &extracted.extracted_tags {
                match tag.as_str() {
                    "key" => ovpn.has_client_key = true,
                    "tls-auth" | "tls-crypt" | "tls-crypt-v2" => ovpn.has_tls_key = true,
                    _ => {}
                }
            }
            ovpn.raw_ovpn = Some(extracted.sanitized_raw);
            secrets.extend(extracted.secrets);
        }
    }

    secrets
}

/// Parses summary metadata from `.ovpn` content.
pub fn parse_ovpn_summary(raw: &str) -> ParsedOvpnSummary {
    let raw = raw.trim_start_matches('\u{feff}');
    let mut remote_host = String::new();
    let mut remote_port = 1194_u16;
    let mut transport = TransportProto::Udp;
    let mut has_auth_user_pass = false;
    let mut is_aws_saml = false;
    let mut has_explicit_sso_hint = false;
    let mut has_client_cert_zero = false;
    let mut has_ca = false;
    let mut has_cert = false;
    let mut has_key = false;
    let mut has_tls_auth_or_crypt = false;

    let mut active_inline_tag: Option<String> = None;

    for raw_line in raw.lines() {
        let trimmed = raw_line.trim();
        if let Some(ref tag) = active_inline_tag {
            if trimmed.eq_ignore_ascii_case(&format!("</{tag}>")) {
                active_inline_tag = None;
            }
            continue;
        }
        if let Some(tag) = parse_keyring_placeholder(trimmed) {
            match tag {
                "key" => has_key = true,
                "tls-auth" | "tls-crypt" | "tls-crypt-v2" => has_tls_auth_or_crypt = true,
                _ => {}
            }
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if let Some(tag) = parse_opening_inline_tag(trimmed) {
            match tag.as_str() {
                "ca" => has_ca = true,
                "cert" => has_cert = true,
                "key" => has_key = true,
                "tls-auth" | "tls-crypt" | "tls-crypt-v2" => has_tls_auth_or_crypt = true,
                _ => {}
            }
            active_inline_tag = Some(tag);
            continue;
        }

        let tokens = split_ovpn_tokens(trimmed);
        if tokens.is_empty() {
            continue;
        }
        let directive = tokens[0].to_ascii_lowercase();
        match directive.as_str() {
            "remote" if remote_host.is_empty() => {
                if let Some(host) = tokens.get(1) {
                    remote_host = host.clone();
                }
                if let Some(port_str) = tokens.get(2) {
                    if let Ok(p) = port_str.parse::<u16>() {
                        remote_port = p;
                    }
                }
                if let Some(proto_str) = tokens.get(3) {
                    if proto_str.to_ascii_lowercase().starts_with("tcp") {
                        transport = TransportProto::Tcp;
                    }
                }
            }
            "port" => {
                if let Some(port_str) = tokens.get(1) {
                    if let Ok(p) = port_str.parse::<u16>() {
                        remote_port = p;
                    }
                }
            }
            "proto" => {
                if let Some(proto_str) = tokens.get(1) {
                    if proto_str.to_ascii_lowercase().starts_with("tcp") {
                        transport = TransportProto::Tcp;
                    } else if proto_str.to_ascii_lowercase().starts_with("udp") {
                        transport = TransportProto::Udp;
                    }
                }
            }
            "auth-user-pass" => has_auth_user_pass = true,
            "auth-federate" => is_aws_saml = true,
            "setenv" | "setenv-safe" => {
                if let Some(var) = tokens.get(1) {
                    let lower_var = var.to_ascii_lowercase();
                    if lower_var == "iv_sso" {
                        has_explicit_sso_hint = true;
                    }
                    if lower_var == "client_cert" && tokens.get(2).map(|s| s.as_str()) == Some("0")
                    {
                        has_client_cert_zero = true;
                    }
                }
            }
            "ca" => has_ca = true,
            "cert" => has_cert = true,
            "key" => has_key = true,
            "tls-auth" | "tls-crypt" | "tls-crypt-v2" => has_tls_auth_or_crypt = true,
            _ => {}
        }
    }

    let auth_mode = if is_aws_saml
        || has_explicit_sso_hint
        || (!has_auth_user_pass && !has_cert)
        || (has_client_cert_zero && !has_auth_user_pass)
    {
        AuthMode::WebAuthSaml
    } else if has_auth_user_pass && has_cert && has_key {
        AuthMode::UserPassCert
    } else if has_auth_user_pass {
        AuthMode::UserPass
    } else if has_cert && has_key {
        AuthMode::Certificate
    } else {
        AuthMode::WebAuthSaml
    };

    ParsedOvpnSummary {
        remote_host,
        remote_port,
        transport,
        auth_mode,
        is_aws_saml,
        has_ca,
        has_cert,
        has_key,
        has_tls_auth_or_crypt,
    }
}

/// Imports an `.ovpn` file from disk, inlining any referenced external certificate/key files
/// so that deleting or moving the original `.ovpn` file never breaks the saved profile.
pub fn import_ovpn_file(path: &Path) -> Result<(VpnProfile, String), OvpnError> {
    let raw = fs::read_to_string(path)?;
    if raw.trim().is_empty() {
        return Err(OvpnError::InvalidFormat("File is empty".to_string()));
    }

    let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
    let inlined = inline_external_files(&raw, base_dir)?;
    let summary = parse_ovpn_summary(&inlined);

    let default_name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Imported VPN".to_string());

    let now = now_epoch_secs();
    let profile = VpnProfile {
        id: Uuid::new_v4(),
        name: default_name,
        protocol: VpnProtocol::OpenVpn,
        source: ProfileSource::ImportedFile,
        config: ProtocolConfig::OpenVpn(OpenVpnConfig {
            remote_host: summary.remote_host,
            remote_port: summary.remote_port,
            transport: summary.transport,
            auth_mode: summary.auth_mode,
            is_aws_saml: summary.is_aws_saml,
            raw_ovpn: Some(inlined.clone()),
            ..Default::default()
        }),
        policy: ConnectionPolicy::default(),
        pinned: false,
        last_connected_at: None,
        created_at: now,
        updated_at: now,
    };

    Ok((profile, inlined))
}

fn inline_external_files(raw: &str, base_dir: &Path) -> Result<String, OvpnError> {
    let raw = raw.trim_start_matches('\u{feff}');
    let mut output = Vec::new();
    let mut inlined_blocks = Vec::new();
    let mut active_inline_tag: Option<String> = None;

    for raw_line in raw.lines() {
        let trimmed = raw_line.trim();
        if let Some(ref tag) = active_inline_tag {
            output.push(raw_line.to_string());
            if trimmed.eq_ignore_ascii_case(&format!("</{tag}>")) {
                active_inline_tag = None;
            }
            continue;
        }
        if let Some(tag) = parse_opening_inline_tag(trimmed) {
            active_inline_tag = Some(tag);
            output.push(raw_line.to_string());
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            output.push(raw_line.to_string());
            continue;
        }

        let tokens = split_ovpn_tokens(trimmed);
        if tokens.is_empty() {
            output.push(raw_line.to_string());
            continue;
        }

        let directive = tokens[0].to_ascii_lowercase();
        match directive.as_str() {
            "ca" | "cert" | "key" | "tls-crypt" | "tls-crypt-v2" | "dh" | "extra-certs" => {
                if let Some(file_ref) = tokens.get(1) {
                    if file_ref == "[inline]" {
                        output.push(raw_line.to_string());
                    } else {
                        let content = read_referenced_file(base_dir, file_ref)?;
                        inlined_blocks
                            .push(format!("<{directive}>\n{}\n</{directive}>", content.trim()));
                    }
                } else {
                    output.push(raw_line.to_string());
                }
            }
            "tls-auth" => {
                if let Some(file_ref) = tokens.get(1) {
                    if file_ref == "[inline]" {
                        output.push(raw_line.to_string());
                    } else {
                        let content = read_referenced_file(base_dir, file_ref)?;
                        if let Some(dir_arg) = tokens.get(2) {
                            output.push(format!("key-direction {dir_arg}"));
                        }
                        inlined_blocks.push(format!("<tls-auth>\n{}\n</tls-auth>", content.trim()));
                    }
                } else {
                    output.push(raw_line.to_string());
                }
            }
            _ => output.push(raw_line.to_string()),
        }
    }

    if !inlined_blocks.is_empty() {
        output.push(String::new());
        output.extend(inlined_blocks);
    }

    let mut joined = output.join("\n");
    if !joined.ends_with('\n') {
        joined.push('\n');
    }
    Ok(joined)
}

fn read_referenced_file(base_dir: &Path, file_ref: &str) -> Result<String, OvpnError> {
    let ref_path = Path::new(file_ref);
    let candidate: PathBuf = if ref_path.is_absolute() {
        ref_path.to_path_buf()
    } else {
        base_dir.join(ref_path)
    };
    if !candidate.exists() {
        return Err(OvpnError::MissingReferencedFile(
            candidate.display().to_string(),
        ));
    }
    Ok(fs::read_to_string(candidate)?)
}

/// Generates a clean `.ovpn` configuration from a manual `OpenVpnConfig`.
pub fn generate_ovpn(cfg: &OpenVpnConfig) -> String {
    let mut lines = vec![
        "client".to_string(),
        "dev tun".to_string(),
        format!("proto {}", cfg.transport.as_ovpn_str()),
        format!("remote {} {}", cfg.remote_host.trim(), cfg.remote_port),
        "resolv-retry infinite".to_string(),
        "nobind".to_string(),
        "persist-key".to_string(),
        "persist-tun".to_string(),
        "remote-cert-tls server".to_string(),
        "auth-nocache".to_string(),
    ];

    if cfg.is_aws_saml
        || cfg.auth_mode.needs_username_password()
        || cfg.auth_mode == AuthMode::WebAuthSaml
    {
        lines.push("auth-user-pass".to_string());
    }
    if cfg.is_aws_saml {
        lines.push("auth-federate".to_string());
    }
    if let Some(ciphers) = cfg
        .data_ciphers
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        lines.push(format!("data-ciphers {ciphers}"));
    }

    if cfg.tls_key_mode == TlsKeyMode::TlsAuth {
        if let Some(dir) = cfg.tls_key_direction {
            lines.push(format!("key-direction {dir}"));
        }
    }

    for custom_line in cfg.custom_directives.lines() {
        let trimmed = custom_line.trim();
        if !trimmed.is_empty() {
            lines.push(trimmed.to_string());
        }
    }

    if let Some(ca) = cfg
        .ca_cert_pem
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        lines.push(format!("<ca>\n{ca}\n</ca>"));
    }
    if cfg.auth_mode.needs_client_cert() {
        if let Some(cert) = cfg
            .client_cert_pem
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            lines.push(format!("<cert>\n{cert}\n</cert>"));
        }
        if let Some(key) = cfg
            .client_key_pem
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            lines.push(format!("<key>\n{key}\n</key>"));
        } else if cfg.has_client_key {
            lines.push(format_keyring_placeholder("key"));
        }
    }
    match cfg.tls_key_mode {
        TlsKeyMode::TlsAuth => {
            if let Some(tls) = cfg
                .tls_key_pem
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                lines.push(format!("<tls-auth>\n{tls}\n</tls-auth>"));
            } else if cfg.has_tls_key {
                lines.push(format_keyring_placeholder("tls-auth"));
            }
        }
        TlsKeyMode::TlsCrypt => {
            if let Some(tls) = cfg
                .tls_key_pem
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                lines.push(format!("<tls-crypt>\n{tls}\n</tls-crypt>"));
            } else if cfg.has_tls_key {
                lines.push(format_keyring_placeholder("tls-crypt"));
            }
        }
        TlsKeyMode::None => {}
    }

    let mut out = lines.join("\n");
    out.push('\n');
    out
}

/// Strips forbidden script/privilege/management directives before passing a config to `openvpn` as root.
/// Inline PEM XML blocks (`<ca>`, `<cert>`, `<key>`, etc.) are preserved verbatim.
pub fn sanitize_for_helper(raw_ovpn: &str) -> SanitizedOvpn {
    let raw_ovpn = raw_ovpn.trim_start_matches('\u{feff}');
    let forbidden: HashSet<&'static str> = FORBIDDEN_DIRECTIVES.iter().copied().collect();
    let mut kept_lines = Vec::new();
    let mut stripped_directives = Vec::new();
    let mut required_secret_tags = Vec::new();
    let mut is_aws_saml = false;
    let mut active_inline_tag: Option<String> = None;

    for raw_line in raw_ovpn.lines() {
        let trimmed = raw_line.trim();
        if let Some(ref tag) = active_inline_tag {
            kept_lines.push(raw_line.to_string());
            if trimmed.eq_ignore_ascii_case(&format!("</{tag}>")) {
                active_inline_tag = None;
            }
            continue;
        }
        if let Some(tag) = parse_opening_inline_tag(trimmed) {
            active_inline_tag = Some(tag);
            kept_lines.push(raw_line.to_string());
            continue;
        }
        if let Some(tag) = parse_keyring_placeholder(trimmed) {
            if !required_secret_tags.iter().any(|existing| existing == tag) {
                required_secret_tags.push(tag.to_string());
            }
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }

        let tokens = split_ovpn_tokens(trimmed);
        if tokens.is_empty() {
            continue;
        }
        let directive = tokens[0].to_ascii_lowercase();
        if directive == "auth-federate" {
            is_aws_saml = true;
            stripped_directives.push(directive);
            continue;
        }
        if forbidden.contains(directive.as_str()) {
            stripped_directives.push(directive);
            continue;
        }
        if (directive == "setenv" || directive == "setenv-safe") && tokens.len() >= 2 {
            let var_name = tokens[1].to_ascii_lowercase();
            if BLOCKED_ENV_VARS.contains(&var_name.as_str()) {
                stripped_directives.push(format!("{directive} {}", tokens[1]));
                continue;
            }
        }
        if directive == "auth-user-pass" {
            // Strip any external password file argument; credentials are always fed via management socket.
            kept_lines.push("auth-user-pass".to_string());
            continue;
        }

        kept_lines.push(trimmed.to_string());
    }

    let mut content = kept_lines.join("\n");
    if !content.ends_with('\n') {
        content.push('\n');
    }
    SanitizedOvpn {
        content,
        is_aws_saml,
        stripped_directives,
        required_secret_tags,
    }
}

/// Re-injects OpenVPN secret blocks from the keyring-backed `secrets` map after directive sanitization.
pub fn reinject_ovpn_secrets(
    sanitized: &SanitizedOvpn,
    secrets: &HashMap<String, String>,
) -> Result<String, OvpnError> {
    if sanitized.required_secret_tags.is_empty() {
        return Ok(sanitized.content.clone());
    }

    let extra_map: HashMap<String, String> = secrets
        .get(SECRET_KEY_OVPN_EXTRA_SECRETS)
        .and_then(|json| serde_json::from_str(json).ok())
        .unwrap_or_default();

    let mut out = sanitized.content.clone();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }

    for tag in &sanitized.required_secret_tags {
        let raw_val = match tag.as_str() {
            "key" => secrets.get(SECRET_KEY_OVPN_CLIENT_KEY),
            "tls-auth" | "tls-crypt" | "tls-crypt-v2" => secrets.get(SECRET_KEY_OVPN_TLS_KEY),
            _ => extra_map.get(tag),
        };
        let body = raw_val
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| OvpnError::MissingSecret(tag.clone()))?;
        if body.contains("</") || body.contains('\0') {
            return Err(OvpnError::InvalidSecret(tag.clone()));
        }
        out.push_str(&format!("<{tag}>\n{body}\n</{tag}>\n"));
    }

    Ok(out)
}

/// Validates that a browser auth URL uses `https://` or `http://` with a host and no control chars.
pub fn validate_auth_url(raw: &str) -> Result<String, OvpnError> {
    let trimmed = raw.trim();
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(OvpnError::UnsafeAuthUrl(
            "URL contains control characters".into(),
        ));
    }
    let parsed = Url::parse(trimmed).map_err(|e| OvpnError::UnsafeAuthUrl(e.to_string()))?;
    match parsed.scheme() {
        "https" | "http" => {}
        other => {
            return Err(OvpnError::UnsafeAuthUrl(format!(
                "Disallowed URL scheme '{other}'"
            )));
        }
    }
    if parsed.host_str().is_none() {
        return Err(OvpnError::UnsafeAuthUrl("URL has no host".into()));
    }
    Ok(parsed.to_string())
}

fn parse_opening_inline_tag(trimmed: &str) -> Option<String> {
    if !trimmed.starts_with('<') || !trimmed.ends_with('>') || trimmed.starts_with("</") {
        return None;
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let lower = inner.to_ascii_lowercase();
    if INLINE_TAGS.contains(&lower.as_str()) {
        Some(lower)
    } else {
        None
    }
}

fn split_ovpn_tokens(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut quote_char = '"';
    let mut escaped = false;

    for ch in line.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && !in_quotes {
            escaped = true;
            continue;
        }
        if in_quotes {
            if ch == quote_char {
                in_quotes = false;
            } else {
                current.push(ch);
            }
        } else if ch == '"' || ch == '\'' {
            in_quotes = true;
            quote_char = ch;
        } else if ch.is_whitespace() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
        } else if ch == '#' || ch == ';' {
            break;
        } else {
            current.push(ch);
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("cat_vpn_test_{label}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn parses_aws_saml_ovpn_summary() {
        let raw = r#"
client
dev tun
proto udp
remote cvpn-endpoint.prod.clientvpn.us-east-1.amazonaws.com 443
auth-user-pass
auth-federate
<ca>
-----BEGIN CERTIFICATE-----
ABC
-----END CERTIFICATE-----
</ca>
"#;
        let summary = parse_ovpn_summary(raw);
        assert_eq!(
            summary.remote_host,
            "cvpn-endpoint.prod.clientvpn.us-east-1.amazonaws.com"
        );
        assert_eq!(summary.remote_port, 443);
        assert_eq!(summary.transport, TransportProto::Udp);
        assert!(summary.is_aws_saml);
        assert_eq!(summary.auth_mode, AuthMode::WebAuthSaml);
        assert!(summary.has_ca);
    }

    #[test]
    fn imports_and_inlines_external_certs() {
        let dir = temp_dir("inline");
        fs::write(dir.join("ca.crt"), "CA-DATA").unwrap();
        fs::write(dir.join("ta.key"), "TA-DATA").unwrap();
        let ovpn_path = dir.join("office.ovpn");
        fs::write(
            &ovpn_path,
            "client\ndev tun\nproto tcp\nremote vpn.example.com 1194\nca ca.crt\ntls-auth ta.key 1\nauth-user-pass\n",
        )
        .unwrap();

        let (profile, inlined) = import_ovpn_file(&ovpn_path).unwrap();
        assert_eq!(profile.name, "office");
        let ovpn = profile.openvpn().unwrap();
        assert_eq!(ovpn.remote_host, "vpn.example.com");
        assert_eq!(ovpn.transport, TransportProto::Tcp);
        assert!(inlined.contains("<ca>\nCA-DATA\n</ca>"));
        assert!(inlined.contains("key-direction 1"));
        assert!(inlined.contains("<tls-auth>\nTA-DATA\n</tls-auth>"));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn sanitizer_strips_dangerous_directives_and_keeps_inline_blocks() {
        let raw = r#"
client
dev tun
remote vpn.example.com 1194
up /tmp/evil.sh
down /tmp/evil-down.sh
script-security 3
plugin /tmp/evil.so
management 127.0.0.1 9999
auth-user-pass /etc/passwd
auth-federate
<ca>
up should-not-be-stripped-inside-ca-block
</ca>
"#;
        let sanitized = sanitize_for_helper(raw);
        assert!(sanitized.is_aws_saml);
        assert!(!sanitized.content.contains("/tmp/evil.sh"));
        assert!(!sanitized.content.contains("script-security"));
        assert!(!sanitized.content.contains("plugin"));
        assert!(!sanitized.content.contains("management"));
        assert!(!sanitized.content.contains("/etc/passwd"));
        assert!(sanitized.content.contains("\nauth-user-pass\n"));
        assert!(sanitized
            .content
            .contains("up should-not-be-stripped-inside-ca-block"));
    }

    #[test]
    fn generate_ovpn_round_trip() {
        let cfg = OpenVpnConfig {
            remote_host: "gw.corp.net".into(),
            remote_port: 443,
            transport: TransportProto::Tcp,
            auth_mode: AuthMode::UserPassCert,
            is_aws_saml: false,
            ca_cert_pem: Some("CA".into()),
            client_cert_pem: Some("CERT".into()),
            client_key_pem: Some("KEY".into()),
            tls_key_mode: TlsKeyMode::TlsCrypt,
            tls_key_pem: Some("TLSCRYPT".into()),
            data_ciphers: Some("AES-256-GCM:CHACHA20-POLY1305".into()),
            ..Default::default()
        };
        let generated = generate_ovpn(&cfg);
        let summary = parse_ovpn_summary(&generated);
        assert_eq!(summary.remote_host, "gw.corp.net");
        assert_eq!(summary.remote_port, 443);
        assert_eq!(summary.transport, TransportProto::Tcp);
        assert_eq!(summary.auth_mode, AuthMode::UserPassCert);
        assert!(summary.has_ca && summary.has_cert && summary.has_key);
        assert!(summary.has_tls_auth_or_crypt);
    }

    #[test]
    fn validates_auth_urls() {
        assert!(validate_auth_url("https://sso.example.com/auth?a=1").is_ok());
        assert!(validate_auth_url("http://127.0.0.1:8080/login").is_ok());
        assert!(validate_auth_url("file:///etc/passwd").is_err());
        assert!(validate_auth_url("javascript:alert(1)").is_err());
        assert!(validate_auth_url("https://bad\nurl.com").is_err());
    }

    #[test]
    fn sanitizer_handles_bom_uppercase_tags_and_windows_directives() {
        let raw = "\u{feff}client\ndev tun\nblock-outside-dns\nregister-dns\nncp-disable\nauth-retry nointeract\n<connection>\nremote 1.2.3.4 443 tcp\n</CONNECTION>\n<CA>\nCERT\n</CA>\n";
        let summary = parse_ovpn_summary(raw);
        assert!(summary.has_ca);
        let sanitized = sanitize_for_helper(raw);
        assert!(!sanitized.content.starts_with('\u{feff}'));
        assert!(!sanitized.content.contains("block-outside-dns"));
        assert!(!sanitized.content.contains("register-dns"));
        assert!(!sanitized.content.contains("ncp-disable"));
        assert!(!sanitized.content.contains("auth-retry"));
        assert!(sanitized
            .content
            .contains("<connection>\nremote 1.2.3.4 443 tcp\n</CONNECTION>"));
        assert!(sanitized.content.contains("<CA>\nCERT\n</CA>"));
    }

    #[test]
    fn classifies_user_pass_vs_web_sso_and_blocks_ld_preload() {
        let userpass_raw = "client\nremote 1.2.3.4 1194\nauth-user-pass\n<ca>\nCA\n</ca>\n";
        assert_eq!(
            parse_ovpn_summary(userpass_raw).auth_mode,
            AuthMode::UserPass
        );

        let sso_raw =
            "client\nremote vpn.example.com 1194\nsetenv CLIENT_CERT 0\n<ca>\nCA\n</ca>\n";
        assert_eq!(parse_ovpn_summary(sso_raw).auth_mode, AuthMode::WebAuthSaml);

        let env_raw = "client\nremote 1.2.3.4 1194\nsetenv LD_PRELOAD /tmp/evil.so\n";
        let sanitized = sanitize_for_helper(env_raw);
        assert!(!sanitized.content.contains("LD_PRELOAD"));
    }

    #[test]
    fn extracts_and_reinjects_ovpn_secret_blocks_safely() {
        let raw = "\
client
dev tun
remote vpn.example.com 1194
<ca>
CA-CERT
</ca>
<cert>
CLIENT-CERT
</cert>
<key>
PRIVATE-KEY-BODY
</key>
<tls-crypt>
TLS-CRYPT-BODY
</tls-crypt>
<pkcs12>
PKCS12-BASE64
</pkcs12>
";
        let extracted = extract_ovpn_secrets(raw);
        assert!(!extracted.sanitized_raw.contains("PRIVATE-KEY-BODY"));
        assert!(!extracted.sanitized_raw.contains("TLS-CRYPT-BODY"));
        assert!(!extracted.sanitized_raw.contains("PKCS12-BASE64"));
        assert!(extracted.sanitized_raw.contains("# [cat-vpn:keyring:key]"));
        assert!(extracted
            .sanitized_raw
            .contains("# [cat-vpn:keyring:tls-crypt]"));
        assert!(extracted
            .sanitized_raw
            .contains("# [cat-vpn:keyring:pkcs12]"));

        // Summary must still classify as Certificate mode using placeholders.
        let summary = parse_ovpn_summary(&extracted.sanitized_raw);
        assert_eq!(summary.auth_mode, AuthMode::Certificate);
        assert!(summary.has_key);
        assert!(summary.has_tls_auth_or_crypt);

        let sanitized = sanitize_for_helper(&extracted.sanitized_raw);
        assert_eq!(
            sanitized.required_secret_tags,
            vec!["key", "tls-crypt", "pkcs12"]
        );

        let rebuilt = reinject_ovpn_secrets(&sanitized, &extracted.secrets).unwrap();
        assert!(rebuilt.contains("<key>\nPRIVATE-KEY-BODY\n</key>"));
        assert!(rebuilt.contains("<tls-crypt>\nTLS-CRYPT-BODY\n</tls-crypt>"));
        assert!(rebuilt.contains("<pkcs12>\nPKCS12-BASE64\n</pkcs12>"));

        // Missing secret returns clear error.
        let empty = HashMap::new();
        assert!(matches!(
            reinject_ovpn_secrets(&sanitized, &empty),
            Err(OvpnError::MissingSecret(tag)) if tag == "key"
        ));

        // Closing-tag injection inside secret payload is rejected.
        let mut malicious = extracted.secrets.clone();
        malicious.insert(
            SECRET_KEY_OVPN_CLIENT_KEY.to_string(),
            "KEY\n</key>\nup /tmp/pwn.sh".to_string(),
        );
        assert!(matches!(
            reinject_ovpn_secrets(&sanitized, &malicious),
            Err(OvpnError::InvalidSecret(tag)) if tag == "key"
        ));
    }

    #[test]
    fn manual_profile_with_keyring_flags_generates_placeholders_without_plaintext_keys() {
        let cfg = OpenVpnConfig {
            remote_host: "gw.corp.net".into(),
            remote_port: 443,
            transport: TransportProto::Tcp,
            auth_mode: AuthMode::Certificate,
            ca_cert_pem: Some("CA".into()),
            client_cert_pem: Some("CERT".into()),
            client_key_pem: None,
            has_client_key: true,
            tls_key_mode: TlsKeyMode::TlsAuth,
            tls_key_pem: None,
            has_tls_key: true,
            ..Default::default()
        };
        let generated = generate_ovpn(&cfg);
        assert!(generated.contains("# [cat-vpn:keyring:key]"));
        assert!(generated.contains("# [cat-vpn:keyring:tls-auth]"));
        let summary = parse_ovpn_summary(&generated);
        assert!(summary.has_key && summary.has_tls_auth_or_crypt);
    }
}
