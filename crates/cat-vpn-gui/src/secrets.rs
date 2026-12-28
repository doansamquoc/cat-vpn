use cat_vpn_core::{
    VpnProtocol, SECRET_KEY_IKEV2_CLIENT_KEY, SECRET_KEY_IKEV2_KEY_PASSPHRASE,
    SECRET_KEY_IKEV2_PASSWORD, SECRET_KEY_IKEV2_PSK, SECRET_KEY_OVPN_CLIENT_KEY,
    SECRET_KEY_OVPN_EXTRA_SECRETS, SECRET_KEY_OVPN_KEY_PASSPHRASE, SECRET_KEY_OVPN_PASSWORD,
    SECRET_KEY_OVPN_TLS_KEY, SECRET_KEY_WG_PRESHARED, SECRET_KEY_WG_PRIVATE,
};
use std::collections::HashMap;
use std::fmt;
use tracing::warn;
use uuid::Uuid;
use zeroize::Zeroize;

const ATTR_APP: &str = "app";
const ATTR_APP_VAL: &str = "cat-vpn";
const ATTR_PROFILE: &str = "profile_id";
const ATTR_KIND: &str = "kind";

pub const KIND_PASSWORD: &str = SECRET_KEY_OVPN_PASSWORD;
pub const KIND_KEY_PASSPHRASE: &str = SECRET_KEY_OVPN_KEY_PASSPHRASE;
pub const KIND_OVPN_CLIENT_KEY: &str = SECRET_KEY_OVPN_CLIENT_KEY;
pub const KIND_OVPN_TLS_KEY: &str = SECRET_KEY_OVPN_TLS_KEY;
pub const KIND_OVPN_EXTRA_SECRETS: &str = SECRET_KEY_OVPN_EXTRA_SECRETS;
pub const KIND_WG_PRIVATE_KEY: &str = SECRET_KEY_WG_PRIVATE;
pub const KIND_WG_PRESHARED_KEY: &str = SECRET_KEY_WG_PRESHARED;
pub const KIND_IKEV2_PASSWORD: &str = SECRET_KEY_IKEV2_PASSWORD;
pub const KIND_IKEV2_PSK: &str = SECRET_KEY_IKEV2_PSK;
pub const KIND_IKEV2_CLIENT_KEY: &str = SECRET_KEY_IKEV2_CLIENT_KEY;
pub const KIND_IKEV2_KEY_PASSPHRASE: &str = SECRET_KEY_IKEV2_KEY_PASSPHRASE;

const ALL_SECRET_KINDS: &[&str] = &[
    KIND_PASSWORD,
    KIND_KEY_PASSPHRASE,
    KIND_OVPN_CLIENT_KEY,
    KIND_OVPN_TLS_KEY,
    KIND_OVPN_EXTRA_SECRETS,
    KIND_WG_PRIVATE_KEY,
    KIND_WG_PRESHARED_KEY,
    KIND_IKEV2_PASSWORD,
    KIND_IKEV2_PSK,
    KIND_IKEV2_CLIENT_KEY,
    KIND_IKEV2_KEY_PASSPHRASE,
];

#[derive(Debug, Clone)]
pub enum SecretError {
    Unavailable(String),
    OperationFailed(String),
    InvalidUtf8,
}

impl fmt::Display for SecretError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(msg) => write!(f, "Secret Service unavailable ({msg})"),
            Self::OperationFailed(msg) => write!(f, "{msg}"),
            Self::InvalidUtf8 => write!(f, "stored secret is not valid UTF-8"),
        }
    }
}

impl std::error::Error for SecretError {}

async fn open_keyring() -> Result<oo7::Keyring, SecretError> {
    oo7::Keyring::new().await.map_err(|e| {
        warn!("Secret Service keyring unavailable: {e}");
        SecretError::Unavailable(e.to_string())
    })
}

async fn store_secret_in(
    keyring: &oo7::Keyring,
    profile_id: Uuid,
    kind: &str,
    label: &str,
    secret: &str,
) -> Result<(), SecretError> {
    if secret.is_empty() {
        return delete_secret_in(keyring, profile_id, kind).await;
    }
    let pid = profile_id.to_string();
    let attrs = HashMap::from([
        (ATTR_APP, ATTR_APP_VAL),
        (ATTR_PROFILE, pid.as_str()),
        (ATTR_KIND, kind),
    ]);
    keyring
        .create_item(label, &attrs, secret, true)
        .await
        .map_err(|e| {
            warn!("Failed to store secret ({kind}) in keyring: {e}");
            SecretError::OperationFailed(e.to_string())
        })
}

async fn load_secret_in(
    keyring: &oo7::Keyring,
    profile_id: Uuid,
    kind: &str,
) -> Result<Option<String>, SecretError> {
    let pid = profile_id.to_string();
    let attrs = HashMap::from([
        (ATTR_APP, ATTR_APP_VAL),
        (ATTR_PROFILE, pid.as_str()),
        (ATTR_KIND, kind),
    ]);
    let items = keyring.search_items(&attrs).await.map_err(|e| {
        warn!("Failed to search keyring ({kind}): {e}");
        SecretError::OperationFailed(e.to_string())
    })?;
    let Some(item) = items.into_iter().next() else {
        return Ok(None);
    };
    let secret = item.secret().await.map_err(|e| {
        warn!("Failed to read secret ({kind}) from keyring: {e}");
        SecretError::OperationFailed(e.to_string())
    })?;
    let text = std::str::from_utf8(secret.as_ref()).map_err(|_| SecretError::InvalidUtf8)?;
    Ok(Some(text.to_string()))
}

async fn delete_secret_in(
    keyring: &oo7::Keyring,
    profile_id: Uuid,
    kind: &str,
) -> Result<(), SecretError> {
    let pid = profile_id.to_string();
    let attrs = HashMap::from([
        (ATTR_APP, ATTR_APP_VAL),
        (ATTR_PROFILE, pid.as_str()),
        (ATTR_KIND, kind),
    ]);
    keyring.delete(&attrs).await.map_err(|e| {
        warn!("Failed to delete secret ({kind}) from keyring: {e}");
        SecretError::OperationFailed(e.to_string())
    })
}

pub async fn store_secret(
    profile_id: Uuid,
    kind: &str,
    label: &str,
    secret: &str,
) -> Result<(), SecretError> {
    let keyring = open_keyring().await?;
    store_secret_in(&keyring, profile_id, kind, label, secret).await
}

pub async fn load_secret(profile_id: Uuid, kind: &str) -> Result<Option<String>, SecretError> {
    let keyring = open_keyring().await?;
    load_secret_in(&keyring, profile_id, kind).await
}

fn secret_kinds_for_protocol(protocol: VpnProtocol) -> &'static [&'static str] {
    match protocol {
        VpnProtocol::OpenVpn => &[
            KIND_PASSWORD,
            KIND_KEY_PASSPHRASE,
            KIND_OVPN_CLIENT_KEY,
            KIND_OVPN_TLS_KEY,
            KIND_OVPN_EXTRA_SECRETS,
        ],
        VpnProtocol::WireGuard => &[KIND_WG_PRIVATE_KEY, KIND_WG_PRESHARED_KEY],
        VpnProtocol::IkeV2 => &[
            KIND_IKEV2_PASSWORD,
            KIND_IKEV2_PSK,
            KIND_IKEV2_CLIENT_KEY,
            KIND_IKEV2_KEY_PASSPHRASE,
        ],
    }
}

pub async fn load_profile_secrets(
    profile_id: Uuid,
    protocol: VpnProtocol,
) -> Result<HashMap<String, String>, SecretError> {
    let keyring = open_keyring().await?;
    let mut map = HashMap::new();
    for &kind in secret_kinds_for_protocol(protocol) {
        if let Some(val) = load_secret_in(&keyring, profile_id, kind).await? {
            if !val.is_empty() {
                map.insert(kind.to_string(), val);
            }
        }
    }
    Ok(map)
}

pub async fn store_profile_secrets(
    profile_id: Uuid,
    profile_name: &str,
    secrets: &HashMap<String, Option<String>>,
) -> Result<(), SecretError> {
    if secrets.is_empty() {
        return Ok(());
    }
    let keyring = open_keyring().await?;
    for (kind, value) in secrets {
        match value {
            Some(secret) if !secret.is_empty() => {
                let label = format!("Cat VPN ({kind}): {profile_name}");
                store_secret_in(&keyring, profile_id, kind, &label, secret).await?;
            }
            _ => delete_secret_in(&keyring, profile_id, kind).await?,
        }
    }
    Ok(())
}

pub async fn copy_profile_secrets(
    src_profile_id: Uuid,
    dst_profile_id: Uuid,
    dst_profile_name: &str,
    protocol: VpnProtocol,
) -> Result<(), SecretError> {
    let mut existing = load_profile_secrets(src_profile_id, protocol).await?;
    if existing.is_empty() {
        return Ok(());
    }
    let keyring = open_keyring().await?;
    let mut res = Ok(());
    for (kind, secret) in &existing {
        let label = format!("Cat VPN ({kind}): {dst_profile_name}");
        if let Err(err) = store_secret_in(&keyring, dst_profile_id, kind, &label, secret).await {
            res = Err(err);
            break;
        }
    }
    for val in existing.values_mut() {
        val.zeroize();
    }
    res
}

pub async fn delete_all_profile_secrets(profile_id: Uuid) -> Result<(), SecretError> {
    let keyring = open_keyring().await?;
    let mut first_err: Option<SecretError> = None;
    for &kind in ALL_SECRET_KINDS {
        if let Err(err) = delete_secret_in(&keyring, profile_id, kind).await {
            if first_err.is_none() {
                first_err = Some(err);
            }
        }
    }
    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}
