use std::collections::HashMap;
use tracing::warn;
use uuid::Uuid;

const ATTR_APP: &str = "app";
const ATTR_APP_VAL: &str = "cat-vpn";
const ATTR_PROFILE: &str = "profile_id";
const ATTR_KIND: &str = "kind";

pub const KIND_PASSWORD: &str = "password";
pub const KIND_KEY_PASSPHRASE: &str = "key_passphrase";

pub async fn store_secret(profile_id: Uuid, kind: &str, label: &str, secret: &str) {
    if secret.is_empty() {
        delete_secret(profile_id, kind).await;
        return;
    }
    let Ok(keyring) = oo7::Keyring::new().await else {
        warn!("Secret Service keyring unavailable; skipping password save");
        return;
    };
    let pid = profile_id.to_string();
    let attrs = HashMap::from([
        (ATTR_APP, ATTR_APP_VAL),
        (ATTR_PROFILE, pid.as_str()),
        (ATTR_KIND, kind),
    ]);
    if let Err(e) = keyring.create_item(label, &attrs, secret, true).await {
        warn!("Failed to store secret in keyring: {e}");
    }
}

pub async fn load_secret(profile_id: Uuid, kind: &str) -> Option<String> {
    let keyring = match oo7::Keyring::new().await {
        Ok(k) => k,
        Err(e) => {
            warn!("Secret Service keyring unavailable: {e}");
            return None;
        }
    };
    let pid = profile_id.to_string();
    let attrs = HashMap::from([
        (ATTR_APP, ATTR_APP_VAL),
        (ATTR_PROFILE, pid.as_str()),
        (ATTR_KIND, kind),
    ]);
    match keyring.search_items(&attrs).await {
        Ok(items) => {
            if let Some(item) = items.into_iter().next() {
                if let Ok(secret) = item.secret().await {
                    if let Ok(text) = std::str::from_utf8(secret.as_ref()) {
                        return Some(text.to_string());
                    }
                }
            }
            None
        }
        Err(e) => {
            warn!("Failed to search keyring: {e}");
            None
        }
    }
}

pub async fn delete_secret(profile_id: Uuid, kind: &str) {
    let Ok(keyring) = oo7::Keyring::new().await else {
        return;
    };
    let pid = profile_id.to_string();
    let attrs = HashMap::from([
        (ATTR_APP, ATTR_APP_VAL),
        (ATTR_PROFILE, pid.as_str()),
        (ATTR_KIND, kind),
    ]);
    if let Err(e) = keyring.delete(&attrs).await {
        warn!("Failed to delete secret from keyring: {e}");
    }
}
