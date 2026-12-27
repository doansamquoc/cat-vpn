use crate::i18n::{tr, trf};
use crate::secrets::{load_secret, SecretError, KIND_WG_PRESHARED_KEY, KIND_WG_PRIVATE_KEY};
use cat_vpn_core::{generate_wg_conf, WireGuardConfig};
use gtk4::prelude::*;
use libadwaita as adw;
use libadwaita::prelude::*;
use std::cell::Cell;
use std::collections::HashMap;
use std::net::IpAddr;
use std::rc::Rc;
use uuid::Uuid;

pub struct WireGuardForm {
    groups: Vec<adw::PreferencesGroup>,
    addresses_row: adw::EntryRow,
    private_key_row: adw::PasswordEntryRow,
    dns_row: adw::EntryRow,
    mtu_row: adw::SpinRow,
    listen_port_row: adw::SpinRow,
    endpoint_row: adw::EntryRow,
    public_key_row: adw::EntryRow,
    preshared_key_row: adw::PasswordEntryRow,
    allowed_ips_row: adw::EntryRow,
    keepalive_row: adw::SpinRow,
    secrets_loaded: Rc<Cell<bool>>,
    pk_dirty: Rc<Cell<bool>>,
    psk_dirty: Rc<Cell<bool>>,
    initial_has_preshared_key: bool,
}

impl WireGuardForm {
    pub fn new(
        prefs_page: &adw::PreferencesPage,
        initial: &WireGuardConfig,
        is_edit: bool,
        profile_id: Uuid,
        rt_handle: &tokio::runtime::Handle,
        on_error: &Rc<dyn Fn(String)>,
    ) -> Self {
        let iface_group = adw::PreferencesGroup::builder()
            .title(tr("wireguard-interface"))
            .build();

        let addresses_row = adw::EntryRow::builder()
            .title(tr("wireguard-addresses"))
            .build();
        addresses_row.set_text(&initial.addresses.join(", "));

        let private_key_row = adw::PasswordEntryRow::builder()
            .title(tr("wireguard-private-key"))
            .build();

        let dns_row = adw::EntryRow::builder().title(tr("wireguard-dns")).build();
        let mut dns_items = initial.dns_servers.clone();
        dns_items.extend(initial.dns_search_domains.iter().cloned());
        dns_row.set_text(&dns_items.join(", "));

        let mtu_adj = gtk4::Adjustment::new(
            f64::from(initial.mtu.unwrap_or(0)),
            0.0,
            9000.0,
            10.0,
            100.0,
            0.0,
        );
        let mtu_row = adw::SpinRow::builder()
            .title(tr("wireguard-mtu"))
            .adjustment(&mtu_adj)
            .build();

        let listen_adj = gtk4::Adjustment::new(
            f64::from(initial.listen_port.unwrap_or(0)),
            0.0,
            65535.0,
            1.0,
            10.0,
            0.0,
        );
        let listen_port_row = adw::SpinRow::builder()
            .title(tr("wireguard-listen-port"))
            .adjustment(&listen_adj)
            .build();

        iface_group.add(&addresses_row);
        iface_group.add(&private_key_row);
        iface_group.add(&dns_row);
        iface_group.add(&mtu_row);
        iface_group.add(&listen_port_row);
        prefs_page.add(&iface_group);

        let peer_group = adw::PreferencesGroup::builder()
            .title(tr("wireguard-peer"))
            .build();

        let endpoint_row = adw::EntryRow::builder()
            .title(tr("wireguard-endpoint"))
            .build();
        endpoint_row.set_text(&initial.endpoint);

        let public_key_row = adw::EntryRow::builder()
            .title(tr("wireguard-public-key"))
            .build();
        public_key_row.set_text(&initial.peer_public_key);

        let preshared_key_row = adw::PasswordEntryRow::builder()
            .title(tr("wireguard-preshared-key"))
            .build();

        let allowed_ips_row = adw::EntryRow::builder()
            .title(tr("wireguard-allowed-ips"))
            .build();
        allowed_ips_row.set_text(&initial.allowed_ips.join(", "));

        let ka_adj = gtk4::Adjustment::new(
            f64::from(initial.persistent_keepalive.unwrap_or(0)),
            0.0,
            65535.0,
            1.0,
            5.0,
            0.0,
        );
        let keepalive_row = adw::SpinRow::builder()
            .title(tr("wireguard-keepalive"))
            .adjustment(&ka_adj)
            .build();

        peer_group.add(&endpoint_row);
        peer_group.add(&public_key_row);
        peer_group.add(&preshared_key_row);
        peer_group.add(&allowed_ips_row);
        peer_group.add(&keepalive_row);
        prefs_page.add(&peer_group);

        let secrets_loaded = Rc::new(Cell::new(!is_edit));
        let pk_dirty = Rc::new(Cell::new(!is_edit));
        let psk_dirty = Rc::new(Cell::new(!is_edit));
        let populating = Rc::new(Cell::new(false));
        {
            let dirty = Rc::clone(&pk_dirty);
            let pop = Rc::clone(&populating);
            private_key_row.connect_changed(move |_| {
                if !pop.get() {
                    dirty.set(true);
                }
            });
        }
        {
            let dirty = Rc::clone(&psk_dirty);
            let pop = Rc::clone(&populating);
            preshared_key_row.connect_changed(move |_| {
                if !pop.get() {
                    dirty.set(true);
                }
            });
        }

        if is_edit {
            let pk_row = private_key_row.clone();
            let psk_row = preshared_key_row.clone();
            let loaded_flag = Rc::clone(&secrets_loaded);
            let pk_dirty_c = Rc::clone(&pk_dirty);
            let psk_dirty_c = Rc::clone(&psk_dirty);
            let pop_flag = Rc::clone(&populating);
            let on_err = Rc::clone(on_error);
            let (tx, rx) = async_channel::bounded::<(
                Result<Option<String>, SecretError>,
                Result<Option<String>, SecretError>,
            )>(1);
            rt_handle.spawn(async move {
                let pk = load_secret(profile_id, KIND_WG_PRIVATE_KEY).await;
                let psk = load_secret(profile_id, KIND_WG_PRESHARED_KEY).await;
                let _ = tx.send((pk, psk)).await;
            });
            gtk4::glib::spawn_future_local(async move {
                if let Ok((pk_res, psk_res)) = rx.recv().await {
                    let mut load_err: Option<SecretError> = None;
                    pop_flag.set(true);
                    match pk_res {
                        Ok(Some(k)) if !pk_dirty_c.get() => pk_row.set_text(&k),
                        Ok(_) => {}
                        Err(e) => load_err = Some(e),
                    }
                    match psk_res {
                        Ok(Some(k)) if !psk_dirty_c.get() => psk_row.set_text(&k),
                        Ok(_) => {}
                        Err(e) => {
                            if load_err.is_none() {
                                load_err = Some(e);
                            }
                        }
                    }
                    pop_flag.set(false);
                    if let Some(err) = load_err {
                        on_err(trf!("keyring-load-failed", error = err.to_string()));
                    } else {
                        loaded_flag.set(true);
                    }
                }
            });
        }

        Self {
            groups: vec![iface_group, peer_group],
            addresses_row,
            private_key_row,
            dns_row,
            mtu_row,
            listen_port_row,
            endpoint_row,
            public_key_row,
            preshared_key_row,
            allowed_ips_row,
            keepalive_row,
            secrets_loaded,
            pk_dirty,
            psk_dirty,
            initial_has_preshared_key: initial.has_preshared_key,
        }
    }

    pub fn set_visible(&self, visible: bool) {
        for group in &self.groups {
            group.set_visible(visible);
        }
    }

    pub fn extract(&self) -> (WireGuardConfig, HashMap<String, Option<String>>) {
        let addresses = split_csv(&self.addresses_row.text());
        let allowed_raw = split_csv(&self.allowed_ips_row.text());
        let allowed_ips = if allowed_raw.is_empty() {
            vec!["0.0.0.0/0".into(), "::/0".into()]
        } else {
            allowed_raw
        };

        let mut dns_servers = Vec::new();
        let mut dns_search_domains = Vec::new();
        for item in split_csv(&self.dns_row.text()) {
            if item.parse::<IpAddr>().is_ok() {
                dns_servers.push(item);
            } else {
                dns_search_domains.push(item);
            }
        }

        let mtu_val = self.mtu_row.value() as u16;
        let port_val = self.listen_port_row.value() as u16;
        let ka_val = self.keepalive_row.value() as u16;
        let loaded = self.secrets_loaded.get();
        let pk_changed = loaded || self.pk_dirty.get();
        let psk_changed = loaded || self.psk_dirty.get();
        let pk = self.private_key_row.text().trim().to_string();
        let psk = self.preshared_key_row.text().trim().to_string();
        let has_preshared_key = if psk_changed {
            !psk.is_empty()
        } else {
            self.initial_has_preshared_key
        };

        let mut cfg = WireGuardConfig {
            addresses,
            dns_servers,
            dns_search_domains,
            mtu: (mtu_val > 0).then_some(mtu_val),
            listen_port: (port_val > 0).then_some(port_val),
            peer_public_key: self.public_key_row.text().trim().to_string(),
            endpoint: self.endpoint_row.text().trim().to_string(),
            allowed_ips,
            persistent_keepalive: (ka_val > 0).then_some(ka_val),
            has_preshared_key,
            raw_conf: None,
        };
        cfg.raw_conf = Some(generate_wg_conf(&cfg, None, None));

        let mut secrets = HashMap::new();
        if pk_changed {
            secrets.insert(
                KIND_WG_PRIVATE_KEY.to_string(),
                (!pk.is_empty()).then_some(pk),
            );
        }
        if psk_changed {
            secrets.insert(
                KIND_WG_PRESHARED_KEY.to_string(),
                (!psk.is_empty()).then_some(psk),
            );
        }

        (cfg, secrets)
    }
}

fn split_csv(text: &str) -> Vec<String> {
    text.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}
