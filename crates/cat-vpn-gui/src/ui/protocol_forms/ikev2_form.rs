use crate::i18n::{tr, trf};
use crate::secrets::{
    load_secret, SecretError, KIND_IKEV2_CLIENT_KEY, KIND_IKEV2_KEY_PASSPHRASE,
    KIND_IKEV2_PASSWORD, KIND_IKEV2_PSK,
};
use crate::ui::protocol_forms::openvpn_form::create_file_picker_row;
use cat_vpn_core::{IkeV2AuthMode, IkeV2Config, DEFAULT_IKEV2_PORT};
use gtk4::prelude::*;
use libadwaita as adw;
use libadwaita::prelude::*;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::net::IpAddr;
use std::rc::Rc;
use uuid::Uuid;

pub struct IkeV2Form {
    groups: Vec<adw::PreferencesGroup>,
    host_row: adw::EntryRow,
    port_row: adw::SpinRow,
    remote_id_row: adw::EntryRow,
    local_id_row: adw::EntryRow,
    auth_mode_row: adw::ComboRow,
    username_row: adw::EntryRow,
    password_row: adw::PasswordEntryRow,
    psk_row: adw::PasswordEntryRow,
    key_pass_row: adw::PasswordEntryRow,
    ca_pem: Rc<RefCell<Option<String>>>,
    client_cert_pem: Rc<RefCell<Option<String>>>,
    client_key_pem: Rc<RefCell<Option<String>>>,
    subnets_row: adw::EntryRow,
    dns_row: adw::EntryRow,
    mtu_row: adw::SpinRow,
    ike_proposals_row: adw::EntryRow,
    esp_proposals_row: adw::EntryRow,
    mobike_row: adw::SwitchRow,
    ipv6_row: adw::SwitchRow,
    secrets_loaded: Rc<Cell<bool>>,
    pw_dirty: Rc<Cell<bool>>,
    psk_dirty: Rc<Cell<bool>>,
    kp_dirty: Rc<Cell<bool>>,
    initial_has_client_key: bool,
    initial_has_psk: bool,
}

impl IkeV2Form {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        window: &gtk4::ApplicationWindow,
        prefs_page: &adw::PreferencesPage,
        initial: &IkeV2Config,
        is_edit: bool,
        profile_id: Uuid,
        rt_handle: &tokio::runtime::Handle,
        on_error: &Rc<dyn Fn(String)>,
    ) -> Self {
        let conn_group = adw::PreferencesGroup::builder()
            .title(tr("ikev2-connection"))
            .build();

        let host_row = adw::EntryRow::builder().title(tr("server-address")).build();
        host_row.set_text(&initial.remote_host);

        let port_adj = gtk4::Adjustment::new(
            f64::from(if initial.remote_port == 0 {
                DEFAULT_IKEV2_PORT
            } else {
                initial.remote_port
            }),
            1.0,
            65535.0,
            1.0,
            10.0,
            0.0,
        );
        let port_row = adw::SpinRow::builder()
            .title(tr("port"))
            .adjustment(&port_adj)
            .build();

        let remote_id_row = adw::EntryRow::builder()
            .title(tr("ikev2-remote-id"))
            .build();
        if let Some(ref rid) = initial.remote_id {
            remote_id_row.set_text(rid);
        }

        let local_id_row = adw::EntryRow::builder().title(tr("ikev2-local-id")).build();
        if let Some(ref lid) = initial.local_id {
            local_id_row.set_text(lid);
        }

        conn_group.add(&host_row);
        conn_group.add(&port_row);
        conn_group.add(&remote_id_row);
        conn_group.add(&local_id_row);
        prefs_page.add(&conn_group);

        let auth_group = adw::PreferencesGroup::builder()
            .title(tr("authentication"))
            .build();
        let auth_model = gtk4::StringList::new(&[
            &tr("ikev2-auth-eap-mschapv2"),
            &tr("ikev2-auth-psk"),
            &tr("ikev2-auth-certificate"),
            &tr("ikev2-auth-eap-tls"),
        ]);
        let auth_mode_row = adw::ComboRow::builder()
            .title(tr("auth-mode"))
            .model(&auth_model)
            .selected(initial.auth_mode.to_index())
            .build();

        let username_row = adw::EntryRow::builder().title(tr("username")).build();
        if let Some(ref u) = initial.username {
            username_row.set_text(u);
        }

        let password_row = adw::PasswordEntryRow::builder()
            .title(tr("password-keyring"))
            .build();
        let psk_row = adw::PasswordEntryRow::builder()
            .title(tr("ikev2-psk-keyring"))
            .build();
        let key_pass_row = adw::PasswordEntryRow::builder()
            .title(tr("key-passphrase-optional"))
            .build();

        let secrets_loaded = Rc::new(Cell::new(!is_edit));
        let pw_dirty = Rc::new(Cell::new(false));
        let psk_dirty = Rc::new(Cell::new(false));
        let kp_dirty = Rc::new(Cell::new(false));
        let populating = Rc::new(Cell::new(false));

        {
            let flag = Rc::clone(&pw_dirty);
            let pop = Rc::clone(&populating);
            password_row.connect_changed(move |_| {
                if !pop.get() {
                    flag.set(true);
                }
            });
        }
        {
            let flag = Rc::clone(&psk_dirty);
            let pop = Rc::clone(&populating);
            psk_row.connect_changed(move |_| {
                if !pop.get() {
                    flag.set(true);
                }
            });
        }
        {
            let flag = Rc::clone(&kp_dirty);
            let pop = Rc::clone(&populating);
            key_pass_row.connect_changed(move |_| {
                if !pop.get() {
                    flag.set(true);
                }
            });
        }

        if is_edit {
            let pw_clone = password_row.clone();
            let psk_clone = psk_row.clone();
            let kp_clone = key_pass_row.clone();
            let loaded_flag = Rc::clone(&secrets_loaded);
            let pop_flag = Rc::clone(&populating);
            let pw_d = Rc::clone(&pw_dirty);
            let psk_d = Rc::clone(&psk_dirty);
            let kp_d = Rc::clone(&kp_dirty);
            let on_err = Rc::clone(on_error);
            let (tx, rx) = async_channel::bounded::<(
                Result<Option<String>, SecretError>,
                Result<Option<String>, SecretError>,
                Result<Option<String>, SecretError>,
            )>(1);
            rt_handle.spawn(async move {
                let pw = load_secret(profile_id, KIND_IKEV2_PASSWORD).await;
                let psk = load_secret(profile_id, KIND_IKEV2_PSK).await;
                let kp = load_secret(profile_id, KIND_IKEV2_KEY_PASSPHRASE).await;
                let _ = tx.send((pw, psk, kp)).await;
            });
            gtk4::glib::spawn_future_local(async move {
                if let Ok((pw_res, psk_res, kp_res)) = rx.recv().await {
                    let mut load_err: Option<SecretError> = None;
                    pop_flag.set(true);
                    match pw_res {
                        Ok(Some(v)) if !pw_d.get() => pw_clone.set_text(&v),
                        Ok(_) => {}
                        Err(e) => load_err = Some(e),
                    }
                    match psk_res {
                        Ok(Some(v)) if !psk_d.get() => psk_clone.set_text(&v),
                        Ok(_) => {}
                        Err(e) => {
                            if load_err.is_none() {
                                load_err = Some(e);
                            }
                        }
                    }
                    match kp_res {
                        Ok(Some(v)) if !kp_d.get() => kp_clone.set_text(&v),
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

        auth_group.add(&auth_mode_row);
        auth_group.add(&username_row);
        auth_group.add(&password_row);
        auth_group.add(&psk_row);
        auth_group.add(&key_pass_row);
        prefs_page.add(&auth_group);

        let ca_pem = Rc::new(RefCell::new(initial.ca_cert_pem.clone()));
        let client_cert_pem = Rc::new(RefCell::new(initial.client_cert_pem.clone()));
        let client_key_pem: Rc<RefCell<Option<String>>> = Rc::new(RefCell::new(None));
        let initial_has_client_key = initial.has_client_key;
        let initial_has_psk = initial.has_psk;

        let certs_group = adw::PreferencesGroup::builder()
            .title(tr("ikev2-certificates"))
            .build();
        let ca_row = create_file_picker_row(
            window,
            &tr("ca-certificate"),
            ca_pem.clone(),
            false,
            on_error,
        );
        let cert_row = create_file_picker_row(
            window,
            &tr("client-certificate"),
            client_cert_pem.clone(),
            false,
            on_error,
        );
        let key_row = create_file_picker_row(
            window,
            &tr("client-private-key"),
            client_key_pem.clone(),
            initial_has_client_key,
            on_error,
        );
        certs_group.add(&ca_row);
        certs_group.add(&cert_row);
        certs_group.add(&key_row);
        prefs_page.add(&certs_group);

        let routing_group = adw::PreferencesGroup::builder()
            .title(gtk4::glib::markup_escape_text(&tr("ikev2-routing-dns")))
            .build();
        let subnets_row = adw::EntryRow::builder()
            .title(tr("ikev2-remote-subnets"))
            .build();
        subnets_row.set_text(&initial.remote_subnets.join(", "));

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

        routing_group.add(&subnets_row);
        routing_group.add(&dns_row);
        routing_group.add(&mtu_row);
        prefs_page.add(&routing_group);

        let adv_group = adw::PreferencesGroup::builder()
            .title(tr("advanced"))
            .build();
        let adv_expander = adw::ExpanderRow::builder()
            .title(gtk4::glib::markup_escape_text(&tr(
                "ikev2-advanced-options",
            )))
            .subtitle(gtk4::glib::markup_escape_text(&tr("ikev2-advanced-hint")))
            .build();

        let ike_proposals_row = adw::EntryRow::builder()
            .title(tr("ikev2-ike-proposals"))
            .build();
        if let Some(ref p) = initial.ike_proposals {
            ike_proposals_row.set_text(p);
        }

        let esp_proposals_row = adw::EntryRow::builder()
            .title(tr("ikev2-esp-proposals"))
            .build();
        if let Some(ref p) = initial.esp_proposals {
            esp_proposals_row.set_text(p);
        }

        let mobike_row = adw::SwitchRow::builder()
            .title(tr("ikev2-mobike"))
            .subtitle(tr("ikev2-mobike-hint"))
            .active(initial.mobike)
            .build();
        let ipv6_row = adw::SwitchRow::builder()
            .title(tr("ikev2-request-ipv6"))
            .subtitle(tr("ikev2-request-ipv6-hint"))
            .active(initial.request_ipv6)
            .build();

        adv_expander.add_row(&ike_proposals_row);
        adv_expander.add_row(&esp_proposals_row);
        adv_expander.add_row(&mobike_row);
        adv_expander.add_row(&ipv6_row);
        adv_group.add(&adv_expander);
        prefs_page.add(&adv_group);

        // Dynamic field visibility by IKEv2 authentication mode.
        let update_auth_visibility = {
            let username_row = username_row.clone();
            let password_row = password_row.clone();
            let psk_row = psk_row.clone();
            let key_pass_row = key_pass_row.clone();
            let ca_row = ca_row.clone();
            let cert_row = cert_row.clone();
            let key_row = key_row.clone();
            move |mode: IkeV2AuthMode| {
                username_row.set_visible(mode.needs_username_password());
                password_row.set_visible(mode.needs_username_password());
                psk_row.set_visible(mode.needs_psk());
                key_pass_row.set_visible(mode.needs_client_cert());
                ca_row.set_visible(!mode.needs_psk());
                cert_row.set_visible(mode.needs_client_cert());
                key_row.set_visible(mode.needs_client_cert());
            }
        };
        update_auth_visibility(initial.auth_mode);
        auth_mode_row.connect_selected_notify(move |row| {
            update_auth_visibility(IkeV2AuthMode::from_index(row.selected()));
        });

        Self {
            groups: vec![
                conn_group,
                auth_group,
                certs_group,
                routing_group,
                adv_group,
            ],
            host_row,
            port_row,
            remote_id_row,
            local_id_row,
            auth_mode_row,
            username_row,
            password_row,
            psk_row,
            key_pass_row,
            ca_pem,
            client_cert_pem,
            client_key_pem,
            subnets_row,
            dns_row,
            mtu_row,
            ike_proposals_row,
            esp_proposals_row,
            mobike_row,
            ipv6_row,
            secrets_loaded,
            pw_dirty,
            psk_dirty,
            kp_dirty,
            initial_has_client_key,
            initial_has_psk,
        }
    }

    pub fn set_visible(&self, visible: bool) {
        for g in &self.groups {
            g.set_visible(visible);
        }
    }

    pub fn extract(&self) -> (IkeV2Config, HashMap<String, Option<String>>) {
        let mut secrets = HashMap::new();
        let auth_mode = IkeV2AuthMode::from_index(self.auth_mode_row.selected());
        let loaded = self.secrets_loaded.get();

        let pw_text = self.password_row.text().to_string();
        if loaded || self.pw_dirty.get() {
            secrets.insert(
                KIND_IKEV2_PASSWORD.to_string(),
                if pw_text.is_empty() {
                    None
                } else {
                    Some(pw_text)
                },
            );
        }

        let psk_text = self.psk_row.text().to_string();
        let has_psk = if loaded || self.psk_dirty.get() {
            let non_empty = !psk_text.is_empty();
            secrets.insert(
                KIND_IKEV2_PSK.to_string(),
                if non_empty { Some(psk_text) } else { None },
            );
            non_empty
        } else {
            self.initial_has_psk
        };

        let kp_text = self.key_pass_row.text().to_string();
        if loaded || self.kp_dirty.get() {
            secrets.insert(
                KIND_IKEV2_KEY_PASSPHRASE.to_string(),
                if kp_text.is_empty() {
                    None
                } else {
                    Some(kp_text)
                },
            );
        }

        let new_key_pem = self
            .client_key_pem
            .borrow()
            .clone()
            .filter(|s| !s.trim().is_empty());
        let has_client_key = if let Some(key) = new_key_pem {
            secrets.insert(KIND_IKEV2_CLIENT_KEY.to_string(), Some(key));
            true
        } else {
            self.initial_has_client_key
        };

        let remote_subnets: Vec<String> = self
            .subnets_row
            .text()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        let remote_subnets = if remote_subnets.is_empty() {
            vec!["0.0.0.0/0".to_string()]
        } else {
            remote_subnets
        };

        let mut dns_servers = Vec::new();
        let mut dns_search_domains = Vec::new();
        for item in self
            .dns_row
            .text()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if item.parse::<IpAddr>().is_ok() {
                dns_servers.push(item.to_string());
            } else {
                dns_search_domains.push(item.to_string());
            }
        }

        let mtu_raw = self.mtu_row.value() as u16;
        let mtu = if mtu_raw == 0 { None } else { Some(mtu_raw) };

        let opt_text = |row: &adw::EntryRow| -> Option<String> {
            let s = row.text().trim().to_string();
            if s.is_empty() {
                None
            } else {
                Some(s)
            }
        };

        let cfg = IkeV2Config {
            remote_host: self.host_row.text().trim().to_string(),
            remote_port: self.port_row.value() as u16,
            remote_id: opt_text(&self.remote_id_row),
            local_id: opt_text(&self.local_id_row),
            auth_mode,
            username: opt_text(&self.username_row),
            ca_cert_pem: self.ca_pem.borrow().clone(),
            client_cert_pem: self.client_cert_pem.borrow().clone(),
            has_client_key,
            has_psk,
            remote_subnets,
            dns_servers,
            dns_search_domains,
            mtu,
            ike_proposals: opt_text(&self.ike_proposals_row),
            esp_proposals: opt_text(&self.esp_proposals_row),
            mobike: self.mobike_row.is_active(),
            request_ipv6: self.ipv6_row.is_active(),
        };

        (cfg, secrets)
    }
}
