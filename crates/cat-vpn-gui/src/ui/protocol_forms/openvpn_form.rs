use crate::i18n::{tr, trf};
use crate::secrets::{
    load_secret, SecretError, KIND_KEY_PASSPHRASE, KIND_OVPN_CLIENT_KEY, KIND_OVPN_TLS_KEY,
    KIND_PASSWORD,
};
use crate::ui::tokens;
use cat_vpn_core::{
    extract_ovpn_secrets, ovpn_has_keyring_placeholders, parse_ovpn_summary, AuthMode,
    OpenVpnConfig, TlsKeyMode, TransportProto,
};
use gtk4::gio;
use gtk4::prelude::*;
use libadwaita as adw;
use libadwaita::prelude::*;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use uuid::Uuid;

pub struct OpenVpnForm {
    groups: Vec<adw::PreferencesGroup>,
    is_imported: bool,
    host_row: adw::EntryRow,
    port_row: adw::SpinRow,
    transport_row: adw::ComboRow,
    auth_mode_row: adw::ComboRow,
    aws_saml_row: adw::SwitchRow,
    sso_skip_row: adw::SwitchRow,
    username_row: adw::EntryRow,
    password_row: adw::PasswordEntryRow,
    key_pass_row: adw::PasswordEntryRow,
    secrets_loaded: Rc<Cell<bool>>,
    pw_dirty: Rc<Cell<bool>>,
    kp_dirty: Rc<Cell<bool>>,
    ca_pem: Rc<RefCell<Option<String>>>,
    cert_pem: Rc<RefCell<Option<String>>>,
    key_pem: Rc<RefCell<Option<String>>>,
    tls_pem: Rc<RefCell<Option<String>>>,
    initial_has_client_key: bool,
    initial_has_tls_key: bool,
    tls_mode_row: adw::ComboRow,
    tls_dir_row: adw::ComboRow,
    ciphers_row: adw::EntryRow,
    custom_buf: gtk4::TextBuffer,
}

impl OpenVpnForm {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        window: &gtk4::ApplicationWindow,
        prefs_page: &adw::PreferencesPage,
        initial: &OpenVpnConfig,
        is_edit: bool,
        is_imported: bool,
        profile_id: Uuid,
        rt_handle: &tokio::runtime::Handle,
        on_error: &Rc<dyn Fn(String)>,
    ) -> Self {
        let conn_group = adw::PreferencesGroup::builder()
            .title(tr("connection"))
            .build();
        let host_row = adw::EntryRow::builder().title(tr("server-address")).build();
        host_row.set_text(&initial.remote_host);

        let port_adj =
            gtk4::Adjustment::new(f64::from(initial.remote_port), 1.0, 65535.0, 1.0, 10.0, 0.0);
        let port_row = adw::SpinRow::builder()
            .title(tr("port"))
            .adjustment(&port_adj)
            .build();

        let transport_model = gtk4::StringList::new(&["UDP", "TCP"]);
        let transport_row = adw::ComboRow::builder()
            .title(tr("protocol"))
            .model(&transport_model)
            .selected(initial.transport.to_index())
            .build();

        if is_imported {
            host_row.set_sensitive(false);
            port_row.set_sensitive(false);
            transport_row.set_sensitive(false);
            conn_group.set_description(Some(&tr("imported-parameters")));
        }
        conn_group.add(&host_row);
        conn_group.add(&port_row);
        conn_group.add(&transport_row);
        prefs_page.add(&conn_group);

        let auth_group = adw::PreferencesGroup::builder()
            .title(tr("authentication"))
            .build();

        let auth_model = gtk4::StringList::new(&[
            &tr("auth-sso"),
            &tr("auth-user-pass"),
            &tr("auth-certificate"),
            &tr("auth-combined"),
        ]);
        let auth_mode_row = adw::ComboRow::builder()
            .title(tr("auth-mode"))
            .model(&auth_model)
            .selected(initial.auth_mode.to_index())
            .build();

        let aws_saml_row = adw::SwitchRow::builder()
            .title("AWS Client VPN SAML")
            .subtitle(tr("aws-callback"))
            .active(initial.is_aws_saml)
            .build();

        let sso_skip_row = adw::SwitchRow::builder()
            .title(tr("skip-initial-credentials"))
            .subtitle(tr("skip-initial-credentials-hint"))
            .active(initial.sso_skip_initial_auth)
            .build();

        let username_row = adw::EntryRow::builder().title(tr("username")).build();
        if let Some(ref u) = initial.username {
            username_row.set_text(u);
        }

        let password_row = adw::PasswordEntryRow::builder()
            .title(tr("password-keyring"))
            .build();
        let key_pass_row = adw::PasswordEntryRow::builder()
            .title(tr("key-passphrase-optional"))
            .build();

        let secrets_loaded = Rc::new(Cell::new(!is_edit));
        let pw_dirty = Rc::new(Cell::new(!is_edit));
        let kp_dirty = Rc::new(Cell::new(!is_edit));
        let populating = Rc::new(Cell::new(false));
        {
            let dirty = Rc::clone(&pw_dirty);
            let pop = Rc::clone(&populating);
            password_row.connect_changed(move |_| {
                if !pop.get() {
                    dirty.set(true);
                }
            });
        }
        {
            let dirty = Rc::clone(&kp_dirty);
            let pop = Rc::clone(&populating);
            key_pass_row.connect_changed(move |_| {
                if !pop.get() {
                    dirty.set(true);
                }
            });
        }

        if is_edit {
            let pw_row_clone = password_row.clone();
            let kp_row_clone = key_pass_row.clone();
            let loaded_flag = Rc::clone(&secrets_loaded);
            let pw_dirty_c = Rc::clone(&pw_dirty);
            let kp_dirty_c = Rc::clone(&kp_dirty);
            let pop_flag = Rc::clone(&populating);
            let on_err = Rc::clone(on_error);
            let (tx, rx) = async_channel::bounded::<(
                Result<Option<String>, SecretError>,
                Result<Option<String>, SecretError>,
            )>(1);
            rt_handle.spawn(async move {
                let pw = load_secret(profile_id, KIND_PASSWORD).await;
                let kp = load_secret(profile_id, KIND_KEY_PASSPHRASE).await;
                let _ = tx.send((pw, kp)).await;
            });
            gtk4::glib::spawn_future_local(async move {
                if let Ok((pw_res, kp_res)) = rx.recv().await {
                    let mut load_err: Option<SecretError> = None;
                    pop_flag.set(true);
                    match pw_res {
                        Ok(Some(p)) if !pw_dirty_c.get() => pw_row_clone.set_text(&p),
                        Ok(_) => {}
                        Err(e) => load_err = Some(e),
                    }
                    match kp_res {
                        Ok(Some(k)) if !kp_dirty_c.get() => kp_row_clone.set_text(&k),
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
        auth_group.add(&aws_saml_row);
        auth_group.add(&sso_skip_row);
        auth_group.add(&username_row);
        auth_group.add(&password_row);
        auth_group.add(&key_pass_row);
        prefs_page.add(&auth_group);

        let ca_pem = Rc::new(RefCell::new(initial.ca_cert_pem.clone()));
        let cert_pem = Rc::new(RefCell::new(initial.client_cert_pem.clone()));
        let key_pem = Rc::new(RefCell::new(initial.client_key_pem.clone()));
        let tls_pem = Rc::new(RefCell::new(initial.tls_key_pem.clone()));
        let initial_has_client_key = initial.has_client_key
            || initial
                .client_key_pem
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
        let initial_has_tls_key = initial.has_tls_key
            || initial
                .tls_key_pem
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());

        let certs_group = adw::PreferencesGroup::builder()
            .title(gtk4::glib::markup_escape_text(&tr("certificates-tls")))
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
            cert_pem.clone(),
            false,
            on_error,
        );
        let key_row = create_file_picker_row(
            window,
            &tr("client-private-key"),
            key_pem.clone(),
            initial_has_client_key,
            on_error,
        );

        let tls_mode_model = gtk4::StringList::new(&[&tr("none"), "tls-auth", "tls-crypt"]);
        let tls_mode_row = adw::ComboRow::builder()
            .title(tr("tls-key-mode"))
            .model(&tls_mode_model)
            .selected(initial.tls_key_mode.to_index())
            .build();
        let tls_key_row = create_file_picker_row(
            window,
            &tr("tls-key-file"),
            tls_pem.clone(),
            initial_has_tls_key,
            on_error,
        );

        let dir_model = gtk4::StringList::new(&["0", "1", &tr("unset")]);
        let tls_dir_row = adw::ComboRow::builder()
            .title(tr("key-direction"))
            .model(&dir_model)
            .selected(match initial.tls_key_direction {
                Some(0) => 0,
                Some(1) => 1,
                _ => 2,
            })
            .build();

        certs_group.add(&ca_row);
        certs_group.add(&cert_row);
        certs_group.add(&key_row);
        certs_group.add(&tls_mode_row);
        certs_group.add(&tls_key_row);
        certs_group.add(&tls_dir_row);
        prefs_page.add(&certs_group);

        let adv_group = adw::PreferencesGroup::builder()
            .title(tr("advanced"))
            .build();
        let ciphers_row = adw::EntryRow::builder().title(tr("data-ciphers")).build();
        if let Some(ref c) = initial.data_ciphers {
            ciphers_row.set_text(c);
        }

        let custom_buf = gtk4::TextBuffer::new(None);
        if is_imported {
            custom_buf.set_text(initial.raw_ovpn.as_deref().unwrap_or(""));
        } else {
            custom_buf.set_text(&initial.custom_directives);
        }
        let custom_view = gtk4::TextView::builder()
            .buffer(&custom_buf)
            .monospace(true)
            .wrap_mode(gtk4::WrapMode::WordChar)
            .css_classes(["custom-directives-view"])
            .build();
        let custom_scroll = gtk4::ScrolledWindow::builder()
            .min_content_height(tokens::DIRECTIVE_EDITOR_MIN_HEIGHT)
            .hscrollbar_policy(gtk4::PolicyType::Never)
            .margin_start(tokens::SPACE_6)
            .margin_end(tokens::SPACE_6)
            .child(&custom_view)
            .build();

        let custom_row = adw::ExpanderRow::builder()
            .title(tr(if is_imported {
                "imported-openvpn-content"
            } else {
                "custom-openvpn-directives"
            }))
            .subtitle(tr(if is_imported {
                "raw-config-hint"
            } else {
                "optional-directives-hint"
            }))
            .build();
        custom_row.add_row(&custom_scroll);

        if !is_imported {
            adv_group.add(&ciphers_row);
        }
        adv_group.add(&custom_row);
        prefs_page.add(&adv_group);

        let sync_visibility = {
            let auth_mode_row = auth_mode_row.downgrade();
            let aws_saml_row = aws_saml_row.clone();
            let sso_skip_row = sso_skip_row.clone();
            let username_row = username_row.clone();
            let password_row = password_row.clone();
            let cert_row = cert_row.clone();
            let key_row = key_row.clone();
            let key_pass_row = key_pass_row.clone();
            let tls_mode_row = tls_mode_row.downgrade();
            let tls_key_row = tls_key_row.clone();
            let tls_dir_row = tls_dir_row.clone();
            move || {
                let (Some(auth_mode_row), Some(tls_mode_row)) =
                    (auth_mode_row.upgrade(), tls_mode_row.upgrade())
                else {
                    return;
                };
                let mode = AuthMode::from_index(auth_mode_row.selected());
                let is_web_auth = mode == AuthMode::WebAuthSaml;
                aws_saml_row.set_visible(is_web_auth);
                sso_skip_row.set_visible(is_web_auth);
                let show_userpass = mode.needs_username_password() || is_web_auth;
                username_row.set_visible(show_userpass);
                password_row.set_visible(show_userpass);

                let show_certs = mode.needs_client_cert();
                cert_row.set_visible(show_certs);
                key_row.set_visible(show_certs);
                key_pass_row.set_visible(show_certs || is_imported);

                let tls_mode = TlsKeyMode::from_index(tls_mode_row.selected());
                tls_key_row.set_visible(tls_mode != TlsKeyMode::None);
                tls_dir_row.set_visible(tls_mode == TlsKeyMode::TlsAuth);
            }
        };
        sync_visibility();

        {
            let sync = sync_visibility.clone();
            auth_mode_row.connect_selected_notify(move |_| sync());
        }
        {
            let sync = sync_visibility;
            tls_mode_row.connect_selected_notify(move |_| sync());
        }

        let mut groups = vec![conn_group, auth_group, adv_group];
        if !is_imported {
            groups.push(certs_group);
        } else {
            certs_group.set_visible(false);
        }

        Self {
            groups,
            is_imported,
            host_row,
            port_row,
            transport_row,
            auth_mode_row,
            aws_saml_row,
            sso_skip_row,
            username_row,
            password_row,
            key_pass_row,
            secrets_loaded,
            pw_dirty,
            kp_dirty,
            ca_pem,
            cert_pem,
            key_pem,
            tls_pem,
            initial_has_client_key,
            initial_has_tls_key,
            tls_mode_row,
            tls_dir_row,
            ciphers_row,
            custom_buf,
        }
    }

    pub fn set_visible(&self, visible: bool) {
        for group in &self.groups {
            group.set_visible(visible);
        }
    }

    pub fn extract(
        &self,
        existing: Option<&OpenVpnConfig>,
    ) -> (OpenVpnConfig, HashMap<String, Option<String>>) {
        let (start, end) = self.custom_buf.bounds();
        let custom_text = self.custom_buf.text(&start, &end, false).to_string();
        let auth_mode = AuthMode::from_index(self.auth_mode_row.selected());
        let raw_user = self.username_row.text().trim().to_string();
        let username = (!raw_user.is_empty()).then_some(raw_user);
        let mut secrets = HashMap::new();

        let cfg = if self.is_imported {
            let mut updated = existing.cloned().unwrap_or_default();
            let extracted = extract_ovpn_secrets(&custom_text);
            let sanitized_raw = extracted.sanitized_raw;
            for (kind, value) in extracted.secrets {
                secrets.insert(kind, Some(value));
            }
            let summary = parse_ovpn_summary(&sanitized_raw);
            if !summary.remote_host.is_empty() {
                updated.remote_host = summary.remote_host;
            }
            updated.remote_port = summary.remote_port;
            updated.transport = summary.transport;
            updated.auth_mode = auth_mode;
            updated.auth_mode_user_set = true;
            updated.is_aws_saml =
                auth_mode == AuthMode::WebAuthSaml && self.aws_saml_row.is_active();
            updated.sso_skip_initial_auth =
                auth_mode == AuthMode::WebAuthSaml && self.sso_skip_row.is_active();
            updated.username = username;
            updated.client_key_pem = None;
            updated.tls_key_pem = None;
            updated.has_client_key = summary.has_key
                || ovpn_has_keyring_placeholders(&sanitized_raw) && updated.has_client_key;
            updated.has_tls_key = summary.has_tls_auth_or_crypt;
            updated.raw_ovpn = Some(sanitized_raw);
            updated
        } else {
            let raw_ciphers = self.ciphers_row.text().trim().to_string();
            let tls_mode = TlsKeyMode::from_index(self.tls_mode_row.selected());
            let tls_dir = match self.tls_dir_row.selected() {
                0 => Some(0),
                1 => Some(1),
                _ => None,
            };
            let picked_key = self
                .key_pem
                .borrow()
                .clone()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let has_client_key = if auth_mode.needs_client_cert() {
                if let Some(key) = picked_key {
                    secrets.insert(KIND_OVPN_CLIENT_KEY.to_string(), Some(key));
                    true
                } else {
                    self.initial_has_client_key
                }
            } else {
                if self.initial_has_client_key {
                    secrets.insert(KIND_OVPN_CLIENT_KEY.to_string(), None);
                }
                false
            };

            let picked_tls = self
                .tls_pem
                .borrow()
                .clone()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let has_tls_key = if tls_mode != TlsKeyMode::None {
                if let Some(tls) = picked_tls {
                    secrets.insert(KIND_OVPN_TLS_KEY.to_string(), Some(tls));
                    true
                } else {
                    self.initial_has_tls_key
                }
            } else {
                if self.initial_has_tls_key {
                    secrets.insert(KIND_OVPN_TLS_KEY.to_string(), None);
                }
                false
            };

            OpenVpnConfig {
                remote_host: self.host_row.text().trim().to_string(),
                remote_port: self.port_row.value() as u16,
                transport: TransportProto::from_index(self.transport_row.selected()),
                auth_mode,
                auth_mode_user_set: true,
                is_aws_saml: auth_mode == AuthMode::WebAuthSaml && self.aws_saml_row.is_active(),
                sso_skip_initial_auth: auth_mode == AuthMode::WebAuthSaml
                    && self.sso_skip_row.is_active(),
                username,
                ca_cert_pem: self.ca_pem.borrow().clone(),
                client_cert_pem: self.cert_pem.borrow().clone(),
                client_key_pem: None,
                has_client_key,
                tls_key_mode: tls_mode,
                tls_key_pem: None,
                has_tls_key,
                tls_key_direction: tls_dir,
                data_ciphers: (!raw_ciphers.is_empty()).then_some(raw_ciphers),
                custom_directives: custom_text,
                raw_ovpn: None,
            }
        };

        let loaded = self.secrets_loaded.get();
        if loaded || self.pw_dirty.get() {
            let pw = self.password_row.text().to_string();
            secrets.insert(KIND_PASSWORD.to_string(), (!pw.is_empty()).then_some(pw));
        }
        if loaded || self.kp_dirty.get() {
            let kp = self.key_pass_row.text().to_string();
            secrets.insert(
                KIND_KEY_PASSPHRASE.to_string(),
                (!kp.is_empty()).then_some(kp),
            );
        }
        (cfg, secrets)
    }
}

pub(super) fn create_file_picker_row(
    window: &gtk4::ApplicationWindow,
    title: &str,
    target: Rc<RefCell<Option<String>>>,
    stored_in_keyring: bool,
    on_error: &Rc<dyn Fn(String)>,
) -> adw::ActionRow {
    let subtitle = match target.borrow().as_ref() {
        Some(pem) if !pem.trim().is_empty() => trf!("file-loaded", bytes = pem.len()),
        _ if stored_in_keyring => tr("stored-in-keyring"),
        _ => tr("file-not-selected"),
    };

    let row = adw::ActionRow::builder()
        .use_markup(false)
        .title(title)
        .subtitle(&subtitle)
        .activatable(true)
        .build();

    let choose_btn = gtk4::Button::builder()
        .label(tr("choose-file"))
        .valign(gtk4::Align::Center)
        .build();
    row.add_suffix(&choose_btn);

    let win_weak = window.downgrade();
    let row_weak = row.downgrade();
    let on_err = Rc::clone(on_error);
    let title_owned = title.to_string();

    let trigger_pick = move || {
        let Some(win) = win_weak.upgrade() else {
            return;
        };
        let dialog = gtk4::FileDialog::builder()
            .title(trf!("select-file", title = title_owned.as_str()))
            .accept_label(tr("open-file"))
            .modal(true)
            .build();

        let target_ref = Rc::clone(&target);
        let row_ref = row_weak.clone();
        let err_cb = Rc::clone(&on_err);
        dialog.open(Some(&win), gio::Cancellable::NONE, move |res| {
            let Ok(file) = res else {
                return;
            };
            let Some(path) = file.path() else {
                return;
            };
            match std::fs::read_to_string(&path) {
                Ok(content) if !content.trim().is_empty() => {
                    let len = content.len();
                    *target_ref.borrow_mut() = Some(content);
                    if let Some(r) = row_ref.upgrade() {
                        let name = path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .map_or_else(|| tr("generic-file"), str::to_owned);
                        r.set_subtitle(&trf!("file-bytes", name = name, bytes = len));
                    }
                }
                Ok(_) => err_cb(tr("selected-file-empty")),
                Err(e) => err_cb(trf!("read-file-failed", error = e.to_string())),
            }
        });
    };

    let trigger_clone = trigger_pick.clone();
    choose_btn.connect_clicked(move |_| trigger_pick());
    row.connect_activated(move |_| trigger_clone());
    row
}
