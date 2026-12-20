use crate::secrets::{load_secret, KIND_KEY_PASSPHRASE, KIND_PASSWORD};
use cat_vpn_core::{
    now_epoch_secs, parse_ovpn_summary, validate_profile, AuthMode, OpenVpnConfig, ProfileSource,
    TlsKeyMode, TransportProto, VpnProfile, VpnProtocol,
};
use gtk4::gio;
use gtk4::prelude::*;
use libadwaita as adw;
use libadwaita::prelude::*;
use std::cell::RefCell;
use std::rc::Rc;

pub type SaveProfileCallback = Rc<dyn Fn(VpnProfile, Option<String>, Option<String>)>;

#[allow(clippy::too_many_arguments)]
pub fn build_profile_form_page(
    window: &gtk4::ApplicationWindow,
    editing: Option<VpnProfile>,
    rt_handle: &tokio::runtime::Handle,
    on_save: SaveProfileCallback,
    on_error: Rc<dyn Fn(String)>,
) -> adw::NavigationPage {
    let is_edit = editing.is_some();
    let is_imported = editing
        .as_ref()
        .is_some_and(|p| p.source == ProfileSource::ImportedOvpn);
    let base_profile =
        editing.unwrap_or_else(|| VpnProfile::new_manual(String::new(), OpenVpnConfig::default()));

    let toolbar_view = adw::ToolbarView::new();
    let header = adw::HeaderBar::builder()
        .show_start_title_buttons(false)
        .show_end_title_buttons(false)
        .build();
    toolbar_view.add_top_bar(&header);

    let prefs_page = adw::PreferencesPage::new();

    // General Group
    let general_group = adw::PreferencesGroup::builder().title("General").build();
    let name_row = adw::EntryRow::builder().title("Profile Name").build();
    name_row.set_text(&base_profile.name);

    let proto_model = gtk4::StringList::new(&["OpenVPN"]);
    let vpn_proto_row = adw::ComboRow::builder()
        .title("VPN Type")
        .model(&proto_model)
        .selected(0)
        .build();

    general_group.add(&name_row);
    general_group.add(&vpn_proto_row);
    prefs_page.add(&general_group);

    // Connection Group
    let conn_group = adw::PreferencesGroup::builder().title("Connection").build();
    let host_row = adw::EntryRow::builder().title("Server Address").build();
    host_row.set_text(&base_profile.openvpn.remote_host);

    let port_adj = gtk4::Adjustment::new(
        f64::from(base_profile.openvpn.remote_port),
        1.0,
        65535.0,
        1.0,
        10.0,
        0.0,
    );
    let port_row = adw::SpinRow::builder()
        .title("Port")
        .adjustment(&port_adj)
        .build();

    let transport_model = gtk4::StringList::new(&["UDP", "TCP"]);
    let transport_row = adw::ComboRow::builder()
        .title("Protocol")
        .model(&transport_model)
        .selected(base_profile.openvpn.transport.to_index())
        .build();

    if is_imported {
        host_row.set_sensitive(false);
        port_row.set_sensitive(false);
        transport_row.set_sensitive(false);
        conn_group.set_description(Some(
            "Connection parameters come from the imported .ovpn file.",
        ));
    }
    conn_group.add(&host_row);
    conn_group.add(&port_row);
    conn_group.add(&transport_row);
    prefs_page.add(&conn_group);

    // Authentication Group
    let auth_group = adw::PreferencesGroup::builder()
        .title("Authentication")
        .build();

    let auth_model = gtk4::StringList::new(&[
        "WEB_AUTH / SAML (Browser SSO)",
        "Username & Password",
        "Certificate (mTLS)",
        "User/Pass + Certificate",
    ]);
    let auth_mode_row = adw::ComboRow::builder()
        .title("Auth Mode")
        .model(&auth_model)
        .selected(base_profile.openvpn.auth_mode.to_index())
        .build();

    let aws_saml_row = adw::SwitchRow::builder()
        .title("AWS Client VPN SAML")
        .subtitle("Enable auth-federate localhost callback")
        .active(base_profile.openvpn.is_aws_saml)
        .build();

    let sso_skip_row = adw::SwitchRow::builder()
        .title("Skip Initial Credentials for Web SSO")
        .subtitle("Jump straight to browser WEB_AUTH when server supports it")
        .active(base_profile.openvpn.sso_skip_initial_auth)
        .build();

    let username_row = adw::EntryRow::builder().title("Username").build();
    if let Some(ref u) = base_profile.openvpn.username {
        username_row.set_text(u);
    }

    let password_row = adw::PasswordEntryRow::builder()
        .title("Password (Keyring)")
        .build();
    let key_pass_row = adw::PasswordEntryRow::builder()
        .title("Private Key Passphrase (Optional)")
        .build();

    // Load saved keyring secrets asynchronously when editing
    if is_edit {
        let pid = base_profile.id;
        let pw_row_clone = password_row.clone();
        let kp_row_clone = key_pass_row.clone();
        let (tx, rx) = async_channel::bounded::<(Option<String>, Option<String>)>(1);
        rt_handle.spawn(async move {
            let pw = load_secret(pid, KIND_PASSWORD).await;
            let kp = load_secret(pid, KIND_KEY_PASSPHRASE).await;
            let _ = tx.send((pw, kp)).await;
        });
        gtk4::glib::spawn_future_local(async move {
            if let Ok((pw, kp)) = rx.recv().await {
                if let Some(p) = pw {
                    pw_row_clone.set_text(&p);
                }
                if let Some(k) = kp {
                    kp_row_clone.set_text(&k);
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

    // Certificates Group (shown for Manual profiles)
    let ca_pem = Rc::new(RefCell::new(base_profile.openvpn.ca_cert_pem.clone()));
    let cert_pem = Rc::new(RefCell::new(base_profile.openvpn.client_cert_pem.clone()));
    let key_pem = Rc::new(RefCell::new(base_profile.openvpn.client_key_pem.clone()));
    let tls_pem = Rc::new(RefCell::new(base_profile.openvpn.tls_key_pem.clone()));

    let certs_group = adw::PreferencesGroup::builder()
        .title("Certificates &amp; TLS")
        .build();

    let ca_row = create_file_picker_row(window, "CA Certificate", ca_pem.clone(), &on_error);
    let cert_row =
        create_file_picker_row(window, "Client Certificate", cert_pem.clone(), &on_error);
    let key_row = create_file_picker_row(window, "Client Private Key", key_pem.clone(), &on_error);

    let tls_mode_model = gtk4::StringList::new(&["None", "tls-auth", "tls-crypt"]);
    let tls_mode_row = adw::ComboRow::builder()
        .title("TLS Key Mode")
        .model(&tls_mode_model)
        .selected(base_profile.openvpn.tls_key_mode.to_index())
        .build();
    let tls_key_row = create_file_picker_row(window, "TLS Key File", tls_pem.clone(), &on_error);

    let dir_model = gtk4::StringList::new(&["0", "1", "Unset"]);
    let tls_dir_row = adw::ComboRow::builder()
        .title("Key Direction")
        .model(&dir_model)
        .selected(match base_profile.openvpn.tls_key_direction {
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

    if is_imported {
        certs_group.set_visible(false);
    }
    prefs_page.add(&certs_group);

    // Advanced Group
    let adv_group = adw::PreferencesGroup::builder().title("Advanced").build();
    let ciphers_row = adw::EntryRow::builder().title("Data Ciphers").build();
    if let Some(ref c) = base_profile.openvpn.data_ciphers {
        ciphers_row.set_text(c);
    }

    let custom_buf = gtk4::TextBuffer::new(None);
    if is_imported {
        custom_buf.set_text(base_profile.openvpn.raw_ovpn.as_deref().unwrap_or(""));
    } else {
        custom_buf.set_text(&base_profile.openvpn.custom_directives);
    }
    let custom_view = gtk4::TextView::builder()
        .buffer(&custom_buf)
        .monospace(true)
        .wrap_mode(gtk4::WrapMode::WordChar)
        .css_classes(["custom-directives-view"])
        .build();
    let custom_scroll = gtk4::ScrolledWindow::builder()
        .min_content_height(100)
        .hscrollbar_policy(gtk4::PolicyType::Never)
        .child(&custom_view)
        .build();

    let custom_row = adw::ExpanderRow::builder()
        .title(if is_imported {
            "Imported .ovpn Content"
        } else {
            "Custom OpenVPN Directives"
        })
        .subtitle(if is_imported {
            "View or adjust raw configuration"
        } else {
            "Optional extra directives"
        })
        .build();
    let custom_box = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Vertical)
        .margin_top(6)
        .margin_bottom(6)
        .margin_start(6)
        .margin_end(6)
        .build();
    custom_box.append(&custom_scroll);
    custom_row.add_row(&custom_box);

    if !is_imported {
        adv_group.add(&ciphers_row);
    }
    adv_group.add(&custom_row);
    prefs_page.add(&adv_group);

    // Visibility sync helper for AuthMode & TlsKeyMode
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

    let scrolled = gtk4::ScrolledWindow::builder()
        .hscrollbar_policy(gtk4::PolicyType::Never)
        .vexpand(true)
        .child(&prefs_page)
        .build();
    toolbar_view.set_content(Some(&scrolled));

    // Bottom Save Bar
    let save_btn = gtk4::Button::builder()
        .label(if is_edit {
            "Save Changes"
        } else {
            "Save Profile"
        })
        .css_classes(["suggested-action", "pill"])
        .hexpand(true)
        .build();
    let bottom_box = gtk4::Box::builder()
        .margin_top(8)
        .margin_bottom(12)
        .margin_start(16)
        .margin_end(16)
        .build();
    bottom_box.append(&save_btn);
    toolbar_view.add_bottom_bar(&bottom_box);

    {
        let on_error = Rc::clone(&on_error);
        let base = base_profile.clone();
        save_btn.connect_clicked(move |_| {
            let mut updated = base.clone();
            updated.name = name_row.text().trim().to_string();
            updated.protocol = VpnProtocol::OpenVpn;
            updated.updated_at = now_epoch_secs();

            let (start, end) = custom_buf.bounds();
            let custom_text = custom_buf.text(&start, &end, false).to_string();
            let auth_mode = AuthMode::from_index(auth_mode_row.selected());

            if is_imported {
                let raw_user = username_row.text().trim().to_string();
                let summary = parse_ovpn_summary(&custom_text);
                if !summary.remote_host.is_empty() {
                    updated.openvpn.remote_host = summary.remote_host;
                }
                updated.openvpn.remote_port = summary.remote_port;
                updated.openvpn.transport = summary.transport;
                updated.openvpn.auth_mode = auth_mode;
                updated.openvpn.auth_mode_user_set = true;
                updated.openvpn.is_aws_saml =
                    auth_mode == AuthMode::WebAuthSaml && aws_saml_row.is_active();
                updated.openvpn.sso_skip_initial_auth =
                    auth_mode == AuthMode::WebAuthSaml && sso_skip_row.is_active();
                updated.openvpn.username = if raw_user.is_empty() {
                    None
                } else {
                    Some(raw_user)
                };
                updated.openvpn.raw_ovpn = Some(custom_text);
            } else {
                let raw_user = username_row.text().trim().to_string();
                let raw_ciphers = ciphers_row.text().trim().to_string();
                let tls_mode = TlsKeyMode::from_index(tls_mode_row.selected());
                let tls_dir = match tls_dir_row.selected() {
                    0 => Some(0),
                    1 => Some(1),
                    _ => None,
                };

                updated.openvpn = OpenVpnConfig {
                    remote_host: host_row.text().trim().to_string(),
                    remote_port: port_row.value() as u16,
                    transport: TransportProto::from_index(transport_row.selected()),
                    auth_mode,
                    auth_mode_user_set: true,
                    is_aws_saml: auth_mode == AuthMode::WebAuthSaml && aws_saml_row.is_active(),
                    sso_skip_initial_auth: auth_mode == AuthMode::WebAuthSaml
                        && sso_skip_row.is_active(),
                    username: if raw_user.is_empty() {
                        None
                    } else {
                        Some(raw_user)
                    },
                    ca_cert_pem: ca_pem.borrow().clone(),
                    client_cert_pem: cert_pem.borrow().clone(),
                    client_key_pem: key_pem.borrow().clone(),
                    tls_key_mode: tls_mode,
                    tls_key_pem: tls_pem.borrow().clone(),
                    tls_key_direction: tls_dir,
                    data_ciphers: if raw_ciphers.is_empty() {
                        None
                    } else {
                        Some(raw_ciphers)
                    },
                    custom_directives: custom_text,
                    raw_ovpn: None,
                };
            }

            if let Err(e) = validate_profile(&updated) {
                on_error(e.to_string());
                return;
            }

            let pw = password_row.text().to_string();
            let kp = key_pass_row.text().to_string();
            on_save(
                updated,
                if pw.is_empty() { None } else { Some(pw) },
                if kp.is_empty() { None } else { Some(kp) },
            );
        });
    }

    adw::NavigationPage::builder()
        .title(if is_edit {
            "Edit Profile"
        } else {
            "Add VPN Profile"
        })
        .tag("profile_form")
        .child(&toolbar_view)
        .build()
}

fn create_file_picker_row(
    window: &gtk4::ApplicationWindow,
    title: &str,
    target: Rc<RefCell<Option<String>>>,
    on_error: &Rc<dyn Fn(String)>,
) -> adw::ActionRow {
    let subtitle = match target.borrow().as_ref() {
        Some(pem) if !pem.trim().is_empty() => format!("Loaded ({} bytes)", pem.len()),
        _ => "Not selected".to_string(),
    };

    let row = adw::ActionRow::builder()
        .title(title)
        .subtitle(&subtitle)
        .activatable(true)
        .build();

    let choose_btn = gtk4::Button::builder()
        .label("Choose…")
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
            .title(format!("Select {title_owned}"))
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
                        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
                        r.set_subtitle(&format!("{name} ({len} bytes)"));
                    }
                }
                Ok(_) => err_cb("Selected file is empty".to_string()),
                Err(e) => err_cb(format!("Failed to read file: {e}")),
            }
        });
    };

    let trigger_clone = trigger_pick.clone();
    choose_btn.connect_clicked(move |_| trigger_clone());
    row.connect_activated(move |_| trigger_pick());

    row
}
