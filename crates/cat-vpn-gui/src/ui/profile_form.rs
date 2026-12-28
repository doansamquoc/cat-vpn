use crate::i18n::{tr, trf};
use crate::ui::protocol_forms::build_protocol_form;
use crate::ui::tokens;
use cat_vpn_core::{
    now_epoch_secs, validate_profile, OpenVpnConfig, ValidationError, VpnProfile, VpnProtocol,
};
use gtk4::prelude::*;
use libadwaita as adw;
use libadwaita::prelude::*;
use std::collections::HashMap;
use std::rc::Rc;

pub type SaveProfileCallback = Rc<dyn Fn(VpnProfile, HashMap<String, Option<String>>)>;

#[allow(clippy::too_many_arguments)]
pub fn build_profile_form_page(
    window: &gtk4::ApplicationWindow,
    editing: Option<VpnProfile>,
    rt_handle: &tokio::runtime::Handle,
    on_save: SaveProfileCallback,
    on_error: Rc<dyn Fn(String)>,
) -> adw::NavigationPage {
    let is_edit = editing.is_some();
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
    let general_group = adw::PreferencesGroup::builder()
        .title(tr("general"))
        .build();
    let name_row = adw::EntryRow::builder().title(tr("profile-name")).build();
    name_row.set_text(&base_profile.name);

    let protocols: Vec<_> = VpnProtocol::all_supported()
        .iter()
        .copied()
        .filter(|protocol| {
            if is_edit {
                *protocol == base_profile.protocol
            } else {
                protocol.capabilities().supports_manual_form
            }
        })
        .collect();
    let proto_names: Vec<&str> = protocols.iter().map(VpnProtocol::display_name).collect();
    let proto_model = gtk4::StringList::new(&proto_names);
    let vpn_proto_row = adw::ComboRow::builder()
        .title(tr("vpn-type"))
        .model(&proto_model)
        .selected(0)
        .sensitive(!is_edit)
        .build();

    general_group.add(&name_row);
    general_group.add(&vpn_proto_row);
    prefs_page.add(&general_group);

    let forms: Rc<Vec<_>> = Rc::new(
        protocols
            .iter()
            .map(|&protocol| {
                build_protocol_form(
                    protocol,
                    window,
                    &prefs_page,
                    &base_profile,
                    is_edit,
                    rt_handle,
                    &on_error,
                )
            })
            .collect(),
    );

    // Shared Reliability / Connection Policy Group
    let policy_group = adw::PreferencesGroup::builder()
        .title(tr("reliability"))
        .description(tr("reliability-hint"))
        .build();
    let auto_connect_row = adw::SwitchRow::builder()
        .title(tr("auto-connect"))
        .subtitle(tr("auto-connect-hint"))
        .active(base_profile.policy.auto_connect_on_startup)
        .build();
    let auto_reconnect_row = adw::SwitchRow::builder()
        .title(tr("reconnect-on-drop"))
        .subtitle(tr("reconnect-on-drop-hint"))
        .active(base_profile.policy.auto_reconnect)
        .build();
    let resume_reconnect_row = adw::SwitchRow::builder()
        .title(tr("reconnect-after-sleep"))
        .subtitle(tr("reconnect-after-sleep-hint"))
        .active(base_profile.policy.reconnect_on_resume)
        .build();
    policy_group.add(&auto_connect_row);
    policy_group.add(&auto_reconnect_row);
    policy_group.add(&resume_reconnect_row);
    prefs_page.add(&policy_group);

    {
        let forms = Rc::clone(&forms);
        let show_selected = move |row: &adw::ComboRow| {
            for (index, form) in forms.iter().enumerate() {
                form.set_visible(index == row.selected() as usize);
            }
        };
        show_selected(&vpn_proto_row);
        vpn_proto_row.connect_selected_notify(show_selected);
    }

    let scrolled = gtk4::ScrolledWindow::builder()
        .hscrollbar_policy(gtk4::PolicyType::Never)
        .vexpand(true)
        .child(&prefs_page)
        .build();
    toolbar_view.set_content(Some(&scrolled));

    // Bottom Save Bar
    let save_btn = gtk4::Button::builder()
        .label(tr(if is_edit {
            "save-changes"
        } else {
            "save-profile"
        }))
        .css_classes(["suggested-action", "pill"])
        .hexpand(true)
        .build();
    let bottom_box = gtk4::Box::builder()
        .margin_top(tokens::FORM_SAVE_MARGIN_TOP)
        .margin_bottom(tokens::FORM_SAVE_MARGIN_BOTTOM)
        .margin_start(tokens::FORM_MARGIN)
        .margin_end(tokens::FORM_MARGIN)
        .build();
    bottom_box.append(&save_btn);
    toolbar_view.add_bottom_bar(&bottom_box);

    {
        let on_error = Rc::clone(&on_error);
        let base = base_profile.clone();
        save_btn.connect_clicked(move |_| {
            let Some(form) = forms.get(vpn_proto_row.selected() as usize) else {
                on_error(tr("select-vpn-type"));
                return;
            };
            let (config, secrets) = form.read_config(&base);
            let mut updated = base.clone();
            updated.name = name_row.text().trim().to_string();
            updated.protocol = config.protocol();
            updated.config = config;
            updated.policy.auto_connect_on_startup = auto_connect_row.is_active();
            updated.policy.auto_reconnect = auto_reconnect_row.is_active();
            updated.policy.reconnect_on_resume = resume_reconnect_row.is_active();
            updated.updated_at = now_epoch_secs();

            if let Err(e) = validate_profile(&updated) {
                on_error(validation_message(e));
                return;
            }

            on_save(updated, secrets);
        });
    }

    adw::NavigationPage::builder()
        .title(tr(if is_edit {
            "edit-profile"
        } else {
            "add-profile"
        }))
        .tag("profile_form")
        .child(&toolbar_view)
        .build()
}

fn validation_message(error: ValidationError) -> String {
    tr(match error {
        ValidationError::EmptyName => "validation-empty-name",
        ValidationError::EmptyRemoteHost => "validation-empty-host",
        ValidationError::InvalidRemoteHost => "validation-invalid-host",
        ValidationError::InvalidPort => "validation-invalid-port",
        ValidationError::MissingCaCert => "validation-missing-ca",
        ValidationError::MissingClientCertOrKey => "validation-missing-client-cert",
        ValidationError::EmptyRawOvpn => "validation-empty-ovpn",
        ValidationError::MissingWgAddress => "validation-missing-wg-address",
        ValidationError::InvalidWgAddress(value) => {
            return trf!("validation-invalid-wg-address", value = value);
        }
        ValidationError::InvalidWgPublicKey => "validation-invalid-wg-key",
        ValidationError::InvalidWgEndpoint => "validation-invalid-wg-endpoint",
        ValidationError::InvalidWgAllowedIp(value) => {
            return trf!("validation-invalid-wg-allowed-ip", value = value);
        }
        ValidationError::InvalidIkeV2Subnet(value) => {
            return trf!("validation-invalid-ikev2-subnet", value = value);
        }
        ValidationError::InvalidIkeV2Dns(value) => {
            return trf!("validation-invalid-ikev2-dns", value = value);
        }
        ValidationError::InvalidIkeV2Identity => "validation-invalid-ikev2-identity",
        ValidationError::InvalidIkeV2Proposals => "validation-invalid-ikev2-proposals",
        ValidationError::MissingIkeV2Username => "validation-missing-ikev2-username",
        ValidationError::MissingIkeV2Psk => "validation-missing-ikev2-psk",
    })
}
