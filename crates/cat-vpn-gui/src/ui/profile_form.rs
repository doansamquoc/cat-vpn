use crate::ui::protocol_forms::openvpn_form::OpenVpnForm;
use crate::ui::protocol_forms::wireguard_form::WireGuardForm;
use cat_vpn_core::{
    now_epoch_secs, validate_profile, OpenVpnConfig, ProfileSource, ProtocolConfig, VpnProfile,
    VpnProtocol,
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
    let is_imported = editing
        .as_ref()
        .is_some_and(|p| p.source == ProfileSource::ImportedFile);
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

    let proto_names: Vec<&str> = VpnProtocol::all_supported()
        .iter()
        .map(VpnProtocol::display_name)
        .collect();
    let proto_model = gtk4::StringList::new(&proto_names);
    let vpn_proto_row = adw::ComboRow::builder()
        .title("VPN Type")
        .model(&proto_model)
        .selected(base_profile.protocol.to_index())
        .sensitive(!is_edit)
        .build();

    general_group.add(&name_row);
    general_group.add(&vpn_proto_row);
    prefs_page.add(&general_group);

    let ovpn_initial = base_profile.openvpn().cloned().unwrap_or_default();
    let wg_initial = base_profile.wireguard().cloned().unwrap_or_default();

    let ovpn_form = Rc::new(OpenVpnForm::new(
        window,
        &prefs_page,
        &ovpn_initial,
        is_edit && base_profile.protocol == VpnProtocol::OpenVpn,
        is_imported && base_profile.protocol == VpnProtocol::OpenVpn,
        base_profile.id,
        rt_handle,
        &on_error,
    ));

    let wg_form = Rc::new(WireGuardForm::new(
        &prefs_page,
        &wg_initial,
        is_edit && base_profile.protocol == VpnProtocol::WireGuard,
        base_profile.id,
        rt_handle,
    ));

    // Shared Reliability / Connection Policy Group
    let policy_group = adw::PreferencesGroup::builder()
        .title("Reliability")
        .description("Control automatic recovery when the network drops or device wakes.")
        .build();
    let auto_reconnect_row = adw::SwitchRow::builder()
        .title("Auto-reconnect on drop")
        .subtitle("Retry with exponential backoff after unexpected disconnects")
        .active(base_profile.policy.auto_reconnect)
        .build();
    let resume_reconnect_row = adw::SwitchRow::builder()
        .title("Reconnect after sleep")
        .subtitle("Refresh tunnel automatically when waking from suspend")
        .active(base_profile.policy.reconnect_on_resume)
        .build();
    policy_group.add(&auto_reconnect_row);
    policy_group.add(&resume_reconnect_row);
    prefs_page.add(&policy_group);

    let sync_protocol_visibility = {
        let ovpn = Rc::clone(&ovpn_form);
        let wg = Rc::clone(&wg_form);
        move |proto: VpnProtocol| {
            ovpn.set_visible(proto == VpnProtocol::OpenVpn);
            wg.set_visible(proto == VpnProtocol::WireGuard);
        }
    };
    sync_protocol_visibility(base_profile.protocol);
    {
        let sync = sync_protocol_visibility;
        vpn_proto_row.connect_selected_notify(move |row| {
            sync(VpnProtocol::from_index(row.selected()));
        });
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
        let ovpn_form = Rc::clone(&ovpn_form);
        let wg_form = Rc::clone(&wg_form);
        save_btn.connect_clicked(move |_| {
            let selected_proto = VpnProtocol::from_index(vpn_proto_row.selected());
            let mut updated = base.clone();
            updated.name = name_row.text().trim().to_string();
            updated.protocol = selected_proto;
            updated.policy.auto_reconnect = auto_reconnect_row.is_active();
            updated.policy.reconnect_on_resume = resume_reconnect_row.is_active();
            updated.updated_at = now_epoch_secs();

            let secrets = match selected_proto {
                VpnProtocol::OpenVpn => {
                    let (cfg, secrets) = ovpn_form.extract(base.openvpn());
                    updated.config = ProtocolConfig::OpenVpn(cfg);
                    secrets
                }
                VpnProtocol::WireGuard => {
                    let (cfg, secrets) = wg_form.extract();
                    updated.config = ProtocolConfig::WireGuard(cfg);
                    secrets
                }
            };

            if let Err(e) = validate_profile(&updated) {
                on_error(e.to_string());
                return;
            }

            on_save(updated, secrets);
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
