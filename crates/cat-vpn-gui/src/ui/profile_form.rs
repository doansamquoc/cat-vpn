use crate::ui::protocol_forms::build_protocol_form;
use crate::ui::tokens;
use cat_vpn_core::{now_epoch_secs, validate_profile, OpenVpnConfig, VpnProfile, VpnProtocol};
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
    let general_group = adw::PreferencesGroup::builder().title("General").build();
    let name_row = adw::EntryRow::builder().title("Profile Name").build();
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
        .title("VPN Type")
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
        .label(if is_edit {
            "Save Changes"
        } else {
            "Save Profile"
        })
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
                on_error("Select a VPN type".into());
                return;
            };
            let (config, secrets) = form.read_config(&base);
            let mut updated = base.clone();
            updated.name = name_row.text().trim().to_string();
            updated.protocol = config.protocol();
            updated.config = config;
            updated.policy.auto_reconnect = auto_reconnect_row.is_active();
            updated.policy.reconnect_on_resume = resume_reconnect_row.is_active();
            updated.updated_at = now_epoch_secs();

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
