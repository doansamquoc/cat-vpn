pub mod ikev2_form;
pub mod openvpn_form;
pub mod wireguard_form;

use cat_vpn_core::{ProfileSource, ProtocolConfig, VpnProfile, VpnProtocol};
use ikev2_form::IkeV2Form;
use libadwaita as adw;
use openvpn_form::OpenVpnForm;
use std::collections::HashMap;
use std::rc::Rc;
use wireguard_form::WireGuardForm;

pub trait ProtocolForm {
    fn set_visible(&self, visible: bool);
    fn read_config(&self, base: &VpnProfile) -> (ProtocolConfig, HashMap<String, Option<String>>);
}

impl ProtocolForm for OpenVpnForm {
    fn set_visible(&self, visible: bool) {
        OpenVpnForm::set_visible(self, visible);
    }

    fn read_config(&self, base: &VpnProfile) -> (ProtocolConfig, HashMap<String, Option<String>>) {
        let (config, secrets) = self.extract(base.openvpn());
        (ProtocolConfig::OpenVpn(config), secrets)
    }
}

impl ProtocolForm for WireGuardForm {
    fn set_visible(&self, visible: bool) {
        WireGuardForm::set_visible(self, visible);
    }

    fn read_config(&self, _base: &VpnProfile) -> (ProtocolConfig, HashMap<String, Option<String>>) {
        let (config, secrets) = self.extract();
        (ProtocolConfig::WireGuard(config), secrets)
    }
}

impl ProtocolForm for IkeV2Form {
    fn set_visible(&self, visible: bool) {
        IkeV2Form::set_visible(self, visible);
    }

    fn read_config(&self, _base: &VpnProfile) -> (ProtocolConfig, HashMap<String, Option<String>>) {
        let (config, secrets) = self.extract();
        (ProtocolConfig::IkeV2(config), secrets)
    }
}

pub fn build_protocol_form(
    protocol: VpnProtocol,
    window: &gtk4::ApplicationWindow,
    page: &adw::PreferencesPage,
    profile: &VpnProfile,
    editing: bool,
    runtime: &tokio::runtime::Handle,
    on_error: &Rc<dyn Fn(String)>,
) -> Box<dyn ProtocolForm> {
    match protocol {
        VpnProtocol::OpenVpn => Box::new(OpenVpnForm::new(
            window,
            page,
            &profile.openvpn().cloned().unwrap_or_default(),
            editing,
            profile.source == ProfileSource::ImportedFile,
            profile.id,
            runtime,
            on_error,
        )),
        VpnProtocol::WireGuard => Box::new(WireGuardForm::new(
            page,
            &profile.wireguard().cloned().unwrap_or_default(),
            editing,
            profile.id,
            runtime,
            on_error,
        )),
        VpnProtocol::IkeV2 => Box::new(IkeV2Form::new(
            window,
            page,
            &profile.ikev2().cloned().unwrap_or_default(),
            editing,
            profile.id,
            runtime,
            on_error,
        )),
    }
}
