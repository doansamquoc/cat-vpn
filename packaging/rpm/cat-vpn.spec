%global debug_package %{nil}

%{!?cat_vpn_version: %define cat_vpn_version 0.1.0~beta.202612191200}
%{!?cat_vpn_release: %define cat_vpn_release 1}
%{!?cat_vpn_target_dir: %define cat_vpn_target_dir target/release}

Name:           cat-vpn
Version:        %{cat_vpn_version}
Release:        %{cat_vpn_release}%{?dist}
Summary:        Lightweight GTK4 + Libadwaita VPN client for OpenVPN and WireGuard

License:        MIT
URL:            https://github.com/cat-vpn/cat-vpn

Requires:       gtk4 >= 4.14
Requires:       libadwaita >= 1.5
Requires:       librsvg2
Requires:       polkit
Requires:       xdg-utils
Suggests:       openvpn >= 2.6
Suggests:       wireguard-tools
Suggests:       iproute

%description
Cat VPN is a lightweight graphical VPN connection manager for Linux built with
Rust, GTK4, and libadwaita. It supports OpenVPN 2.6+ (including WEB_AUTH/SAML,
OTP, and mTLS) and WireGuard through a PolicyKit-authorized helper daemon.

%install
rm -rf %{buildroot}
install -Dm755 "%{_sourcedir}/%{cat_vpn_target_dir}/cat-vpn" "%{buildroot}%{_bindir}/cat-vpn"
install -Dm755 "%{_sourcedir}/%{cat_vpn_target_dir}/cat-vpn-helper" "%{buildroot}/usr/lib/cat-vpn/cat-vpn-helper"
install -Dm755 "%{_sourcedir}/packaging/cat-vpn-dns-hook.sh" "%{buildroot}/usr/lib/cat-vpn/cat-vpn-dns-hook.sh"
install -Dm644 "%{_sourcedir}/packaging/io.github.catvpn.desktop" "%{buildroot}%{_datadir}/applications/io.github.catvpn.desktop"
install -Dm644 "%{_sourcedir}/assets/icons/icon.svg" "%{buildroot}%{_datadir}/icons/hicolor/scalable/apps/io.github.catvpn.svg"
install -Dm644 "%{_sourcedir}/assets/icons/tray-connected.svg" "%{buildroot}%{_datadir}/icons/hicolor/scalable/apps/cat-vpn-tray-connected.svg"
install -Dm644 "%{_sourcedir}/assets/icons/tray-connecting.svg" "%{buildroot}%{_datadir}/icons/hicolor/scalable/apps/cat-vpn-tray-connecting.svg"
install -Dm644 "%{_sourcedir}/assets/icons/tray.svg" "%{buildroot}%{_datadir}/icons/hicolor/scalable/apps/cat-vpn-tray.svg"
install -Dm644 "%{_sourcedir}/assets/icons/tray-connected-dark.svg" "%{buildroot}%{_datadir}/icons/hicolor/scalable/apps/cat-vpn-tray-connected-dark.svg"
install -Dm644 "%{_sourcedir}/assets/icons/tray-connecting-dark.svg" "%{buildroot}%{_datadir}/icons/hicolor/scalable/apps/cat-vpn-tray-connecting-dark.svg"
install -Dm644 "%{_sourcedir}/assets/icons/tray-dark.svg" "%{buildroot}%{_datadir}/icons/hicolor/scalable/apps/cat-vpn-tray-dark.svg"
install -Dm644 "%{_sourcedir}/assets/icons/tray-symbolic.svg" "%{buildroot}%{_datadir}/icons/hicolor/symbolic/apps/cat-vpn-tray-symbolic.svg"
install -Dm644 "%{_sourcedir}/assets/icons/tray-connecting-symbolic.svg" "%{buildroot}%{_datadir}/icons/hicolor/symbolic/apps/cat-vpn-tray-connecting-symbolic.svg"
install -Dm644 "%{_sourcedir}/assets/icons/tray-connected-symbolic.svg" "%{buildroot}%{_datadir}/icons/hicolor/symbolic/apps/cat-vpn-tray-connected-symbolic.svg"
install -Dm644 "%{_sourcedir}/packaging/io.github.catvpn.Helper.conf" "%{buildroot}%{_datadir}/dbus-1/system.d/io.github.catvpn.Helper.conf"
install -Dm644 "%{_sourcedir}/packaging/io.github.catvpn.Helper.service" "%{buildroot}%{_datadir}/dbus-1/system-services/io.github.catvpn.Helper.service"
install -Dm644 "%{_sourcedir}/packaging/cat-vpn-helper.service" "%{buildroot}/usr/lib/systemd/system/cat-vpn-helper.service"
install -Dm644 "%{_sourcedir}/packaging/io.github.catvpn.policy" "%{buildroot}%{_datadir}/polkit-1/actions/io.github.catvpn.policy"
install -Dm644 "%{_sourcedir}/LICENSE" "%{buildroot}%{_licensedir}/%{name}/LICENSE"

%post
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl reload dbus.service >/dev/null 2>&1 || true
    systemctl try-restart cat-vpn-helper.service >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor >/dev/null 2>&1 || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q >/dev/null 2>&1 || true
fi

%preun
if command -v systemctl >/dev/null 2>&1; then
    systemctl stop cat-vpn-helper.service >/dev/null 2>&1 || true
fi

%files
%license %{_licensedir}/%{name}/LICENSE
%{_bindir}/cat-vpn
/usr/lib/cat-vpn/cat-vpn-helper
/usr/lib/cat-vpn/cat-vpn-dns-hook.sh
%{_datadir}/applications/io.github.catvpn.desktop
%{_datadir}/icons/hicolor/scalable/apps/io.github.catvpn.svg
%{_datadir}/icons/hicolor/scalable/apps/cat-vpn-tray*.svg
%{_datadir}/icons/hicolor/symbolic/apps/cat-vpn-tray*.svg
%{_datadir}/dbus-1/system.d/io.github.catvpn.Helper.conf
%{_datadir}/dbus-1/system-services/io.github.catvpn.Helper.service
/usr/lib/systemd/system/cat-vpn-helper.service
%{_datadir}/polkit-1/actions/io.github.catvpn.policy

%changelog
* Sun Dec 20 2026 Cat VPN Contributors <dev@cat-vpn.local> - 0.1.0~beta.202612201055-1
- Add multi-protocol architecture, WireGuard backend, stability hardening, and Fedora RPM packaging.
