export const TRANSLATIONS = {
  en: {
    page_title: "Cat VPN — A clean, effortless Linux VPN manager",
    page_description:
      "A lightweight, native Linux VPN connection manager built with Rust, GTK4, and libadwaita. Supports OpenVPN, WireGuard, and IKEv2/IPsec.",
    skip_to_content: "Skip to content",
    nav_protocols: "Protocols",
    nav_features: "Features",
    nav_security: "Security",
    nav_install: "Install",
    nav_faq: "FAQ",
    aria_switch_lang: "Switch display language",
    aria_switch_theme: "Toggle light and dark theme",
    aria_preview_theme: "Preview appearance",
    aria_protocol_tabs: "Supported VPN protocols",
    aria_distro_tabs: "Linux distribution packages",
    hero_pill_tag: "Release",
    hero_release_loading: "Loading latest release…",
    hero_release_fallback: "View latest release on GitHub",
    hero_title: "A clean, effortless VPN manager for Linux.",
    hero_subtitle:
      "Connect to OpenVPN, WireGuard, and IKEv2/IPsec concurrently from one native Rust and GTK4 desktop app. Quiet, fast, and secure by default.",
    hero_cta_download: "Download for Linux",
    hero_cta_github: "View on GitHub",
    hero_meta: "Ubuntu / Debian (.deb) · Fedora (.rpm) · Arch Linux (.pkg.tar.zst) · MIT License",
    theme_light: "Light",
    theme_dark: "Dark",
    screenshot_alt_light:
      "Cat VPN light mode window showing Connected, Pinned, and Recent VPN profiles with a live traffic chart",
    screenshot_alt_dark:
      "Cat VPN dark mode window showing Connected, Pinned, and Recent VPN profiles with a live traffic chart",
    protocols_title: "Three native VPN engines, one calm workflow.",
    protocols_link: "Install Cat VPN →",
    proto_label_auth: "Authentication",
    proto_label_isolation: "Session isolation",
    proto_label_secrets: "Secret handling",
    proto_label_reliability: "Reliability",
    proto_ovpn_desc:
      "Import .ovpn profiles or create them manually. Supports username and password, client certificates, OTP, and browser-based WEB_AUTH / SAML sign-in including AWS Client VPN.",
    proto_ovpn_auth: "User/Pass, mTLS, OTP, WEB_AUTH / SAML",
    proto_ovpn_isolation: "Dedicated management socket per session",
    proto_ovpn_secrets: "OS Keyring (Secret Service) · automatic log redaction",
    proto_ovpn_reliability: "Respects server-pushed halt · live traffic sampling",
    proto_wg_desc:
      "Import .conf files or configure peers directly. Built-in routing, DNS handling, and handshake watchdog keep kernel tunnels fast and predictable.",
    proto_wg_auth: "Curve25519 private key & optional preshared key",
    proto_wg_isolation: "Per-session interface, routing table & firewall mark",
    proto_wg_secrets: "Streamed via stdin to wg setconf · zero temp key files",
    proto_wg_reliability: "Handshake watchdog · split and full-tunnel guards",
    proto_ikev2_desc:
      "Import strongSwan .sswan profiles or configure IKEv2 manually. Talks directly to charon-systemd via a pure-Rust VICI client with per-session Linux XFRM interfaces.",
    proto_ikev2_auth: "EAP-MSCHAPv2, Pre-Shared Key (PSK), Pubkey, EAP-TLS",
    proto_ikev2_isolation: "Per-session Linux XFRM interface (catipsec*) & policy routing",
    proto_ikev2_secrets: "Pushed in-memory over root-only /run/charon.vici socket",
    proto_ikev2_reliability: "System CA loading · actionable IKE failure diagnostics",
    check_multi: "Concurrent multi-session with Connected, Pinned, and Recent groups",
    check_fulltunnel: "Automatic full-tunnel conflict protection alongside split-tunnel VPNs",
    check_engines: "Built-in engine installer and repair for apt, dnf, and pacman",
    check_tray: "System tray & global menu that releases GTK memory when closed",
    check_i18n: "Instant English and Vietnamese switching without restarting",
    check_reconnect: "Drop-only auto-reconnect and independent startup retry",
    features_title: "Designed to stay out of your way.",
    features_desc:
      "Cat VPN uses native GTK4 and libadwaita widgets so it feels right at home on Linux. Live VPN IP, duration, and speed charts expand when you need them, and closing the window frees UI memory while your tunnels stay connected in the tray.",
    features_link: "Read the changelog →",
    security_title: "Privileged where needed. Never in plaintext.",
    security_desc:
      "The desktop interface runs unprivileged in your user session. Privileged network operations live inside a separate systemd helper behind PolicyKit authorization, while every password, PSK, and private key stays in your OS keyring.",
    security_link: "Inspect security architecture →",
    sec_keyring_title: "OS Keyring storage",
    sec_keyring_desc:
      "Passwords, OpenVPN private/TLS keys, WireGuard keys, and IKEv2 PSKs are saved via Secret Service (oo7), never in plaintext profile files.",
    sec_memory_title: "In-memory IPC & 0600 files",
    sec_memory_desc:
      "WireGuard streams via stdin, strongSwan talks over root-only /run/charon.vici, profiles write atomically (0600/0700), and secret buffers zeroize after use.",
    sec_polkit_title: "Scoped PolicyKit & redacted logs",
    sec_polkit_desc:
      "Engine installs use a separate admin action (manage-engines), auth signals unicast to the owning client, and exported logs strip tokens and SAML URLs.",
    install_title: "Download & install",
    install_desc:
      "Each native package installs the GTK4 app, privileged helper service, D-Bus configuration, and PolicyKit policy together.",
    install_release_notes: "Release Notes",
    tab_source: "From Source",
    install_direct_download: "Download Package",
    install_open_releases: "Open Releases",
    install_verify_title: "Verify SHA-256 checksum (optional)",
    install_requirements:
      "Requires Linux desktop with GTK 4.14+, libadwaita 1.5+, system D-Bus, PolicyKit, and a Secret Service keyring (GNOME Keyring or KWallet).",
    install_fallback_note:
      "Could not reach GitHub API right now — showing release links and standard install commands. Open Releases to pick the latest package file.",
    install_asset_missing_note:
      "This release does not attach a package for this distro yet. Open Releases to inspect available builds or build from source.",
    btn_copy: "Copy",
    btn_copied: "Copied",
    stat_engines: "Native VPN engines (OpenVPN, WireGuard, IKEv2)",
    stat_secrets: "Plaintext credentials or private keys written to profile files",
    stat_langs: "Live desktop languages (English & Tiếng Việt)",
    faq_title: "Frequently asked questions",
    faq_q1: "Does Cat VPN work with AWS Client VPN and SAML browser sign-in?",
    faq_a1:
      "Yes. Import your AWS Client VPN .ovpn profile and click Connect. Cat VPN detects OpenVPN WEB_AUTH/SAML challenges, opens your browser for sign-in, and redacts SAML tokens and URLs from connection logs.",
    faq_q2: "Can I connect to multiple VPN profiles at the same time?",
    faq_a2:
      "Yes. You can run multiple OpenVPN, WireGuard, and IKEv2/IPsec split-tunnel sessions concurrently. To avoid broken default routes, Cat VPN allows at most one active full-tunnel profile at a time.",
    faq_q3: "Where are profiles, settings, and credentials stored?",
    faq_a3:
      "Profiles live in ~/.local/share/cat-vpn/profiles/ and settings in ~/.config/cat-vpn/settings.json (respecting XDG overrides) with 0600/0700 permissions. All passwords, PSKs, and private keys live in your desktop OS keyring.",
    faq_q4: "Do I need to install OpenVPN, WireGuard, or strongSwan manually?",
    faq_a4:
      "No. Open Settings → VPN Engines inside Cat VPN to install, repair, or remove the required packages for Ubuntu/Debian (apt), Fedora (dnf), or Arch Linux (pacman) via a standard system authorization prompt.",
    faq_q5: "How do I troubleshoot a failed connection?",
    faq_a5:
      "Open Connection Logs inside the app to inspect or export redacted per-session logs prefixed with [profile #session_id]. For daemon-level diagnostics, run journalctl -u cat-vpn-helper.service.",
    footer_tagline: "A lightweight, open-source VPN connection manager for Linux desktops.",
    footer_col_download: "Download",
    footer_ubuntu: "Ubuntu / Debian",
    footer_fedora: "Fedora",
    footer_arch: "Arch Linux",
    footer_col_project: "Project",
    footer_releases: "Releases",
    footer_changelog: "Changelog",
    footer_col_support: "Support",
    footer_issues: "Issues",
    footer_license: "MIT License",
    footer_bottom: "Cat VPN · Built with Rust, GTK4, and libadwaita · Released under the MIT License.",
    badge_prerelease: "pre-release",
    badge_stable: "stable",
  },
  vi: {
    page_title: "Cat VPN — Trình quản lý VPN gọn nhẹ, tinh tế cho Linux",
    page_description:
      "Trình quản lý kết nối VPN chuẩn Linux viết bằng Rust, GTK4 và libadwaita. Hỗ trợ OpenVPN, WireGuard và IKEv2/IPsec.",
    skip_to_content: "Bỏ qua đến nội dung chính",
    nav_protocols: "Giao thức",
    nav_features: "Tính năng",
    nav_security: "Bảo mật",
    nav_install: "Cài đặt",
    nav_faq: "Hỏi đáp",
    aria_switch_lang: "Chuyển ngôn ngữ hiển thị",
    aria_switch_theme: "Chuyển giao diện sáng và tối",
    aria_preview_theme: "Chọn giao diện xem trước",
    aria_protocol_tabs: "Các giao thức VPN được hỗ trợ",
    aria_distro_tabs: "Gói cài đặt theo bản phân phối Linux",
    hero_pill_tag: "Phiên bản",
    hero_release_loading: "Đang tải bản phát hành mới nhất…",
    hero_release_fallback: "Xem bản phát hành mới nhất trên GitHub",
    hero_title: "Trình quản lý VPN gọn nhẹ, tinh tế cho Linux.",
    hero_subtitle:
      "Kết nối đồng thời OpenVPN, WireGuard và IKEv2/IPsec ngay trong một ứng dụng desktop Rust + GTK4. Nhẹ nhàng, nhanh chóng và an toàn theo mặc định.",
    hero_cta_download: "Tải cho Linux",
    hero_cta_github: "Xem trên GitHub",
    hero_meta: "Ubuntu / Debian (.deb) · Fedora (.rpm) · Arch Linux (.pkg.tar.zst) · Giấy phép MIT",
    theme_light: "Sáng",
    theme_dark: "Tối",
    screenshot_alt_light:
      "Cửa sổ Cat VPN chế độ sáng hiển thị nhóm Đã kết nối, Đã ghim, Gần đây cùng biểu đồ lưu lượng trực tiếp",
    screenshot_alt_dark:
      "Cửa sổ Cat VPN chế độ tối hiển thị nhóm Đã kết nối, Đã ghim, Gần đây cùng biểu đồ lưu lượng trực tiếp",
    protocols_title: "Ba engine VPN hệ thống, một trải nghiệm thống nhất.",
    protocols_link: "Cài đặt Cat VPN →",
    proto_label_auth: "Xác thực",
    proto_label_isolation: "Cô lập phiên",
    proto_label_secrets: "Bảo vệ khóa",
    proto_label_reliability: "Độ ổn định",
    proto_ovpn_desc:
      "Nhập tệp .ovpn hoặc cấu hình thủ công. Hỗ trợ đầy đủ tài khoản/mật khẩu, chứng chỉ client, OTP và đăng nhập trình duyệt WEB_AUTH / SAML kể cả AWS Client VPN.",
    proto_ovpn_auth: "Tài khoản/mật khẩu, mTLS, OTP, WEB_AUTH / SAML",
    proto_ovpn_isolation: "Management socket tách biệt cho từng phiên",
    proto_ovpn_secrets: "OS Keyring (Secret Service) · tự động ẩn thông tin trong log",
    proto_ovpn_reliability: "Tôn trọng lệnh halt từ server · đo lưu lượng trực tiếp",
    proto_wg_desc:
      "Nhập tệp .conf hoặc tạo peer trực tiếp. Định tuyến, xử lý DNS và watchdog kiểm tra handshake được tích hợp sẵn giúp đường hầm kernel luôn nhanh và ổn định.",
    proto_wg_auth: "Khóa riêng Curve25519 & tùy chọn preshared key",
    proto_wg_isolation: "Interface, bảng định tuyến và firewall mark riêng theo phiên",
    proto_wg_secrets: "Truyền qua stdin vào wg setconf · không tạo file khóa tạm",
    proto_wg_reliability: "Handshake watchdog · chặn xung đột full-tunnel",
    proto_ikev2_desc:
      "Nhập cấu hình strongSwan .sswan hoặc tạo IKEv2 thủ công. Giao tiếp trực tiếp với charon-systemd qua VICI thuần Rust và interface XFRM riêng cho mỗi phiên.",
    proto_ikev2_auth: "EAP-MSCHAPv2, Pre-Shared Key (PSK), Pubkey, EAP-TLS",
    proto_ikev2_isolation: "Interface Linux XFRM riêng (catipsec*) & policy routing",
    proto_ikev2_secrets: "Đẩy trực tiếp qua RAM tới socket /run/charon.vici chỉ root đọc",
    proto_ikev2_reliability: "Tự nạp CA hệ thống · chẩn đoán lỗi IKE rõ ràng",
    check_multi: "Đa phiên đồng thời với các nhóm Đã kết nối, Đã ghim và Gần đây",
    check_fulltunnel: "Tự động bảo vệ xung đột full-tunnel khi chạy kèm split-tunnel",
    check_engines: "Trình cài đặt & sửa lỗi engine tích hợp cho apt, dnf và pacman",
    check_tray: "Khay hệ thống & global menu, tự giải phóng bộ nhớ GTK khi đóng cửa sổ",
    check_i18n: "Chuyển đổi English và Tiếng Việt tức thì không cần khởi động lại",
    check_reconnect: "Chỉ tự nối lại khi rớt sau lúc đã kết nối, hỗ trợ retry lúc khởi động",
    features_title: "Thiết kế gọn gàng, không làm phiền công việc của bạn.",
    features_desc:
      "Cat VPN dùng thành phần GTK4 và libadwaita chuẩn hệ thống nên hòa hợp tự nhiên với desktop Linux. VPN IP, thời lượng và biểu đồ tốc độ chỉ mở ra khi cần, còn khi đóng cửa sổ xuống tray thì bộ nhớ giao diện được giải phóng trong khi kết nối vẫn giữ nguyên.",
    features_link: "Xem lịch sử thay đổi →",
    security_title: "Phân quyền chặt chẽ. Không bao giờ lưu khóa dạng thuần.",
    security_desc:
      "Giao diện desktop chạy không đặc quyền trong phiên người dùng. Mọi thao tác mạng cấp hệ thống được cô lập trong dịch vụ systemd riêng phía sau PolicyKit, còn mật khẩu, PSK và khóa riêng đều nằm trong OS Keyring.",
    security_link: "Xem kiến trúc bảo mật →",
    sec_keyring_title: "Lưu trữ trong OS Keyring",
    sec_keyring_desc:
      "Mật khẩu, khóa riêng/TLS OpenVPN, khóa WireGuard và PSK/khóa IKEv2 được lưu qua Secret Service (oo7), tuyệt đối không ghi ra tệp profile JSON thuần.",
    sec_memory_title: "Truyền qua RAM & tệp quyền 0600",
    sec_memory_desc:
      "WireGuard truyền qua stdin, strongSwan đi qua socket /run/charon.vici chỉ root truy cập, profile ghi nguyên tử (0600/0700) và bộ đệm bí mật được xóa sạch sau khi dùng.",
    sec_polkit_title: "Tách quyền PolicyKit & tự ẩn log nhạy cảm",
    sec_polkit_desc:
      "Cài engine dùng quyền quản trị riêng (manage-engines), tín hiệu xác thực gửi unicast đúng client sở hữu và log xuất ra tự động che token cùng URL SAML.",
    install_title: "Tải xuống & cài đặt",
    install_desc:
      "Mỗi gói cài đặt native tích hợp sẵn ứng dụng GTK4, dịch vụ helper hệ thống, cấu hình D-Bus và chính sách PolicyKit.",
    install_release_notes: "Ghi chú phát hành",
    tab_source: "Từ mã nguồn",
    install_direct_download: "Tải gói cài đặt",
    install_open_releases: "Mở trang Releases",
    install_verify_title: "Kiểm tra mã băm SHA-256 (tùy chọn)",
    install_requirements:
      "Yêu cầu desktop Linux có GTK 4.14+, libadwaita 1.5+, system D-Bus, PolicyKit và Secret Service keyring (GNOME Keyring hoặc KWallet).",
    install_fallback_note:
      "Hiện chưa truy vấn được GitHub API — đang hiển thị liên kết tải và câu lệnh mẫu. Mở trang Releases để chọn đúng tệp mới nhất.",
    install_asset_missing_note:
      "Bản phát hành này chưa đính kèm gói cho distro này. Hãy mở trang Releases để xem các bản dựng sẵn hoặc build từ mã nguồn.",
    btn_copy: "Sao chép",
    btn_copied: "Đã chép",
    stat_engines: "Engine VPN chuẩn hệ thống (OpenVPN, WireGuard, IKEv2)",
    stat_secrets: "Mật khẩu hay khóa riêng lưu dạng thuần trong tệp profile",
    stat_langs: "Ngôn ngữ chuyển đổi trực tiếp (English & Tiếng Việt)",
    faq_title: "Câu hỏi thường gặp",
    faq_q1: "Cat VPN có dùng được với AWS Client VPN và đăng nhập SAML qua trình duyệt không?",
    faq_a1:
      "Có. Bạn chỉ cần nhập tệp .ovpn của AWS Client VPN rồi nhấn Kết nối. Cat VPN tự nhận yêu cầu WEB_AUTH/SAML của OpenVPN, mở trình duyệt để xác thực và ẩn toàn bộ token/URL SAML khỏi nhật ký.",
    faq_q2: "Có thể kết nối nhiều profile VPN cùng lúc không?",
    faq_a2:
      "Có. Bạn có thể chạy đồng thời nhiều phiên OpenVPN, WireGuard và IKEv2/IPsec dạng split-tunnel. Để tránh xung đột default route, Cat VPN chỉ cho phép tối đa một phiên full-tunnel hoạt động cùng lúc.",
    faq_q3: "Profile, cài đặt và mật khẩu được lưu ở đâu?",
    faq_a3:
      "Profile lưu tại ~/.local/share/cat-vpn/profiles/ và cài đặt tại ~/.config/cat-vpn/settings.json (tôn trọng biến XDG) với quyền 0600/0700. Toàn bộ mật khẩu, PSK và khóa riêng nằm trong OS Keyring của desktop.",
    faq_q4: "Có cần tự cài tay OpenVPN, WireGuard hay strongSwan trước không?",
    faq_a4:
      "Không bắt buộc. Bạn có thể vào Cài đặt → VPN Engines ngay trong Cat VPN để cài mới, sửa lỗi hoặc gỡ gói tương ứng cho Ubuntu/Debian (apt), Fedora (dnf) hoặc Arch Linux (pacman).",
    faq_q5: "Làm sao để kiểm tra log khi kết nối gặp lỗi?",
    faq_a5:
      "Mở mục Nhật ký kết nối trong ứng dụng để xem hoặc xuất log đã ẩn thông tin nhạy cảm (gắn nhãn [profile #session_id]). Để xem log dịch vụ hệ thống, chạy journalctl -u cat-vpn-helper.service.",
    footer_tagline: "Trình quản lý kết nối VPN mã nguồn mở gọn nhẹ cho desktop Linux.",
    footer_col_download: "Tải xuống",
    footer_ubuntu: "Ubuntu / Debian",
    footer_fedora: "Fedora",
    footer_arch: "Arch Linux",
    footer_col_project: "Dự án",
    footer_releases: "Phát hành",
    footer_changelog: "Lịch sử thay đổi",
    footer_col_support: "Hỗ trợ",
    footer_issues: "Báo lỗi",
    footer_license: "Giấy phép MIT",
    footer_bottom: "Cat VPN · Xây dựng với Rust, GTK4 và libadwaita · Phát hành theo giấy phép MIT.",
    badge_prerelease: "bản thử nghiệm",
    badge_stable: "ổn định",
  },
};

export function detectInitialLang() {
  try {
    const saved = localStorage.getItem("cat-vpn-lang");
    if (saved === "en" || saved === "vi") {
      return saved;
    }
  } catch (_) {}
  const browserLang = (navigator.language || "en").toLowerCase();
  return browserLang.startsWith("vi") ? "vi" : "en";
}

export function t(lang, key) {
  const catalog = TRANSLATIONS[lang] || TRANSLATIONS.en;
  return catalog[key] ?? TRANSLATIONS.en[key] ?? key;
}

export function applyLanguage(lang) {
  const safeLang = lang === "vi" ? "vi" : "en";
  document.documentElement.lang = safeLang;
  document.title = t(safeLang, "page_title");

  const metaDesc = document.querySelector('meta[name="description"]');
  if (metaDesc) {
    metaDesc.setAttribute("content", t(safeLang, "page_description"));
  }

  for (const el of document.querySelectorAll("[data-i18n]")) {
    const key = el.getAttribute("data-i18n");
    if (key) {
      el.textContent = t(safeLang, key);
    }
  }

  for (const el of document.querySelectorAll("[data-i18n-aria]")) {
    const key = el.getAttribute("data-i18n-aria");
    if (key) {
      el.setAttribute("aria-label", t(safeLang, key));
    }
  }

  const langLabel = document.getElementById("lang-label");
  if (langLabel) {
    langLabel.textContent = safeLang === "vi" ? "EN" : "VI";
  }

  try {
    localStorage.setItem("cat-vpn-lang", safeLang);
  } catch (_) {}

  return safeLang;
}
