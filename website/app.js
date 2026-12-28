import { applyLanguage, detectInitialLang, t } from "./i18n.js";

const REPO = "doansamquoc/cat-vpn";
const RELEASES_PAGE = `https://github.com/${REPO}/releases`;
const RELEASES_API = `https://api.github.com/repos/${REPO}/releases?per_page=10`;
const CACHE_KEY = "cat-vpn-release-cache-v1";
const CACHE_TTL_MS = 10 * 60 * 1000;

const SCREENSHOTS = {
  light: "./assets/screenshots/dashboard-light.png",
  dark: "./assets/screenshots/dashboard-dark.png",
};

const PROTOCOLS = {
  ovpn: {
    title: "OpenVPN 2.6+",
    ext: ".ovpn",
    descKey: "proto_ovpn_desc",
    authKey: "proto_ovpn_auth",
    isolationKey: "proto_ovpn_isolation",
    secretsKey: "proto_ovpn_secrets",
    reliabilityKey: "proto_ovpn_reliability",
  },
  wg: {
    title: "WireGuard",
    ext: ".conf",
    descKey: "proto_wg_desc",
    authKey: "proto_wg_auth",
    isolationKey: "proto_wg_isolation",
    secretsKey: "proto_wg_secrets",
    reliabilityKey: "proto_wg_reliability",
  },
  ikev2: {
    title: "IKEv2 / IPsec",
    ext: ".sswan",
    descKey: "proto_ikev2_desc",
    authKey: "proto_ikev2_auth",
    isolationKey: "proto_ikev2_isolation",
    secretsKey: "proto_ikev2_secrets",
    reliabilityKey: "proto_ikev2_reliability",
  },
};

const DISTRO_CONFIG = {
  deb: {
    caption: "ubuntu-debian.sh",
    ext: ".deb",
    fallbackFile: "cat-vpn_<version>_amd64.deb",
    installCmd: (file) => `sudo apt install ./${file}`,
  },
  rpm: {
    caption: "fedora.sh",
    ext: ".rpm",
    fallbackFile: "cat-vpn-<version>.x86_64.rpm",
    installCmd: (file) => `sudo dnf install ./${file}`,
  },
  arch: {
    caption: "arch-linux.sh",
    ext: ".pkg.tar.zst",
    fallbackFile: "cat-vpn-<version>-x86_64.pkg.tar.zst",
    installCmd: (file) => `sudo pacman -U ./${file}`,
  },
  source: {
    caption: "build-from-source.sh",
    ext: null,
    fallbackFile: null,
    installCmd: () =>
      [
        `git clone https://github.com/${REPO}.git`,
        "cd cat-vpn",
        "sudo apt install build-essential pkg-config libgtk-4-dev libadwaita-1-dev",
        "cargo build --workspace --release",
      ].join("\n"),
  },
};

const state = {
  lang: detectInitialLang(),
  theme: document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light",
  proto: "ovpn",
  distro: "deb",
  release: null,
  releaseFailed: false,
};

function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return "";
  const units = ["B", "KB", "MB", "GB"];
  let value = bytes;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  return `${value.toFixed(value >= 10 || idx === 0 ? 0 : 1)} ${units[idx]}`;
}

function formatDate(iso, lang) {
  if (!iso) return "";
  try {
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) return "";
    return new Intl.DateTimeFormat(lang === "vi" ? "vi-VN" : "en-US", {
      year: "numeric",
      month: "short",
      day: "numeric",
    }).format(date);
  } catch (_) {
    return "";
  }
}

function applyTheme(theme) {
  const safeTheme = theme === "dark" ? "dark" : "light";
  state.theme = safeTheme;
  document.documentElement.setAttribute("data-theme", safeTheme);

  const metaTheme = document.querySelector('meta[name="theme-color"]');
  if (metaTheme) {
    metaTheme.setAttribute("content", safeTheme === "dark" ? "#1c1c1d" : "#ffffff");
  }

  const screenshot = document.getElementById("hero-screenshot");
  if (screenshot) {
    screenshot.src = SCREENSHOTS[safeTheme];
    screenshot.alt = t(
      state.lang,
      safeTheme === "dark" ? "screenshot_alt_dark" : "screenshot_alt_light",
    );
  }

  for (const btn of document.querySelectorAll("[data-theme-choice]")) {
    const choice = btn.getAttribute("data-theme-choice");
    const active = choice === safeTheme;
    btn.classList.toggle("is-active", active);
    btn.setAttribute("aria-pressed", String(active));
  }

  try {
    localStorage.setItem("cat-vpn-theme", safeTheme);
  } catch (_) {}
}

function renderProtocolPanel() {
  const cfg = PROTOCOLS[state.proto] || PROTOCOLS.ovpn;
  const panel = document.getElementById("proto-panel");
  const copyEl = document.getElementById("proto-copy");
  const titleEl = document.getElementById("proto-sheet-title");
  const extEl = document.getElementById("proto-sheet-ext");
  const authEl = document.getElementById("proto-sheet-auth");
  const isoEl = document.getElementById("proto-sheet-isolation");
  const secEl = document.getElementById("proto-sheet-secrets");
  const relEl = document.getElementById("proto-sheet-reliability");

  if (panel) panel.setAttribute("aria-labelledby", `proto-tab-${state.proto}`);
  if (copyEl) copyEl.textContent = t(state.lang, cfg.descKey);
  if (titleEl) titleEl.textContent = cfg.title;
  if (extEl) extEl.textContent = cfg.ext;
  if (authEl) authEl.textContent = t(state.lang, cfg.authKey);
  if (isoEl) isoEl.textContent = t(state.lang, cfg.isolationKey);
  if (secEl) secEl.textContent = t(state.lang, cfg.secretsKey);
  if (relEl) relEl.textContent = t(state.lang, cfg.reliabilityKey);

  for (const tab of document.querySelectorAll("[data-proto]")) {
    const active = tab.getAttribute("data-proto") === state.proto;
    tab.classList.toggle("is-active", active);
    tab.setAttribute("aria-selected", String(active));
    tab.tabIndex = active ? 0 : -1;
  }
}

function findAsset(release, ext) {
  if (!release || !Array.isArray(release.assets) || !ext) return null;
  return (
    release.assets.find(
      (asset) =>
        typeof asset.name === "string" &&
        asset.name.endsWith(ext) &&
        typeof asset.browser_download_url === "string",
    ) || null
  );
}

function findChecksumsAsset(release) {
  if (!release || !Array.isArray(release.assets)) return null;
  return (
    release.assets.find(
      (asset) =>
        typeof asset.name === "string" &&
        asset.name.toUpperCase().includes("SHA256SUMS") &&
        typeof asset.browser_download_url === "string",
    ) || null
  );
}

function renderReleaseHeader() {
  const pill = document.getElementById("hero-release-pill");
  const pillText = document.getElementById("hero-release-text");
  const versionEl = document.getElementById("release-version");
  const badgeEl = document.getElementById("release-badge");
  const dateEl = document.getElementById("release-date");
  const notesLink = document.getElementById("release-notes-link");
  const checksumsLink = document.getElementById("checksums-link");

  if (!state.release) {
    if (pill) pill.href = RELEASES_PAGE;
    if (pillText) {
      pillText.textContent = t(
        state.lang,
        state.releaseFailed ? "hero_release_fallback" : "hero_release_loading",
      );
    }
    if (versionEl) versionEl.textContent = "GitHub Releases";
    if (badgeEl) badgeEl.hidden = true;
    if (dateEl) dateEl.textContent = "";
    if (notesLink) notesLink.href = RELEASES_PAGE;
    if (checksumsLink) checksumsLink.href = RELEASES_PAGE;
    return;
  }

  const tag = state.release.tag_name || "Latest";
  const releaseUrl = state.release.html_url || RELEASES_PAGE;
  const checksums = findChecksumsAsset(state.release);

  if (pill) pill.href = releaseUrl;
  if (pillText) pillText.textContent = tag;
  if (versionEl) versionEl.textContent = tag;
  if (badgeEl) {
    badgeEl.hidden = false;
    badgeEl.textContent = t(
      state.lang,
      state.release.prerelease ? "badge_prerelease" : "badge_stable",
    );
  }
  if (dateEl) dateEl.textContent = formatDate(state.release.published_at, state.lang);
  if (notesLink) notesLink.href = releaseUrl;
  if (checksumsLink) checksumsLink.href = checksums ? checksums.browser_download_url : releaseUrl;
}

function renderInstallPanel() {
  const cfg = DISTRO_CONFIG[state.distro] || DISTRO_CONFIG.deb;
  const panel = document.getElementById("panel-install");
  const downloadRow = document.getElementById("download-row");
  const filenameEl = document.getElementById("download-filename");
  const sizeEl = document.getElementById("download-size");
  const downloadBtn = document.getElementById("download-asset-btn");
  const terminalCaption = document.getElementById("terminal-caption");
  const installCmdEl = document.getElementById("install-command");
  const verifyBlock = document.getElementById("verify-block");
  const verifyCmdEl = document.getElementById("verify-command");
  const noteEl = document.getElementById("release-status-note");

  if (panel) panel.setAttribute("aria-labelledby", `tab-${state.distro}`);
  if (terminalCaption) terminalCaption.textContent = cfg.caption;

  for (const tab of document.querySelectorAll("[data-distro]")) {
    const active = tab.getAttribute("data-distro") === state.distro;
    tab.classList.toggle("is-active", active);
    tab.setAttribute("aria-selected", String(active));
    tab.tabIndex = active ? 0 : -1;
  }

  if (state.distro === "source") {
    if (downloadRow) downloadRow.hidden = true;
    if (verifyBlock) verifyBlock.hidden = true;
    if (installCmdEl) installCmdEl.textContent = cfg.installCmd();
    if (noteEl) noteEl.textContent = t(state.lang, "install_requirements");
    return;
  }

  const asset = findAsset(state.release, cfg.ext);
  const checksums = findChecksumsAsset(state.release);
  const releaseUrl = (state.release && state.release.html_url) || RELEASES_PAGE;

  if (downloadRow) downloadRow.hidden = false;

  if (asset) {
    if (filenameEl) filenameEl.textContent = asset.name;
    if (sizeEl) sizeEl.textContent = formatBytes(asset.size);
    if (downloadBtn) {
      downloadBtn.href = asset.browser_download_url;
      downloadBtn.textContent = t(state.lang, "install_direct_download");
    }
    if (installCmdEl) {
      installCmdEl.textContent = [
        `curl -fLO "${asset.browser_download_url}"`,
        cfg.installCmd(asset.name),
      ].join("\n");
    }
    if (verifyBlock && verifyCmdEl) {
      if (checksums) {
        verifyBlock.hidden = false;
        verifyCmdEl.textContent = [
          `curl -fLO "${checksums.browser_download_url}"`,
          `sha256sum --ignore-missing -c ${checksums.name}`,
        ].join("\n");
      } else {
        verifyBlock.hidden = true;
      }
    }
    if (noteEl) noteEl.textContent = t(state.lang, "install_requirements");
    return;
  }

  if (filenameEl) filenameEl.textContent = cfg.fallbackFile;
  if (sizeEl) sizeEl.textContent = "";
  if (downloadBtn) {
    downloadBtn.href = releaseUrl;
    downloadBtn.textContent = t(state.lang, "install_open_releases");
  }
  if (installCmdEl) {
    installCmdEl.textContent = [
      `# Download ${cfg.ext} from ${releaseUrl}`,
      cfg.installCmd(cfg.fallbackFile),
    ].join("\n");
  }
  if (verifyBlock) verifyBlock.hidden = true;
  if (noteEl) {
    noteEl.textContent = t(
      state.lang,
      state.release && !state.releaseFailed
        ? "install_asset_missing_note"
        : state.releaseFailed
          ? "install_fallback_note"
          : "install_requirements",
    );
  }
}

function pickBestRelease(releases) {
  if (!Array.isArray(releases)) return null;
  const published = releases.filter((r) => r && !r.draft);
  if (published.length === 0) return null;

  const withPackages = published.find(
    (r) =>
      Array.isArray(r.assets) &&
      r.assets.some(
        (a) =>
          typeof a.name === "string" &&
          (a.name.endsWith(".deb") ||
            a.name.endsWith(".rpm") ||
            a.name.endsWith(".pkg.tar.zst")),
      ),
  );
  return withPackages || published[0];
}

function readCachedRelease() {
  try {
    const raw = sessionStorage.getItem(CACHE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (parsed && Date.now() - parsed.ts < CACHE_TTL_MS && parsed.release) {
      return parsed.release;
    }
  } catch (_) {}
  return null;
}

function writeCachedRelease(release) {
  try {
    sessionStorage.setItem(CACHE_KEY, JSON.stringify({ ts: Date.now(), release }));
  } catch (_) {}
}

async function loadLatestRelease() {
  const cached = readCachedRelease();
  if (cached) {
    state.release = cached;
    renderReleaseHeader();
    renderInstallPanel();
    return;
  }

  try {
    const response = await fetch(RELEASES_API, {
      headers: { Accept: "application/vnd.github+json" },
    });
    if (!response.ok) {
      throw new Error(`GitHub API HTTP ${response.status}`);
    }
    const list = await response.json();
    const best = pickBestRelease(list);
    if (!best) {
      throw new Error("No published releases found");
    }
    state.release = best;
    state.releaseFailed = false;
    writeCachedRelease(best);
  } catch (_) {
    state.releaseFailed = true;
  }

  renderReleaseHeader();
  renderInstallPanel();
}

async function copyText(text) {
  if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
    await navigator.clipboard.writeText(text);
    return;
  }
  const area = document.createElement("textarea");
  area.value = text;
  area.setAttribute("readonly", "");
  area.style.position = "fixed";
  area.style.opacity = "0";
  document.body.appendChild(area);
  area.select();
  document.execCommand("copy");
  document.body.removeChild(area);
}

function bindTabGroup(selector, attr, onChange) {
  const tabs = Array.from(document.querySelectorAll(selector));
  tabs.forEach((tab, index) => {
    tab.addEventListener("click", () => {
      const value = tab.getAttribute(attr);
      if (value) onChange(value);
    });
    tab.addEventListener("keydown", (event) => {
      let next = null;
      if (event.key === "ArrowRight") next = (index + 1) % tabs.length;
      else if (event.key === "ArrowLeft") next = (index - 1 + tabs.length) % tabs.length;
      else if (event.key === "Home") next = 0;
      else if (event.key === "End") next = tabs.length - 1;
      if (next !== null) {
        event.preventDefault();
        tabs[next].focus();
        const value = tabs[next].getAttribute(attr);
        if (value) onChange(value);
      }
    });
  });
}

function setupControls() {
  const header = document.getElementById("site-header");
  if (header) {
    const syncScroll = () => header.classList.toggle("is-scrolled", window.scrollY > 4);
    syncScroll();
    window.addEventListener("scroll", syncScroll, { passive: true });
  }

  const langToggle = document.getElementById("lang-toggle");
  if (langToggle) {
    langToggle.addEventListener("click", () => {
      state.lang = applyLanguage(state.lang === "vi" ? "en" : "vi");
      applyTheme(state.theme);
      renderProtocolPanel();
      renderReleaseHeader();
      renderInstallPanel();
    });
  }

  const themeToggle = document.getElementById("theme-toggle");
  if (themeToggle) {
    themeToggle.addEventListener("click", () => {
      applyTheme(state.theme === "dark" ? "light" : "dark");
    });
  }

  for (const btn of document.querySelectorAll("[data-theme-choice]")) {
    btn.addEventListener("click", () => {
      applyTheme(btn.getAttribute("data-theme-choice"));
    });
  }

  bindTabGroup("[data-proto]", "data-proto", (proto) => {
    state.proto = proto;
    renderProtocolPanel();
  });

  bindTabGroup("[data-distro]", "data-distro", (distro) => {
    state.distro = distro;
    renderInstallPanel();
  });

  for (const btn of document.querySelectorAll("[data-copy-target]")) {
    let resetTimer = null;
    btn.addEventListener("click", async () => {
      const targetId = btn.getAttribute("data-copy-target");
      const target = targetId ? document.getElementById(targetId) : null;
      if (!target || !target.textContent) return;

      try {
        await copyText(target.textContent);
        const label = btn.querySelector("span");
        if (label) label.textContent = t(state.lang, "btn_copied");
        btn.classList.add("is-copied");
        if (resetTimer) clearTimeout(resetTimer);
        resetTimer = setTimeout(() => {
          if (label) label.textContent = t(state.lang, "btn_copy");
          btn.classList.remove("is-copied");
        }, 1600);
      } catch (_) {}
    });
  }
}

function init() {
  state.lang = applyLanguage(state.lang);
  applyTheme(state.theme);
  setupControls();
  renderProtocolPanel();
  renderReleaseHeader();
  renderInstallPanel();
  loadLatestRelease();
}

init();
