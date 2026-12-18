// Preferences (the collapsed nav, the lens tabs a person added) live in one cookie rather than
// localStorage: the dashboard listens on a new port each launch, localStorage belongs to one
// origin, port included, and cookies belong to the host. Any page on 127.0.0.1 can read or set it,
// so it holds only choices, never anything secret, and every reader checks what it reads.
const prefsCookieName = "beacon_ui";
const prefsMaxAgeSeconds = 400 * 24 * 60 * 60;
const prefsMaxBytes = 2048;

function readPrefs() {
  try {
    for (const part of document.cookie.split(";")) {
      const [name, ...rest] = part.trim().split("=");
      if (name !== prefsCookieName) continue;
      const value = JSON.parse(decodeURIComponent(rest.join("=")));
      return value && typeof value === "object" && !Array.isArray(value) ? value : {};
    }
  } catch (_) {
    // A cookie this page cannot read is treated as no preferences.
  }
  return {};
}

// readPref returns a preference, falling back to what an earlier dashboard kept in localStorage
// on its fixed port.
function readPref(key, legacyKey) {
  const prefs = readPrefs();
  if (Object.prototype.hasOwnProperty.call(prefs, key)) return prefs[key];
  try {
    const legacy = localStorage.getItem(legacyKey);
    return legacy === null ? undefined : JSON.parse(legacy);
  } catch (_) {
    return undefined;
  }
}

function writePref(key, value) {
  try {
    const prefs = readPrefs();
    prefs[key] = value;
    const encoded = encodeURIComponent(JSON.stringify(prefs));
    if (encoded.length > prefsMaxBytes) return;
    document.cookie = `${prefsCookieName}=${encoded}; Path=/; Max-Age=${prefsMaxAgeSeconds}; SameSite=Strict`;
  } catch (_) {
    // Remembering a choice is a convenience; a browser without cookies still works.
  }
}

// The lens catalog and the session tab bar share one browser preference.
const lensAddedStorageKey = "beacon.dashboard.lenses";
function readAddedLenses() {
  const value = readPref("lenses", lensAddedStorageKey);
  return Array.isArray(value) ? value.filter((id) => typeof id === "string") : [];
}

function writeAddedLenses(ids) {
  writePref("lenses", ids);
}

// Run before first paint. Storage can be unavailable in private browsing.
(() => {
  const navCollapsedStorageKey = "beacon.dashboard.navCollapsed";
  const mobile = matchMedia("(max-width: 980px)");
  function read(key) {
    try { return localStorage.getItem(key); } catch { return null; }
  }
  function save(key, value) {
    try { localStorage.setItem(key, value); } catch { /* session only */ }
  }
  const saved = read("beacon.dashboard.theme");
  if (saved === "light" || saved === "dark") document.documentElement.dataset.theme = saved;

  function setupNavCollapse() {
    const nav = document.querySelector(".nav-toggle");
    if (!nav) return;
    let button = document.querySelector(".nav-collapse");
    if (!button) {
      button = document.createElement("button");
      button.type = "button";
      button.className = "nav-collapse";
      button.textContent = "\u2039";
      nav.append(button);
    }

    const apply = (collapsed) => {
      document.body.classList.toggle("nav-collapsed", collapsed && !mobile.matches);
      button.setAttribute("aria-expanded", collapsed ? "false" : "true");
      button.setAttribute("aria-label", collapsed ? "Expand navigation" : "Collapse navigation");
      button.setAttribute("title", collapsed ? "Expand navigation" : "Collapse navigation");
    };

    const collapsedPreference = () => readPref("nav_collapsed", navCollapsedStorageKey) === 1;
    apply(collapsedPreference());
    mobile.addEventListener("change", () => apply(collapsedPreference()));
    button.addEventListener("click", () => {
      const collapsed = !document.body.classList.contains("nav-collapsed");
      writePref("nav_collapsed", collapsed ? 1 : 0);
      apply(collapsed);
    });
  }

  const themeStorageKey = "beacon.dashboard.theme";
  const themeIcons = {
    light: `<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/></svg>`,
    dark: `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>`,
  };

  // The theme follows the system until the person picks one; styles.css reads
  // data-theme through color-scheme and light-dark(). theme.js applies a saved
  // choice in <head>, before first paint.
  function setupThemeToggle() {
    const root = document.documentElement;
    const system = matchMedia("(prefers-color-scheme: dark)");
    const nav = document.querySelector(".nav-toggle");
    if (!nav) return;
    const button = document.createElement("button");
    button.type = "button";
    button.className = "theme-toggle";
    nav.append(button);

    const isDark = () => (root.dataset.theme || (system.matches ? "dark" : "light")) === "dark";
    const render = () => {
      const next = isDark() ? "light" : "dark";
      button.innerHTML = themeIcons[next];
      button.setAttribute("aria-label", `Switch to ${next} theme`);
      button.title = `Switch to ${next} theme`;
    };
    render();
    system.addEventListener("change", render);
    button.addEventListener("click", () => {
      root.dataset.theme = isDark() ? "light" : "dark";
      save(themeStorageKey, root.dataset.theme);
      render();
    });
  }

  function setupMenu(nav) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "menu-toggle";
    button.setAttribute("aria-controls", "dashboard-menu");
    nav.id = "dashboard-menu";
    nav.before(button);
    const current = nav.querySelector('[aria-current="page"], .active');
    button.textContent = current?.textContent.trim() || "Menu";
    for (const item of nav.querySelectorAll("a, .srv-signout")) {
      item.title = item.textContent.trim();
      item.setAttribute("aria-label", item.title);
    }
    function toggle(open) {
      nav.classList.toggle("menu-open", open);
      button.setAttribute("aria-expanded", String(open));
      button.setAttribute("aria-label", (open ? "Close" : "Open") + " navigation");
      if (open) nav.querySelector("a")?.focus();
    }
    toggle(false);
    button.onclick = () => toggle(!nav.classList.contains("menu-open"));
    document.addEventListener("keydown", event => {
      if (event.key === "Escape" && nav.classList.contains("menu-open")) {
        toggle(false);
        button.focus();
      }
    });
    const closeOutside = event => {
      if (!nav.contains(event.target) && !button.contains(event.target)) toggle(false);
    };
    document.addEventListener("click", closeOutside);
    document.addEventListener("focusin", closeOutside);
    mobile.addEventListener("change", () => toggle(false));
  }

  document.addEventListener("DOMContentLoaded", () => {
    const nav = document.querySelector(".nav-toggle");
    if (!nav) return;
    const main = document.querySelector("main");
    if (main && document.body.dataset.page !== "tokens") {
      const skip = document.createElement("a");
      skip.className = "skip-nav";
      skip.textContent = "Skip to content";
      skip.onclick = event => {
        // Keep the current hash, which may identify a rule or session tab.
        event.preventDefault();
        main.focus();
      };
      main.id ||= "main-content";
      skip.href = "#" + main.id;
      main.tabIndex = -1;
      document.body.prepend(skip);
    }
    setupNavCollapse();
    setupThemeToggle();
    setupMenu(nav);
  });
})();
