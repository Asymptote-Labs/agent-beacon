const state = {
  status: null,
  summary: null,
  events: [],
  sessions: [],
  sessionPage: Math.max(1, parseInt(new URLSearchParams(location.search).get("page"), 10) || 1),
  eventPage: 1,
  workPage: 1,
  sessionResult: null,
  sessionDetail: null,
  inventory: null,
  loading: false,
  error: null,
  lastDetectionHashScroll: "",
  findings: [],
  findingsRules: null,
  findingsSessions: new Map(),
  findingsExpanded: new Set(),
  inventoryView: "configs",
  inventoryRuntime: "",
  inventoryUser: "",
  inventorySearch: "",
  sessionEventFilters: {
    search: "",
    type: "",
    severity: "",
    destructive: false,
    showInternal: false,
  },
};

const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => Array.from(document.querySelectorAll(selector));
const isSessionsPage = document.body.dataset.page === "sessions";
const isSessionDetailPage = document.body.dataset.page === "session-detail";
const isOverviewPage = document.body.dataset.page === "overview";
const isTokensPage = document.body.dataset.page === "tokens";
const isDetectionsPage = document.body.dataset.page === "detections";
const isFindingsPage = document.body.dataset.page === "findings";
const isMemoryPage = document.body.dataset.page === "memory";
// Both inventory pages share loadInventory(); each renderer targets its own
// page's elements and no-ops when they are absent.
const isInventoryPage = document.body.dataset.page === "inventory" || document.body.dataset.page === "inventory-hooks";
const formFields = [
  "q",
  "harness",
  "model",
  "action",
  "severity",
  "category",
  "repository",
  "session",
  "file",
  "command",
  "mcp",
  "approval",
  "decision",
  "policy",
  "wazuh_level",
  "since",
  "session_state",
  "limit",
  "review",
  "outcome",
];

const presets = {
  all: { limit: "500" },
  denied: { outcome: "denied_or_blocked", limit: "500" },
  review: { review: "true", limit: "500" },
  "high-risk": { severity: "high,critical", limit: "500" },
  commands: { action: "command.executed", limit: "500" },
  writes: { action: "file.created,file.modified", limit: "500" },
  mcp: { category: "mcp", limit: "500" },
  files: { action: "file.created,file.modified", limit: "500" },
  approvals: { category: "approval", limit: "500" },
  failures: { outcome: "failed", limit: "500" },
  high: { severity: "high", limit: "500" },
};

// The access cookie lasts 12 hours after the last request (access.go, cookieMaxAge), and a tab
// that sleeps or is frozen sends none, so a poll can find it gone. The pollers only log their
// errors, so without this the page would go on showing stale data with no word of why.
const accessNoticeText =
  "This dashboard stopped updating: its access expired or the dashboard was restarted. Open the URL that `beacon endpoint dashboard` printed when it started (it ends in ?token=...).";

function showAccessNotice(shown, signIn = false) {
  let notice = document.getElementById("access-notice");
  if (!shown) {
    if (notice) notice.hidden = true;
    return;
  }
  if (!notice) {
    notice = document.createElement("div");
    notice.id = "access-notice";
    notice.className = "notice access-notice";
    notice.setAttribute("role", "alert");
    if (signIn) {
      notice.textContent = "Your session ended. ";
      const link = document.createElement("a");
      link.textContent = "Sign in to continue";
      link.href = "/login?next=" + encodeURIComponent(location.pathname + location.search + location.hash);
      notice.append(link);
    } else {
      notice.textContent = accessNoticeText;
    }
    document.body.append(notice);
  }
  notice.hidden = false;
}

async function getJSON(path) {
  const response = await fetch(path);
  // A self-hosted admin session redirects to the sign-in page. Its HTML
  // is a successful response, but it must not be read as dashboard JSON.
  if (response.redirected && new URL(response.url).pathname === "/login") {
    showAccessNotice(true, true);
    throw new Error("Sign in to refresh this page.");
  }
  showAccessNotice(response.status === 401);
  if (!response.ok) {
    let message = `${response.status} ${response.statusText}`;
    try {
      const body = await response.json();
      if (body.error) message = body.error;
    } catch (_) {
      // Keep the HTTP status when the body is not JSON.
    }
    throw new Error(message);
  }
  return response.json();
}

function queryFromFilters() {
  const form = $("#filters");
  if (!form) return "";
  const data = new FormData(form);
  const params = new URLSearchParams();
  for (const [key, value] of data.entries()) {
    const trimmed = String(value).trim();
    if (trimmed) params.set(key, trimmed);
    else if (key === "session_state") params.set(key, "");
  }
  return params.toString();
}

// Whether the Sessions page has a filter or search applied beyond the defaults
// (captured sessions, the result limit and the default 30-day range). It tells "nothing
// captured yet" apart from "nothing matches the search".
function hasActiveSessionFilters() {
  const params = new URLSearchParams(queryFromFilters());
  for (const [key, value] of params.entries()) {
    if (key === "limit") continue;
    if (key === "session_state" && (value === "" || value === "captured")) continue;
    if (key === "since" && isDefaultRangeSince(value)) continue;
    if (!value) continue;
    return true;
  }
  return false;
}

// Whether since is the one the default 30-day range sets, which is not a search.
function isDefaultRangeSince(value) {
  const range = $("#range-filter");
  const since = $("#since-filter");
  return Boolean(range && since && range.value === "30d" && since.dataset.fromRange === value);
}

function hydrateFiltersFromURL() {
  if (!$("#filters")) return;
  const params = new URLSearchParams(window.location.search);
  for (const field of formFields) {
    const input = $(`[name="${field}"]`);
    if (!input) continue;
    if (!params.has(field)) continue;
    const value = params.get(field);
    ensureFacetOption(input, value);
    input.value = value;
  }
}

// Dynamic facet options may not have loaded yet, or may be absent from a
// filtered summary. Preserve explicit query values until the user clears them.
function ensureFacetOption(select, value) {
  if (!(select instanceof HTMLSelectElement) || !["harness", "model", "repository"].includes(select.name) || !value) return;
  if (Array.from(select.options).some((option) => option.value === value)) return;
  const option = document.createElement("option");
  option.value = value;
  option.textContent = select.name === "harness" ? harnessLabel(value) : select.name === "repository" ? repositoryOptionLabel(value) : value;
  select.append(option);
}

function updateURL(query) {
  const params = new URLSearchParams(query);
  const range = $("#range-filter");
  // A since the range set is left out: the range stands for it and sets it again on load.
  const since = $("#since-filter");
  if (since?.dataset.fromRange && params.get("since") === since.dataset.fromRange) params.delete("since");
  if (range) {
    if (range.value && range.value !== "30d") {
      params.set("range", range.value);
    } else {
      params.delete("range");
    }
  }
  const nextQuery = params.toString();
  const next = nextQuery ? `${window.location.pathname}?${nextQuery}` : window.location.pathname;
  window.history.replaceState(null, "", next);
}

let activityLoadGeneration = 0;
let activityLoadInFlight = false;

async function load({ updateLocation = false, mode = "replace" } = {}) {
  // Do not let the poll timer continually supersede a slow local log scan.
  // Explicit filter changes still start immediately and replace the old view.
  if (mode === "poll" && activityLoadInFlight) return;
  const generation = ++activityLoadGeneration;
  activityLoadInFlight = true;
  const start = isOverviewPage ? rangeStart(overviewRange) : "";
  const query = start ? new URLSearchParams({ since: start }).toString() : queryFromFilters();
  if (updateLocation) {
    state.sessionPage = 1;
    updateURL(query);
  }
  const suffix = query ? `?${query}` : "";
  const quiet = mode === "poll";
  state.loading = !quiet;
  state.error = null;
  if (!quiet) {
    if (isOverviewPage) showOverviewNotice("Loading activity…");
    else renderLoading();
  }
  try {
    // The overview renders the summary alone; only the sessions page lists what it fetches.
    const [status, summary, sessions] = await Promise.all([
      getJSON("/api/status"),
      getJSON(`/api/summary${suffix}`),
      isSessionsPage ? getJSON(`/api/sessions${suffix}`) : null,
    ]);
    if (generation !== activityLoadGeneration) return;
    state.status = status;
    state.summary = summary;
    state.sessionResult = sessions;
    state.sessions = sessions?.sessions || [];
  } catch (err) {
    if (generation === activityLoadGeneration) state.error = err;
  } finally {
    if (generation === activityLoadGeneration) {
      activityLoadInFlight = false;
      state.loading = false;
      render();
    }
  }
}

function render() {
  if (isOverviewPage) {
    renderOverview();
    return;
  }
  setText("#log-path", state.status?.log_path || "Runtime log unavailable");
  setText("#last-updated", state.summary?.last_event_time ? `Last event ${formatTime(state.summary.last_event_time)}` : "");
  renderFilterOptions();
  renderSearchState();
  renderEvents();
}

// Overview and Agent Activity use the same rolling windows. All time is
// still the default for overview, including links to the unfiltered page.
let overviewRange = "all";

function initOverview() {
  const buttons = $$("[data-period]");
  function select(period) {
    overviewRange = period;
    for (const button of buttons) {
      const active = button.dataset.period === period;
      button.classList.toggle("active", active);
      button.setAttribute("aria-pressed", String(active));
    }
  }
  const saved = new URLSearchParams(location.search).get("range");
  select(buttons.some(b => b.dataset.period === saved) ? saved : "all");
  for (const button of buttons) {
    button.onclick = () => {
      if (button.dataset.period === overviewRange) return;
      select(button.dataset.period);
      const url = new URL(location.href);
      if (overviewRange === "all") url.searchParams.delete("range");
      else url.searchParams.set("range", overviewRange);
      history.replaceState(null, "", url);
      load();
    };
  }
  $("#overview-notice button").onclick = () => load();
}

function showOverviewNotice(message, retry = false) {
  $("#overview-content").hidden = true;
  $("#overview-notice").hidden = false;
  $("#overview-notice button").hidden = !retry;
  setText("#overview-notice span", message);
  setText("#last-updated", "");
}

function renderOverview() {
  if (state.error) {
    showOverviewNotice(`Could not load activity. ${state.error.message}`, true);
    return;
  }
  const summary = state.summary;
  if (!summary?.total_events) {
    showOverviewNotice(overviewRange === "all"
      ? "No activity recorded yet. Start a session on a connected device."
      : "No activity in this period. Choose a longer date range.");
    return;
  }
  $("#overview-notice").hidden = true;
  $("#overview-content").hidden = false;
  const time = summary.last_event_time ? " · Last event " + formatTime(summary.last_event_time) : "";
  setText("#last-updated", "All agents" + time);
  // Refresh totals without moving focus away from a keyboard user's selection.
  const focused = document.activeElement;
  const key = ["card", "activityHarness", "attentionIndex", "insight"].find(k => focused?.dataset[k] !== undefined);
  renderCards();
  renderActivitySessionChart();
  renderActivityAttention();
  renderInsights();
  if (key) {
    $$("#overview-content button").find(b => b.dataset[key] === focused.dataset[key] &&
      b.dataset.value === focused.dataset.value)?.focus({ preventScroll: true });
  }
}

function renderCards() {
  if (!$("#cards")) return;
  const summary = state.summary || {};
  const cards = [
    { label: "Sessions", value: summary.active_sessions, filters: {} },
    { label: "Events", value: summary.total_events, filters: {} },
    { label: "Review events", value: summary.needs_review_events, filters: { review: "true" } },
    { label: "High / critical events", value: (summary.high_severity_events || 0) + (summary.critical_severity_events || 0), filters: { severity: "high,critical" } },
    { label: "Denied or blocked", value: summary.denied_or_blocked_events, filters: { outcome: "denied_or_blocked" } },
    { label: "Failed calls", value: summary.failed_tool_events, filters: { outcome: "failed" } },
  ];
  $("#cards").innerHTML = cards.map((card, index) => `
    <button type="button" class="card" data-card="${index}">
      <span class="muted">${card.label}</span>
      <span class="value">${formatCount(card.value)}</span>
    </button>`).join("");
  $$("#cards [data-card]").forEach((button) => {
    button.addEventListener("click", () => {
      const card = cards[Number(button.dataset.card)];
      if (card?.filters) applyFilters(card.filters, { reset: true });
    });
  });
}

function renderActivitySessionChart() {
  const el = $("#activity-session-chart");
  if (!el) return;
  const rows = (state.summary?.top_harnesses || []).slice(0, 8);
  const total = rows.reduce((sum, item) => sum + item.count, 0);
  const max = Math.max(1, ...rows.map((item) => item.count));
  if (!rows.length) {
    el.innerHTML = '<p class="page-message">No agent was recorded for these events.</p>';
    return;
  }
  el.innerHTML = `
    <div class="stacked-chart" aria-label="Events by agent">
      ${rows.map((item, index) => {
        const height = (item.count / max) * 100;
        const label = escapeHTML(harnessLabel(item.name));
        const description = `${label} · ${countLabel(item.count, "event")}`;
        return `
          <button type="button" class="stacked-chart-column" title="${description}" aria-label="${description}, open sessions" data-activity-harness="${escapeHTML(item.name)}">
            <span class="stacked-chart-bar" data-height="${height}" data-swatch="${index}"></span>
            <span class="stacked-chart-value">${formatCount(item.count)}</span>
            <span class="stacked-chart-label">${label}</span>
          </button>
        `;
      }).join("")}
    </div>
    <p class="muted analytics-footnote">${formatCount(total)} of ${countLabel(state.summary.total_events, "event")} across the agents shown</p>
  `;
  applyChartStyles(el);
  $$("[data-activity-harness]").forEach((button) => {
    button.addEventListener("click", () => applyFilters({ harness: button.dataset.activityHarness }, { reset: true }));
  });
}

function renderActivityAttention() {
  const el = $("#activity-attention");
  if (!el) return;
  const items = [
    { label: "Critical events", value: state.summary?.critical_severity_events || 0, filters: { severity: "critical" }, tone: "danger" },
    { label: "High-severity events", value: state.summary?.high_severity_events || 0, filters: { severity: "high" }, tone: "danger" },
    { label: "Failed tool calls", value: state.summary?.failed_tool_events || 0, filters: { outcome: "failed" }, tone: "warn" },
    { label: "Sessions with review events", value: state.summary?.needs_review_sessions || 0, filters: { review: "true" }, tone: "info" },
    { label: "Denied or blocked actions", value: state.summary?.denied_or_blocked_events || 0, filters: { outcome: "denied_or_blocked" }, tone: "danger" },
  ];
  if (state.summary.needs_review_events && !state.summary.needs_review_sessions) {
    items.push({ label: "Events needing review", value: state.summary.needs_review_events, filters: { review: "true" }, tone: "info" });
  }
  if (!items.some(item => item.value)) {
    el.innerHTML = '<p class="page-message">No activity needs review in this period.</p>';
    return;
  }
  el.innerHTML = items
    .map((item, index) => `
      <button type="button" class="attention-card attention-${item.value ? item.tone : "none"}" data-attention-index="${index}" ${item.value ? "" : "disabled"}>
        <span>${escapeHTML(item.label)}</span>
        <strong>${formatCount(item.value)}</strong>
      </button>
    `)
    .join("");
  $$("[data-attention-index]").forEach((button) => {
    const item = items[Number(button.dataset.attentionIndex)];
    button.addEventListener("click", () => applyFilters(item.filters, { reset: true }));
  });
}

function renderInsights() {
  if (!$("#insights")) return;
  const sections = [
    ["Models", state.summary?.top_models || []],
    ["Top Actions", state.summary?.top_actions || []],
    ["Top Repositories", state.summary?.top_repositories || []],
    ["MCP Servers", state.summary?.top_mcp_servers || []],
  ];
  $("#insights").innerHTML = sections
    .map(([title, values]) => `
      <div class="panel insight">
        <h2>${escapeHTML(title)}<span class="muted">Events</span></h2>
        <div class="stack">
          ${values.length ? values.map((item, index) => `<button type="button" data-insight="${escapeHTML(title)}" data-index="${index}" data-value="${escapeHTML(item.name)}"><span>${escapeHTML(item.name)}</span><strong>${formatCount(item.count)}</strong></button>`).join("") : `<span class="muted">No data yet</span>`}
        </div>
      </div>
    `)
    .join("");
  $$("[data-insight]").forEach((button) => {
    button.addEventListener("click", () => {
      applyInsight(button.dataset.insight, button.dataset.value);
    });
  });
}

function renderSearchState() {
  if (!$("#result-meta")) return;
  const result = state.sessionResult || {};
  const returned = result.returned ?? state.sessions.length;
  const total = result.total_sessions ?? returned;
  const unit = "session";
  const suffix = result.events_matched !== undefined ? ` · ${countLabel(result.events_matched, "event")}` : "";
  $("#result-meta").textContent = state.loading ? "Loading..." : `${formatCount(total)} ${unit}${total === 1 ? "" : "s"}${suffix}`;

  const notice = $("#notice");
  if (state.error) {
    notice.hidden = false;
    notice.textContent = `Failed to load dashboard: ${state.error.message}`;
  } else if (result.truncated) {
    notice.hidden = false;
    notice.textContent = `Showing the latest ${returned} matching ${unit}${returned === 1 ? "" : "s"}. Narrow the search to see older sessions.`;
  } else if (result.malformed_lines) {
    notice.hidden = false;
    notice.textContent = `${result.malformed_lines} malformed log line${result.malformed_lines === 1 ? "" : "s"} skipped.`;
  } else {
    notice.hidden = true;
    notice.textContent = "";
  }

  const params = new URLSearchParams(queryFromFilters());
  const chips = [];
  for (const [key, value] of params.entries()) {
    if (!value || ["q", "session_state", "limit"].includes(key) || (key === "since" && value === $("#since-filter").dataset.fromRange)) continue;
    chips.push(`<button type="button" class="chip" data-clear-filter="${escapeHTML(key)}"><strong>${escapeHTML(labelForParam(key))}</strong>${escapeHTML(displayFilterValue(key, value))}<span aria-hidden="true">x</span></button>`);
  }
  $("#active-filters").innerHTML = chips.join("") + (chips.length || params.has("q") ? '<button type="button" id="clear-search">Clear all</button>' : "");
  $("#clear-search")?.addEventListener("click", clearSearch);
  const selected = Object.entries(presets).find(([name, preset]) =>
    name !== "all" && $(`[data-preset="${name}"]`) && Object.entries(preset).every(([key,value]) => key === "limit" || params.get(key) === value));
  $$("[data-preset]").forEach(button => {
    const active = button.dataset.preset === (selected?.[0] || (chips.length ? "" : "all"));
    button.classList.toggle("active", active);
    button.setAttribute("aria-pressed", String(active));
  });
  $$("[data-clear-filter]").forEach((button) => {
    button.addEventListener("click", () => clearFilter(button.dataset.clearFilter));
  });
}

async function loadSessionPage() {
  const params = new URLSearchParams(window.location.search);
  const id = (params.get("id") || "").trim();
  if (!id) {
    state.error = new Error("session id is required");
    renderSessionPage();
    return;
  }
  const initialLoad = !state.sessionDetail;
  state.loading = initialLoad;
  if (initialLoad) setSessionDetailViewState("loading");
  try {
    const [status, detail] = await Promise.all([
      getJSON("/api/status"),
      getJSON(`/api/session?id=${encodeURIComponent(id)}`),
    ]);
    state.status = status;
    state.sessionDetail = detail;
    state.events = detail.events || [];
    state.error = null;
  } catch (err) {
    state.error = err;
  } finally {
    state.loading = false;
    renderSessionPage();
  }
  if (!initialLoad && lensHost.active === nativeViewTab && lensHost.native !== "coding") loadConversation().catch(console.error);
}

function renderSessionPage() {
  setText("#log-path", state.status?.log_path || "Runtime log unavailable");
  const detail = state.sessionDetail || {};
  if (state.error && !state.sessionDetail) {
    setSessionDetailViewState("error", `Failed to load session: ${state.error.message}`);
    return;
  }
  renderSessionOverview(detail);
  renderSessionEventFilters();
  renderSessionEventTable();
  if (detail.session) {
    if (harnessView(detail.session.harness) === "coding") sessionReview.update(detail);
    adoptNativeView(detail.session.harness);
  }
  setSessionDetailViewState("ready");
  if ($("#notice")) {
    $("#notice").hidden = !state.error;
    $("#notice").textContent = state.error ? `Unable to refresh session: ${state.error.message}` : "";
  }
}

function setSessionDetailViewState(mode, message = "") {
  const view = $("#session-detail-view");
  const status = $("#session-detail-status");
  if (view) view.hidden = mode !== "ready";
  if (!status) return;
  status.hidden = mode === "ready";
  status.classList.toggle("error", mode === "error");
  setText(
    "#session-detail-status-message",
    message || (mode === "loading" ? "Loading session details..." : ""),
  );
}

const internalSessionCategories = ["inventory", "validation", "metric"];

const sessionTypeOptions = [
  ["", "All types"],
  ["prompt", "Prompt"],
  ["tool", "Tool"],
  ["command", "Command"],
  ["file", "File"],
  ["mcp", "MCP"],
  ["approval", "Approval"],
  ["session", "Session"],
  ["inventory", "Inventory"],
  ["validation", "Validation"],
];

const sessionSeverityOptions = [
  ["", "All severities"],
  ["info", "Info"],
  ["low", "Low"],
  ["medium", "Medium"],
  ["high", "High"],
  ["critical", "Critical"],
];

function renderSessionEventFilters() {
  const filters = state.sessionEventFilters;
  const update = () => {
    state.eventPage = 1;
    renderSessionEventTable();
  };
  const search = $("#session-event-search");
  let timer;
  search.oninput = () => {
    filters.search = search.value;
    clearTimeout(timer);
    timer = setTimeout(update, 120);
  };
  for (const [name, options] of [["type", sessionTypeOptions], ["severity", sessionSeverityOptions]]) {
    const control = $("#session-" + name + "-filters");
    if (!control.options.length) {
      for (const [value, label] of options) control.add(new Option(label, value));
    }
    control.value = filters[name];
    control.onchange = () => { filters[name] = control.value; update(); };
  }
  for (const [selector, name] of [["#session-action-filters", "destructive"], ["#toggle-internal-events", "showInternal"]]) {
    const toggle = $(selector);
    toggle.setAttribute("aria-pressed", String(filters[name]));
    toggle.onclick = () => {
      filters[name] = !filters[name];
      toggle.setAttribute("aria-pressed", String(filters[name]));
      update();
    };
  }
}

function renderSessionEventTable() {
  const tbody = $("#events");
  const records = filteredSessionEvents();
  const visible = pageRows(records, 40, "eventPage", ".event-pages", renderSessionEventTable);
  setText("#result-meta", `${formatCount(records.length)} of ${formatCount(state.events.length)} events`);
  if (!records.length) {
    tbody.innerHTML = `<tr><td colspan="5" class="muted">No events match these filters.</td></tr>`;
    return;
  }
  tbody.innerHTML = visible.map(({ record, index }) => sessionEventRowHTML(record, index)).join("");
  $$("[data-session-json-index]").forEach((button) => {
    button.onclick = (event) => {
      event.stopPropagation();
      showRawSessionEvent(Number(button.dataset.sessionJsonIndex));
    };
  });
  $$("[data-session-value-index]").forEach((button) => {
    button.onclick = (event) => {
      event.stopPropagation();
      showSessionEventValue(Number(button.dataset.sessionValueIndex));
    };
  });
}

function filteredSessionEvents() {
  const filters = state.sessionEventFilters;
  const query = filters.search.trim().toLowerCase();
  const internalTypeSelected = internalSessionCategories.includes(filters.type);
  return state.events.map((record, index) => ({ record, index })).filter(({ record }) => {
    const event = record.event || {};
    const type = sessionDisplayEventType(record);
    if (!filters.showInternal && !internalTypeSelected && record.internal) return false;
    if (filters.type && type !== filters.type) return false;
    if (filters.severity && String(event.severity || "info").toLowerCase() !== filters.severity) return false;
    if (filters.destructive && !isDestructiveSessionEvent(record)) return false;
    if (query) {
      const raw = record.raw_event || event;
      if (!JSON.stringify(raw).toLowerCase().includes(query)) return false;
    }
    return true;
  });
}

function sessionEventRowHTML(record, index) {
  const event = record.event || {};
  const usage = event.gen_ai?.usage || {};
  const type = sessionDisplayEventType(record);
  const action = event.event?.action || "event";
  const eventID = event.event?.id || record.id || "";
  const value = sessionEventValue(record);
  const actionDetail = event.tool?.name || event.mcp?.tool || event.model || event.harness?.name || "";
  const paths = reportedPaths(record);
  return `
    <tr>
      <td class="timestamp-cell">${timestampCellHTML(event.timestamp)}<small title="${escapeHTML(eventID)}">${escapeHTML(shortEventID(eventID))}</small></td>
      <td class="session-event-action">
        <strong>${escapeHTML(sessionActionLabel(event))}</strong>
        ${actionDetail ? `<span>${escapeHTML(actionDetail)}</span>` : ""}
        <div>${sessionTypePill(type)} ${sessionSeverityPill(event.severity || "info")}</div>
        ${paths.length > 1 ? paths.map(path => `<span class="capture-method-badge">${escapeHTML(path)}</span>`).join("") : ""}
      </td>
      <td class="session-event-value">
        <span>${escapeHTML(truncateMiddle(value, 180) || "-")}</span>
        ${value ? `<button type="button" class="session-value-button" data-session-value-index="${index}">View full ${escapeHTML(sessionValueKind(record))}</button>` : ""}
      </td>
      <td class="event-usage">${[
        ["In", usage.input_tokens], ["Out", usage.output_tokens],
        ["Cache write", usage.cache_creation?.input_tokens], ["Cache read", usage.cache_read?.input_tokens],
      ].filter(([, count]) => count != null).map(([label, count]) =>
        `<span>${label} <b>${sessionUsageValue(count)}</b></span>`).join("") || "–"}</td>
      <td><button type="button" class="session-json-button" data-session-json-index="${index}" aria-label="Inspect raw JSON for ${escapeHTML(action)}">JSON</button></td>
    </tr>
  `;
}

function sessionDisplayEventType(record) {
  const category = String(record.event?.event?.category || "").toLowerCase();
  if (category) return category;
  return sessionEventCategory(record);
}

// isDestructiveSessionEvent reads what the server decided of the event (needs_review: high
// severity, a denial or block, a failed call), and adds the destructive command shapes a reader
// filters for.
function isDestructiveSessionEvent(record) {
  const event = record.event || {};
  const text = JSON.stringify(record.raw_event || event).toLowerCase();
  if (record.needs_review) return true;
  return /\b(rm\s+-rf|git\s+reset\s+--hard|git\s+clean\s+-f|drop\s+(table|database)|truncate\s+table|delete\s+from)\b/.test(text);
}

function sessionSeverityPill(severity) {
  const normalized = String(severity || "info").toLowerCase();
  return `<span class="session-severity-pill session-severity-${escapeHTML(normalized)}">${escapeHTML(normalized)}</span>`;
}

function sessionTypePill(type) {
  const normalized = String(type || "other").toLowerCase();
  return `<span class="session-type-pill session-type-${escapeHTML(normalized)}">${escapeHTML(normalized)}</span>`;
}

function sessionActionLabel(event) {
  if (event.message && event.message !== event.event?.action) return event.message;
  return String(event.event?.action || "event")
    .replaceAll(".", " ")
    .replaceAll("_", " ")
    .replace(/\b\w/g, (char) => char.toUpperCase());
}

function sessionEventValue(record) {
  const event = record?.event || {};
  const reply = sessionReplyOverReasoning(record);
  if (reply) return reply;
  const reasoning = sessionReasoningValue(event);
  if (reasoning) return reasoning;
  if (event.command?.command) return event.command.command;
  if (event.file?.path) return [event.file.operation, event.file.path].filter(Boolean).join(" ");
  if (event.prompt?.text) return event.prompt.text;
  if (event.mcp) return [event.mcp.server, event.mcp.tool].filter(Boolean).join(" / ");
  if (event.approval) return [event.approval.decision, event.approval.reason].filter(Boolean).join(": ");
  if (event.policy) return [event.policy.decision, event.policy.reason].filter(Boolean).join(": ");
  if (event.tool) return [event.tool.name, event.tool.command, event.tool.path].filter(Boolean).join(" ");
  return event.message || "";
}

function sessionGenAIOutput(event) {
  let messages = event.gen_ai?.output?.messages;
  if (typeof messages === "string") {
    try {
      messages = JSON.parse(messages);
    } catch {
      return [];
    }
  }
  return Array.isArray(messages) ? messages : [];
}

function sessionOutputParts(event, type) {
  return sessionGenAIOutput(event)
    .filter((message) => {
      const role = typeof message?.role === "string" ? message.role : "";
      return role === "" || role === "assistant";
    })
    .flatMap((message) => Array.isArray(message?.parts) ? message.parts : [])
    .filter((part) => part?.type === type && typeof part.content === "string" && part.content)
    .map((part) => part.content)
    .join("\n\n");
}

function sessionReasoningValue(event) {
  return sessionOutputParts(event, "reasoning");
}

function sessionResponseValue(event) {
  return sessionOutputParts(event, "text");
}

// A reply the server called agent_message, when it also carries reasoning, shows the text
// part of an assistant message, or of a message that names no role. That is what the trace
// keeps for that kind. Blank text is not a reply. A text-only reply is left to the later
// fallback, and a reasoning row still shows its reasoning.
function sessionReplyOverReasoning(record) {
  if (record?.kind !== "agent_message") return "";
  const event = record.event || {};
  const response = sessionResponseValue(event);
  if (!response.trim() || !sessionReasoningValue(event)) return "";
  return response;
}

function sessionValueKind(record) {
  const event = record?.event || {};
  if (sessionReplyOverReasoning(record)) return "response";
  if (sessionReasoningValue(event)) return "reasoning";
  if (event.command?.command) return "command";
  if (event.prompt?.text) return "prompt";
  if (event.file?.path) return "file";
  if (event.mcp) return "MCP value";
  if (event.approval || event.policy) return "decision";
  return "value";
}

function sessionUsageValue(value) {
  return value === undefined || value === null ? `<span class="muted">-</span>` : tokenCountHTML(value);
}

function shortEventID(value) {
  const id = String(value || "");
  if (!id) return "-";
  return id.length > 6 ? `…${id.slice(-5)}` : id;
}

function showRawSessionEvent(index) {
  const record = state.events[index];
  if (!record || !$("#drawer")) return;
  $("#event-summary").innerHTML = detailSummary(record);
  $("#event-json").textContent = JSON.stringify(record.raw_event || record.event || {}, null, 2);
  $("#drawer").showModal();
}

function showSessionEventValue(index) {
  const record = state.events[index];
  const value = sessionEventValue(record);
  const dialog = $("#session-value-dialog");
  if (!value || !dialog) return;
  const kind = sessionValueKind(record);
  setText("#session-value-dialog-title", `Full ${kind}`);
  setText("#session-value-dialog-content", value);
  dialog.showModal();
  const close = $("#close-session-value");
  if (close) close.onclick = () => dialog.close();
  dialog.onclick = (clickEvent) => {
    if (clickEvent.target === dialog) dialog.close();
  };
}

async function loadInventory() {
  try {
    const [status, inventory] = await Promise.all([
      getJSON("/api/status"),
      getJSON("/api/inventory"),
    ]);
    state.status = status;
    state.inventory = inventory;
    state.error = null;
    renderInventory(inventory);
  } catch (err) {
    state.error = err;
    setText("#inventory-meta", `Failed to load inventory: ${err.message}`);
  }
}

// Reuse the actual table headers as field labels when a row stacks on mobile.
// Skip wide screens, where usage tables can have thousands of cells.
const narrowTables = matchMedia("(max-width: 760px)");
function labelNarrowTables() {
  if (!narrowTables.matches) return;
  for (const table of $$("main table:not(.session-raw-table, .session-list table)")) {
    if (!table.tHead) continue;
    const headings = Array.from(table.tHead.rows[0]?.cells || [], cell => cell.textContent.trim());
    if (!headings.length) continue;
    table.classList.add("field-table");
    for (const cell of table.querySelectorAll("tbody > tr > td:not([colspan], [data-label])")) {
      cell.dataset.label = headings[cell.cellIndex] || "";
    }
  }
}
narrowTables.addEventListener("change", labelNarrowTables);

function renderInventory(resp) {
  setText("#log-path", state.status?.log_path || "Runtime log unavailable");
  const harnesses = resp?.harnesses || [];
  const configs = resp?.configs || [];
  const servers = resp?.mcp_servers || [];
  const skills = resp?.skills || [];
  const hooks = normalizeInventoryHooks(resp?.hooks);
  const existingConfigs = configs.filter((config) => config.exists);
  const existingSkills = skills.filter((skill) => skill.exists);
  const hookConfigs = existingConfigs.filter((config) => config.config_kind === "hook_config");
  setText("#inventory-meta", resp?.generated_at ? `Scanned ${formatTime(resp.generated_at)}` : "");
  renderInventoryWorkspace(resp, { harnesses, configs, servers, skills, hooks, existingConfigs, existingSkills, hookConfigs });
  renderInventoryCards(harnesses, existingConfigs, servers, existingSkills, hookConfigs);
  renderInventoryHarnesses(harnesses);
  renderInventoryConfigs(configs);
  renderInventoryMCP(servers, configs);
  renderInventorySkills(existingSkills);
  renderInventoryHooks(hooks, hookConfigs);
  renderHookInventoryCards(hooks, hookConfigs);
  renderHookTargets(hooks, configs);
  renderHookManifests(hookConfigs);
  renderInventoryScope(resp?.user_scope || {});
  labelNarrowTables();
}

const inventoryViewLabels = {
  configs: "Configurations",
  mcp: "MCP Servers",
  skills: "Agent Skills",
  hooks: "Hooks",
};

// Runtime logos by canonical harness name: every runtime the API names (events, sessions,
// detection, inventory and hook rows) is named the registry's one way.
const inventoryRuntimeLogos = {
  antigravity_cli: "/runtime-logos/antigravity.png",
  chatgpt_desktop: "/runtime-logos/chatgpt.svg",
  chatgpt_web: "/runtime-logos/chatgpt.svg",
  claude_code: "/runtime-logos/claude-code.png",
  claude_cowork: "/runtime-logos/claude-code.png",
  claude_web: "/runtime-logos/claude-code.png",
  claude_desktop: "/runtime-logos/claude-code.png",
  cline: "/runtime-logos/cline.png",
  codex_cli: "/runtime-logos/codex.png",
  codex_desktop: "/runtime-logos/codex.png",
  copilot_cli: "/runtime-logos/github-copilot.png",
  cursor: "/runtime-logos/cursor.png",
  "devin-cli": "/runtime-logos/devin.png",
  "devin-desktop": "/runtime-logos/devin.png",
  devin_cloud: "/runtime-logos/devin.png",
  factory: "/runtime-logos/factory.png",
  granola: "/runtime-logos/granola.png",
  grok: "/runtime-logos/grok-build.png",
  hermes: "/runtime-logos/hermes-agent.png",
  kiro: "/runtime-logos/kiro.png",
  muse_code: "/runtime-logos/muse-code.png",
  omp: "/runtime-logos/omp.png",
  openclaw_gateway: "/runtime-logos/openclaw.png",
  opencode: "/runtime-logos/opencode.png",
  openhands: "/runtime-logos/openhands.png",
  pi_cli: "/runtime-logos/pi-agent.png",
  prime_agent: "/runtime-logos/prime-agent.png",
  qwen_code: "/runtime-logos/qwen-code.png",
  vercel_fx: "/runtime-logos/vercel-fx.png",
  vscode_copilot: "/runtime-logos/visual-studio-code.png",
};

function normalizeInventoryHooks(hooks) {
  if (Array.isArray(hooks)) return hooks;
  if (!hooks || typeof hooks !== "object") return [];
  return Object.entries(hooks).map(([target, hook]) => ({ target, ...(hook || {}) }));
}

function hydrateInventoryStateFromURL() {
  if (!$("#inventory-workspace")) return;
  const params = new URLSearchParams(window.location.search);
  const view = params.get("view");
  state.inventoryView = inventoryViewLabels[view] ? view : state.inventoryView;
  state.inventoryRuntime = params.get("runtime") || "";
  state.inventoryUser = params.get("user") || "";
  state.inventorySearch = params.get("q") || "";
  if ($("#inventory-search")) $("#inventory-search").value = state.inventorySearch;
}

function updateInventoryURL() {
  const params = new URLSearchParams(window.location.search);
  params.set("view", state.inventoryView);
  if (state.inventoryRuntime) params.set("runtime", state.inventoryRuntime);
  else params.delete("runtime");
  if (state.inventoryUser) params.set("user", state.inventoryUser);
  else params.delete("user");
  params.delete("scope");
  if (state.inventorySearch) params.set("q", state.inventorySearch);
  else params.delete("q");
  const next = `${window.location.pathname}?${params.toString()}`;
  window.history.replaceState({}, "", next);
}

function renderInventoryWorkspace(_resp, ctx) {
  if (!$("#inventory-workspace")) return;
  renderInventoryFilterOptions(ctx);
  renderInventoryViewTabs(ctx);
  renderInventoryActiveTable(ctx);
}

function inventoryRowsForView(view, ctx) {
  switch (view) {
    case "mcp":
      return ctx.servers || [];
    case "skills":
      return (ctx.skills || []).filter((skill) => skill.exists);
    case "hooks":
      if (ctx.hooks?.length) return ctx.hooks;
      return (ctx.hookConfigs || []).map((config) => ({
        target: config.runtime,
        runtime: config.runtime,
        status: config.exists ? "configured" : "not_installed",
        installed: config.exists,
        path: config.path,
        source_scope: config.scope,
        beacon_managed: config.beacon_managed,
        modified_at: config.modified_at,
        file_sha256: config.file_sha256,
        path_hash: config.path_hash,
      }));
    case "configs":
    default:
      return (ctx.configs || []).filter((config) => config.exists);
  }
}

function inventoryCounts(ctx) {
  return {
    configs: inventoryRowsForView("configs", ctx).length,
    mcp: inventoryRowsForView("mcp", ctx).length,
    skills: inventoryRowsForView("skills", ctx).length,
    hooks: inventoryRowsForView("hooks", ctx).length,
  };
}

function renderInventoryFilterOptions(ctx) {
  const userSelect = $("#inventory-user-filter");
  const runtimeSelect = $("#inventory-runtime-filter");
  if (userSelect) {
    const identity = inventoryIdentity();
    userSelect.innerHTML = `
      <option value="">All users</option>
      <option value="${escapeHTML(identity.user)}"${state.inventoryUser === identity.user ? " selected" : ""}>${escapeHTML(identity.user)}</option>
    `;
  }
  if (runtimeSelect) {
    const rows = inventoryRowsForView(state.inventoryView, ctx);
    const runtimes = uniqueSorted(rows.map(inventoryRuntimeValue).filter(Boolean), harnessLabel);
    if (state.inventoryRuntime && !runtimes.includes(state.inventoryRuntime)) {
      state.inventoryRuntime = "";
      updateInventoryURL();
    }
    runtimeSelect.innerHTML = `<option value="">All runtimes</option>` + runtimes
      .map((value) => `<option value="${escapeHTML(value)}"${state.inventoryRuntime === value ? " selected" : ""}>${escapeHTML(harnessLabel(value))}</option>`)
      .join("");
  }
}

function renderInventoryViewTabs(ctx) {
  const el = $("#inventory-view-tabs");
  if (!el) return;
  const counts = inventoryCounts(ctx);
  el.innerHTML = Object.entries(inventoryViewLabels)
    .map(([view, label]) => `
      <button type="button" class="${state.inventoryView === view ? "active" : ""}" data-inventory-view="${escapeHTML(view)}">
        ${escapeHTML(label)} (${escapeHTML(counts[view] || 0)})
      </button>
    `)
    .join("");
  $$("[data-inventory-view]").forEach((button) => {
    button.addEventListener("click", () => {
      state.inventoryView = button.dataset.inventoryView;
      updateInventoryURL();
      renderInventoryWorkspace(state.inventory, currentInventoryContext());
    });
  });
}

function renderInventoryActiveTable(ctx) {
  const table = inventoryTableForView(state.inventoryView, ctx);
  const head = $("#inventory-active-head");
  const body = $("#inventory-active-body");
  if (!head || !body) return;
  setText("#inventory-active-title", table.title);
  setText("#inventory-active-description", table.description);
  if ($("#inventory-search")) $("#inventory-search").placeholder = inventorySearchPlaceholder(state.inventoryView);
  const rows = inventoryRowsForView(state.inventoryView, ctx)
    .filter(inventoryRowMatchesFilters)
    .sort(compareInventoryRows);
  head.innerHTML = `<tr>${table.columns.map((column) => `<th>${escapeHTML(column.label)}</th>`).join("")}</tr>`;
  if (!rows.length) {
    body.innerHTML = `<tr><td colspan="${table.columns.length}" class="muted">No matching rows were found in the latest Beacon inventory snapshot.</td></tr>`;
    return;
  }
  body.innerHTML = rows
    .map((row) => `<tr>${table.columns.map((column) => `<td${column.className ? ` class="${column.className}"` : ""}>${column.render(row)}</td>`).join("")}</tr>`)
    .join("");
}

function inventorySearchPlaceholder(view) {
  switch (view) {
    case "mcp":
      return "Search MCP servers by name, status, path, or command...";
    case "skills":
      return "Search agent skills by name, status, path, or command...";
    case "hooks":
      return "Search hooks by name, status, path, or command...";
    case "configs":
    default:
      return "Search configurations by name, status, path, or command...";
  }
}

function inventoryIdentityColumns() {
  return [
    { label: "User", className: "nowrap", render: () => escapeHTML(inventoryIdentity().user) },
    { label: "Device", className: "nowrap", render: () => escapeHTML(inventoryIdentity().device) },
  ];
}

function inventoryTableForView(view, ctx) {
  const sourceSHAs = configSHAsByPathHash(ctx.configs || []);
  switch (view) {
    case "mcp":
      return {
        title: "MCP Servers",
        description: "Model Context Protocol servers declared across discovered runtime configs. Secret-bearing env keys are filtered out.",
        columns: [
          ...inventoryIdentityColumns(),
          { label: "Agent Runtime", render: (row) => inventoryRuntimeCell(inventoryRuntimeValue(row)) },
          { label: "Server", render: (row) => escapeHTML(row.server_name || row.server_name_hash || "") },
          { label: "Scope", render: (row) => badge(row.source_scope || "unknown", "badge-muted") },
          { label: "Transport", render: (row) => badge(row.transport || "unknown", "badge-muted") },
          { label: "Command", className: "mono", render: (row) => row.command_present ? escapeHTML(row.command_name || "yes") : `<span class="muted">-</span>` },
          { label: "Args", render: (row) => escapeHTML(row.args_count ?? 0) },
          { label: "Env Keys", render: envKeysCell },
          { label: "Source SHA", className: "mono sha-cell", render: (row) => hashCell(sourceSHAs.get(row.source_path_hash)) },
          { label: "Definition SHA", className: "mono sha-cell", render: (row) => hashCell(row.definition_hash) },
          { label: "Source", className: "mono path-cell", render: (row) => escapeHTML(row.source_path || row.source_path_hash || "") },
        ],
      };
    case "skills":
      return {
        title: "Agent Skills",
        description: "Local skill manifests discovered under supported agent skill roots. Skill instruction bodies are not retained.",
        columns: [
          ...inventoryIdentityColumns(),
          { label: "Agent Runtime", render: (row) => inventoryRuntimeCell(inventoryRuntimeValue(row)) },
          { label: "Skill", render: (row) => escapeHTML(row.skill_name || row.skill_name_hash || "") },
          { label: "Scope", render: (row) => badge(row.source_scope || "unknown", "badge-muted") },
          { label: "Status", render: parserBadge },
          { label: "Modified", className: "nowrap", render: (row) => row.modified_at ? escapeHTML(formatTime(row.modified_at)) : `<span class="muted">-</span>` },
          { label: "Manifest SHA", className: "mono sha-cell", render: (row) => hashCell(row.file_sha256) },
          { label: "Manifest", className: "mono path-cell", render: (row) => escapeHTML(row.manifest_path || row.manifest_path_hash || row.root_path || row.root_path_hash || "") },
        ],
      };
    case "hooks":
      return {
        title: "Hook Configurations",
        description: "Hook manifests discovered across supported runtimes. Hook command bodies are not shown here.",
        columns: [
          ...inventoryIdentityColumns(),
          { label: "Agent Runtime", render: (row) => inventoryRuntimeCell(inventoryRuntimeValue(row)) },
          { label: "Scope", render: (row) => row.source_scope || row.scope ? badge(row.source_scope || row.scope, "badge-muted") : `<span class="muted">-</span>` },
          { label: "Status", render: (row) => hookStatusBadge(row) },
          { label: "Beacon Cloud", render: (row) => row.beacon_managed ? badge("managed", "badge-ok") : `<span class="muted">no</span>` },
          { label: "Modified", className: "nowrap", render: (row) => row.modified_at ? escapeHTML(formatTime(row.modified_at)) : `<span class="muted">-</span>` },
          { label: "Manifest SHA", className: "mono sha-cell", render: (row) => hashCell(row.file_sha256 || row.path_hash) },
          { label: "Manifest", className: "mono path-cell", render: (row) => escapeHTML(row.path || row.path_hash || "") },
        ],
      };
    case "configs":
    default:
      return {
        title: "Agent Runtime Configurations",
        description: "Config, hook, plugin, and profile files found on this endpoint. Paths and hashes only; file contents are never read into the dashboard.",
        columns: [
          ...inventoryIdentityColumns(),
          { label: "Agent Runtime", render: (row) => inventoryRuntimeCell(inventoryRuntimeValue(row)) },
          { label: "Scope", render: (row) => badge(row.scope || "unknown", "badge-muted") },
          { label: "Kind", render: (row) => escapeHTML(configKindLabel(row.config_kind)) },
          { label: "Parser", render: parserBadge },
          { label: "MCP", render: (row) => escapeHTML(row.mcp_server_count ?? 0) },
          { label: "Beacon Cloud", render: (row) => row.beacon_managed ? badge("managed", "badge-ok") : `<span class="muted">no</span>` },
          { label: "Modified", className: "nowrap", render: (row) => row.modified_at ? escapeHTML(formatTime(row.modified_at)) : `<span class="muted">-</span>` },
          { label: "Manifest SHA", className: "mono sha-cell", render: (row) => hashCell(row.file_sha256) },
          { label: "Path", className: "mono path-cell", render: (row) => escapeHTML(row.path || row.path_hash || "") },
        ],
      };
  }
}

function inventoryRuntimeCell(value) {
  if (!value) return `<span class="muted">-</span>`;
  const label = harnessLabel(value);
  const initials = harnessInitials(value);
  const logo = inventoryRuntimeLogos[String(value).toLowerCase()];
  return `
    <span class="inventory-runtime-cell">
      <span class="inventory-runtime-logo">
        ${logo ? `<img src="${escapeHTML(logo)}" alt="${escapeHTML(label)} logo" loading="lazy" />` : escapeHTML(initials)}
      </span>
      <span>${escapeHTML(label)}</span>
    </span>
  `;
}

function harnessInitials(value) {
  const label = harnessLabel(value);
  const words = label.split(/\s+/).filter(Boolean);
  if (!words.length) return "?";
  if (words.length === 1) return words[0].slice(0, 2).toUpperCase();
  return words.slice(0, 2).map((word) => word[0]).join("").toUpperCase();
}

function currentInventoryContext() {
  const inventory = state.inventory || {};
  const configs = inventory.configs || [];
  const hooks = normalizeInventoryHooks(inventory.hooks);
  const existingConfigs = configs.filter((config) => config.exists);
  return {
    harnesses: inventory.harnesses || [],
    configs,
    servers: inventory.mcp_servers || [],
    skills: inventory.skills || [],
    hooks,
    existingConfigs,
    existingSkills: (inventory.skills || []).filter((skill) => skill.exists),
    hookConfigs: existingConfigs.filter((config) => config.config_kind === "hook_config"),
  };
}

function inventoryIdentity() {
  const scope = state.inventory?.user_scope || {};
  const home = scope.home_path || "";
  const user = titleCasePathBase(home) || "Local user";
  return {
    user,
    device: "Local endpoint",
  };
}

function titleCasePathBase(path) {
  const base = String(path || "").split("/").filter(Boolean).pop() || "";
  return base ? base.replace(/[-_.]+/g, " ").replace(/\b\w/g, (char) => char.toUpperCase()) : "";
}

function inventoryRuntimeValue(row) {
  return row.runtime || row.target || row.item_name || "";
}

function inventoryScopeValue(row) {
  return row.scope || row.source_scope || "";
}

function inventoryRowMatchesFilters(row) {
  if (state.inventoryRuntime && inventoryRuntimeValue(row) !== state.inventoryRuntime) return false;
  if (state.inventoryUser && state.inventoryUser !== inventoryIdentity().user) return false;
  const query = state.inventorySearch.trim().toLowerCase();
  if (!query) return true;
  return inventorySearchText(row).toLowerCase().includes(query);
}

function inventorySearchText(row) {
  return [
    inventoryRuntimeValue(row),
    harnessLabel(inventoryRuntimeValue(row)),
    inventoryIdentity().user,
    inventoryIdentity().device,
    inventoryScopeValue(row),
    row.config_kind,
    row.parser_status,
    row.status,
    row.path,
    row.path_hash,
    row.server_name,
    row.server_name_hash,
    row.command_name,
    row.source_path,
    row.source_path_hash,
    row.skill_name,
    row.skill_name_hash,
    row.manifest_path,
    row.manifest_path_hash,
    row.definition_hash,
    row.file_sha256,
  ].filter(Boolean).join(" ");
}

function compareInventoryRows(a, b) {
  return harnessLabel(inventoryRuntimeValue(a)).localeCompare(harnessLabel(inventoryRuntimeValue(b)), undefined, { numeric: true, sensitivity: "base" })
    || (inventoryScopeValue(a) || "").localeCompare(inventoryScopeValue(b) || "", undefined, { numeric: true, sensitivity: "base" })
    || inventorySearchText(a).localeCompare(inventorySearchText(b), undefined, { numeric: true, sensitivity: "base" });
}

function uniqueSorted(values, labeler = (value) => value) {
  return Array.from(new Set(values)).sort((a, b) => labeler(a).localeCompare(labeler(b), undefined, { numeric: true, sensitivity: "base" }));
}

function renderInventoryCards(harnesses, configs, servers, skills = [], hooks = []) {
  if (!$("#inventory-cards")) return;
  const detected = harnesses.filter((harness) => harness.detected).length;
  const enabled = harnesses.filter((harness) => harness.telemetry_status === "enabled").length;
  const managed = configs.filter((config) => config.beacon_managed).length;
  const cards = [
    { label: "Detected Runtimes", value: detected, hint: `${harnesses.length} probed` },
    { label: "Telemetry Enabled", value: enabled, hint: "reporting to Beacon" },
    { label: "Config Files", value: configs.length, hint: `${managed} Beacon-managed` },
    { label: "MCP Servers", value: servers.length, hint: "across all configs" },
    { label: "Agent Skills", value: skills.length, hint: "local manifests" },
    { label: "Hook Configs", value: hooks.length, hint: "discovered manifests" },
  ];
  $("#inventory-cards").innerHTML = cards
    .map((card) => `
      <div class="card">
        <span class="muted">${escapeHTML(card.label)}</span>
        <span class="value">${escapeHTML(card.value)}</span>
        ${card.hint ? `<span class="muted">${escapeHTML(card.hint)}</span>` : ""}
      </div>
    `)
    .join("");
}

function renderInventoryHarnesses(harnesses) {
  const el = $("#inventory-harnesses");
  if (!el) return;
  if (!harnesses.length) {
    el.innerHTML = `<p class="muted">No runtimes probed.</p>`;
    return;
  }
  el.innerHTML = harnesses
    .map((harness) => {
      const rows = [
        ["Detected", harness.detected ? "yes" : "no"],
        ["Telemetry", harness.telemetry_status || "unknown"],
        ["Capability", harness.capability || ""],
        ["Version", harness.version || ""],
        ["Config", harness.config_path || ""],
        ["Executable", harness.executable_path || ""],
      ].filter(([, value]) => value !== "");
      return `
        <div class="harness ${harness.detected ? "" : "harness-muted"}">
          <div class="harness-head">
            <strong>${escapeHTML(harness.display_name || harness.name || "unknown")}</strong>
            ${telemetryBadge(harness.telemetry_status, harness.detected)}
          </div>
          <dl class="harness-meta">
            ${rows.map(([key, value]) => `<div><dt>${escapeHTML(key)}</dt><dd class="${key === "Config" || key === "Executable" ? "mono" : ""}">${escapeHTML(value)}</dd></div>`).join("")}
          </dl>
          ${harness.message ? `<p class="muted">${escapeHTML(harness.message)}</p>` : ""}
        </div>
      `;
    })
    .join("");
}

function renderInventoryConfigs(configs) {
  const tbody = $("#inventory-configs");
  if (!tbody) return;
  const showAll = $("#inventory-show-all")?.checked;
  const rows = (configs || []).filter((config) => showAll || config.exists);
  if (!rows.length) {
    tbody.innerHTML = `<tr><td colspan="9" class="muted">No configuration files discovered.</td></tr>`;
    return;
  }
  tbody.innerHTML = rows
    .map((config) => `
      <tr class="${config.exists ? "" : "row-absent"}">
        <td>${escapeHTML(harnessLabel(config.runtime))}</td>
        <td>${badge(config.scope || "unknown", "badge-muted")}</td>
        <td>${escapeHTML(configKindLabel(config.config_kind))}</td>
        <td>${parserBadge(config)}</td>
        <td>${config.exists ? escapeHTML(config.mcp_server_count ?? 0) : `<span class="muted">-</span>`}</td>
        <td>${config.beacon_managed ? badge("managed", "badge-ok") : `<span class="muted">no</span>`}</td>
        <td class="nowrap">${config.modified_at ? escapeHTML(formatTime(config.modified_at)) : `<span class="muted">-</span>`}</td>
        <td class="mono sha-cell">${hashCell(config.file_sha256)}</td>
        <td class="mono path-cell">${escapeHTML(config.path || config.path_hash || "")}</td>
      </tr>
    `)
    .join("");
}

function renderInventoryMCP(servers, configs = []) {
  const tbody = $("#inventory-mcp");
  if (!tbody) return;
  if (!servers.length) {
    tbody.innerHTML = `<tr><td colspan="10" class="muted">No MCP servers declared in discovered configs.</td></tr>`;
    return;
  }
  const sourceSHAs = configSHAsByPathHash(configs);
  tbody.innerHTML = servers
    .map((server) => `
      <tr>
        <td>${escapeHTML(harnessLabel(server.runtime))}</td>
        <td>${escapeHTML(server.server_name || server.server_name_hash || "")}</td>
        <td>${badge(server.source_scope || "unknown", "badge-muted")}</td>
        <td>${badge(server.transport || "unknown", "badge-muted")}</td>
        <td class="mono">${server.command_present ? escapeHTML(server.command_name || "yes") : `<span class="muted">-</span>`}</td>
        <td>${escapeHTML(server.args_count ?? 0)}</td>
        <td>${envKeysCell(server)}</td>
        <td class="mono sha-cell">${hashCell(sourceSHAs.get(server.source_path_hash))}</td>
        <td class="mono sha-cell">${hashCell(server.definition_hash)}</td>
        <td class="mono path-cell">${escapeHTML(server.source_path || server.source_path_hash || "")}</td>
      </tr>
    `)
    .join("");
}

function renderInventorySkills(skills) {
  const tbody = $("#inventory-skills");
  if (!tbody) return;
  if (!skills.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="muted">No agent skills discovered in supported local roots.</td></tr>`;
    return;
  }
  tbody.innerHTML = skills
    .map((skill) => `
      <tr>
        <td>${escapeHTML(harnessLabel(skill.runtime))}</td>
        <td>${escapeHTML(skill.skill_name || skill.skill_name_hash || "")}</td>
        <td>${badge(skill.source_scope || "unknown", "badge-muted")}</td>
        <td>${parserBadge(skill)}</td>
        <td class="nowrap">${skill.modified_at ? escapeHTML(formatTime(skill.modified_at)) : `<span class="muted">-</span>`}</td>
        <td class="mono sha-cell">${hashCell(skill.file_sha256)}</td>
        <td class="mono path-cell">${escapeHTML(skill.manifest_path || skill.manifest_path_hash || skill.root_path || skill.root_path_hash || "")}</td>
      </tr>
    `)
    .join("");
}

function renderInventoryHooks(hooks, configs = []) {
  const tbody = $("#inventory-hooks");
  if (!tbody) return;
  const rows = hooks?.length ? hooks : configs.map((config) => ({
    target: config.runtime,
    runtime: config.runtime,
    status: config.exists ? "configured" : "not_installed",
    installed: config.exists,
    path: config.path,
    message: "",
  }));
  if (!rows.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="muted">No hook configuration manifests discovered.</td></tr>`;
    return;
  }
  const configByPath = configsByPath(configs);
  tbody.innerHTML = rows
    .map((hook) => {
      const config = configByPath.get(hook.path) || {};
      return `
        <tr class="${hook.installed ? "" : "row-absent"}">
          <td>${escapeHTML(harnessLabel(hook.runtime))}</td>
          <td>${config.scope ? badge(config.scope, "badge-muted") : `<span class="muted">-</span>`}</td>
          <td>${hookStatusBadge(hook)}</td>
          <td>${config.beacon_managed ? badge("managed", "badge-ok") : `<span class="muted">no</span>`}</td>
          <td class="nowrap">${config.modified_at ? escapeHTML(formatTime(config.modified_at)) : `<span class="muted">-</span>`}</td>
          <td class="mono sha-cell">${hashCell(config.file_sha256)}</td>
          <td class="mono path-cell">${escapeHTML(hook.path || config.path || config.path_hash || "")}${hook.message ? `<br /><span class="muted">${escapeHTML(hook.message)}</span>` : ""}</td>
        </tr>
      `;
    })
    .join("");
}

// Renderers for the dedicated Hook Inventory page (inventory-hooks.html).

function renderHookInventoryCards(hooks, hookConfigs) {
  const el = $("#hook-inventory-cards");
  if (!el) return;
  const installed = hooks.filter((hook) => hook.installed).length;
  const managed = hookConfigs.filter((config) => config.beacon_managed).length;
  const cards = [
    { label: "Hook Targets", value: hooks.length, hint: "runtimes probed" },
    { label: "Hooks Installed", value: installed, hint: "reporting to Beacon" },
    { label: "Hook Manifests", value: hookConfigs.length, hint: "discovered files" },
    { label: "Beacon Cloud", value: managed, hint: "managed manifests" },
  ];
  el.innerHTML = cards
    .map((card) => `
      <div class="card">
        <span class="muted">${escapeHTML(card.label)}</span>
        <span class="value">${escapeHTML(card.value)}</span>
        ${card.hint ? `<span class="muted">${escapeHTML(card.hint)}</span>` : ""}
      </div>
    `)
    .join("");
}

function renderHookTargets(hooks, configs = []) {
  const tbody = $("#hook-targets");
  if (!tbody) return;
  if (!hooks.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="muted">No hook targets probed.</td></tr>`;
    return;
  }
  const configByPath = configsByPath(configs);
  tbody.innerHTML = hooks
    .map((hook) => {
      const config = configByPath.get(hook.path) || {};
      return `
        <tr class="${hook.installed ? "" : "row-absent"}">
          <td>${escapeHTML(harnessLabel(hook.runtime))}</td>
          <td>${hookStatusBadge(hook)}</td>
          <td>${config.scope ? badge(config.scope, "badge-muted") : `<span class="muted">-</span>`}</td>
          <td>${config.beacon_managed ? badge("managed", "badge-ok") : `<span class="muted">no</span>`}</td>
          <td class="mono path-cell">${hook.binary_path ? escapeHTML(hook.binary_path) : `<span class="muted">-</span>`}</td>
          <td class="mono path-cell">${hook.path ? escapeHTML(hook.path) : `<span class="muted">-</span>`}</td>
          <td>${hook.message ? `<span class="muted">${escapeHTML(hook.message)}</span>` : `<span class="muted">-</span>`}</td>
        </tr>
      `;
    })
    .join("");
}

function renderHookManifests(hookConfigs) {
  const tbody = $("#hook-manifests");
  if (!tbody) return;
  if (!hookConfigs.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="muted">No hook configuration manifests discovered.</td></tr>`;
    return;
  }
  tbody.innerHTML = hookConfigs
    .map((config) => `
      <tr>
        <td>${escapeHTML(harnessLabel(config.runtime))}</td>
        <td>${badge(config.scope || "unknown", "badge-muted")}</td>
        <td>${parserBadge(config)}</td>
        <td>${config.beacon_managed ? badge("managed", "badge-ok") : `<span class="muted">no</span>`}</td>
        <td class="nowrap">${config.modified_at ? escapeHTML(formatTime(config.modified_at)) : `<span class="muted">-</span>`}</td>
        <td class="mono sha-cell">${hashCell(config.file_sha256)}</td>
        <td class="mono path-cell">${escapeHTML(config.path || config.path_hash || "")}</td>
      </tr>
    `)
    .join("");
}

function renderInventoryScope(scope) {
  const el = $("#inventory-scope");
  if (!el) return;
  const rows = [
    ["Mode", scope.mode || ""],
    ["Home", scope.home_path || ""],
    ["Working directory", scope.working_dir || ""],
  ].filter(([, value]) => value);
  el.innerHTML = rows.length
    ? rows.map(([key, value]) => `<div><span class="muted">${escapeHTML(key)}</span><strong class="mono">${escapeHTML(value)}</strong></div>`).join("")
    : `<p class="muted">No scope information.</p>`;
}

function telemetryBadge(status, detected) {
  if (!detected) return badge("not detected", "badge-muted");
  const classes = {
    enabled: "badge-ok",
    disabled: "badge-muted",
    missing: "badge-warn",
    misconfigured: "badge-warn",
  };
  return badge(status || "unknown", classes[status] || "badge-muted");
}

// A hook that needs a reinstall is still installed (repair rewrites it) but does not run, so it
// reads as a warning rather than as configured.
function hookStatusBadge(hook) {
  const status = hook.status || (hook.installed ? "configured" : "not_installed");
  if (status === "needs_reinstall") return badge("needs reinstall", "badge-warn");
  if (status === "disabled" || status === "shadowed") return badge(status, "badge-warn");
  return badge(status, hook.installed ? "badge-ok" : "badge-muted");
}

function parserBadge(config) {
  const status = config.parser_status || "unknown";
  const cls =
    status === "ok" ? "badge-ok" :
    status === "not_found" ? "badge-muted" :
    status === "partial" ? "badge-warn" :
    "badge-danger";
  const showReason = config.reason && status !== "ok" && status !== "not_found";
  return `${badge(status, cls)}${showReason ? `<br /><span class="muted">${escapeHTML(config.reason)}</span>` : ""}`;
}

function envKeysCell(server) {
  const keys = server.env_keys || [];
  const total = server.env_key_count || keys.length;
  const filtered = Math.max(0, total - keys.length);
  if (!keys.length) {
    return filtered ? `<span class="muted">${filtered} filtered</span>` : `<span class="muted">-</span>`;
  }
  const chips = keys.map((key) => badge(key, "badge-muted")).join(" ");
  return chips + (filtered ? ` <span class="muted">+${filtered} filtered</span>` : "");
}

function hashCell(value) {
  if (!value) return `<span class="muted">-</span>`;
  return escapeHTML(value);
}

function configSHAsByPathHash(configs) {
  const values = new Map();
  for (const config of configs || []) {
    if (config.path_hash && config.file_sha256) {
      values.set(config.path_hash, config.file_sha256);
    }
  }
  return values;
}

function configsByPath(configs) {
  const values = new Map();
  for (const config of configs || []) {
    if (config.path) {
      values.set(config.path, config);
    }
  }
  return values;
}

function configKindLabel(kind) {
  const labels = {
    native_config: "Native config",
    hook_config: "Hook config",
    plugin: "Plugin",
    profile: "Shell profile",
    managed_config: "Managed config",
  };
  return labels[kind] || kind || "unknown";
}

function renderEvents() {
  if (!$("#events")) return;
  if (isSessionsPage) renderSessions();
}

// Bound the DOM independently of the log scan. Filtering still searches all
// records, and the raw event inspector always receives the original index.
function pageRows(rows, size, key, selector, renderPage, scrollTarget) {
  const pages = Math.max(1, Math.ceil(rows.length / size));
  const page = state[key] = Math.min(state[key], pages);
  for (const pager of $$(selector)) {
    pager.hidden = pages === 1;
    if (pager.hidden) continue;
    pager.innerHTML = `<button type="button" data-step="-1" ${page === 1 ? "disabled" : ""}>Previous</button>
      <span>Page ${page} of ${pages}</span>
      <button type="button" data-step="1" ${page === pages ? "disabled" : ""}>Next</button>`;
    pager.onclick = event => {
      const button = event.target.closest("[data-step]");
      if (!button || button.disabled) return;
      state[key] += Number(button.dataset.step);
      if (key === "sessionPage") {
        const url = new URL(location.href);
        url.searchParams.set("page", state[key]);
        history.replaceState(null, "", url);
      }
      renderPage();
      const target = scrollTarget || $("#events").closest(".table-wrap");
      if (target.getBoundingClientRect().top < 0) target.scrollIntoView({ block: "start" });
    };
  }
  return rows.slice((page - 1) * size, page * size);
}

function renderSessions() {
  $("#session-pages").hidden = true;
  if (state.loading) {
    renderLoading();
    return;
  }
  if (state.error) {
    $("#events").innerHTML = `<tr><td colspan="4">Failed to load dashboard: ${escapeHTML(state.error.message)}</td></tr>`;
    return;
  }
  if (!state.sessions.length) {
    const message = hasActiveSessionFilters()
      ? "No sessions match this search. Clear filters or broaden the query."
      : "No sessions captured yet. Run a supported agent, or `beacon endpoint test-event`. If nothing appears, run `beacon endpoint doctor`.";
    $("#events").innerHTML = `<tr><td colspan="4">${message}</td></tr>`;
    return;
  }
  $("#events").innerHTML = pageRows(state.sessions, 25, "sessionPage", "#session-pages", renderSessions)
    .map((session) => sessionRowHTML(session))
    .join("");
  bindSessionRows();
}

function sessionRowHTML(session) {
  const title = session.original_prompt?.trim() || session.last_message?.trim() || session.last_action || "No prompt captured";
  const project = repositoryOptionLabel(session.repository);
  const agent = harnessLabel(session.harness) || "Unknown agent";
  const context = [agent, project, session.model || session.models?.[0]].filter(Boolean).join(" · ");
  const duration = durationLabel(session.first_event_at, session.last_event_at);
  const review = session.review_count || 0;
  const severity = session.max_severity;
  const signal = severity === "high" || severity === "critical" ? severity : "";
  const counts = ["tool", "command", "file", "mcp", "approval"].filter(k => session[k + "_count"])
    .map(k => `${k}: ${formatCount(session[k + "_count"])}`).join(" · ");
  return `
    <tr class="row-link" data-session-id="${escapeHTML(session.id)}">
      <td class="col-message">
        <div class="session-identity">
          ${conversationAppLogo(session.harness || "", "session-harness-logo")}
          <div>
            <a class="cell-link" href="${escapeHTML(sessionPageURL(session.id))}" title="${escapeHTML(session.id)}">${escapeHTML(truncateMiddle(title, 180))}</a>
            <div class="session-context">
              <span title="${escapeHTML(context)}">${escapeHTML(context)}</span>
              ${session.is_recurring ? `<strong>Recurring ×${formatCount(session.recurrence_count)}</strong>` : ""}
              ${sessionSharingIndicator(session.sharing)}
            </div>
          </div>
        </div>
      </td>
      <td class="session-volume" title="${escapeHTML(counts)}">
        ${countLabel(session.event_count, "event")}
        ${session.prompt_count ? `<small>${countLabel(session.prompt_count, "prompt")}</small>` : ""}
      </td>
      <td class="session-risk" title="${escapeHTML(severity ? "Highest severity: " + severity : "")}">
        ${review ? `<span class="review-flag ${signal ? "urgent" : ""}">${formatCount(review)} ${signal ? "to review · " + signal : "to review"}</span>` : '<span class="muted" aria-label="No review events">—</span>'}
      </td>
      <td class="session-last" title="${escapeHTML(formatTime(session.last_event_at))}">
        ${escapeHTML(sessionActivityTime(session.last_event_at))}
        ${session.first_event_at && duration !== "-" ? `<small>${escapeHTML(duration)}</small>` : ""}
      </td>
    </tr>
  `;
}

function countLabel(value, unit) {
  return `${formatCount(value)} ${unit}${value === 1 ? "" : "s"}`;
}

function sessionActivityTime(stamp) {
  const date = new Date(stamp);
  if (!stamp || Number.isNaN(date.getTime())) return "—";
  const today = new Date();
  if (date.toDateString() === today.toDateString()) return conversationTime(stamp);
  const year = date.getFullYear() !== today.getFullYear() ? "numeric" : undefined;
  return date.toLocaleDateString(undefined, { month: "short", day: "numeric", year });
}

// Sharing state comes from the session.shared record `beacon share` writes. The dashboard is
// read-only: it links to the shared trace and shows the refresh command to copy, and never shares.
function sessionSharingIndicator(sharing) {
  if (!sharing || !sharing.url) return "";
  const stale = sharing.state === "stale";
  return `<strong class="session-share-indicator${stale ? " session-share-stale" : ""}" title="${escapeHTML(stale ? "Shared; the session has newer activity than the shared trace" : "Shared on beacon.sh")}">${stale ? "Shared · stale" : "Shared"}</strong>`;
}

function safeShareURL(url) {
  return typeof url === "string" && /^https:\/\/[^\s"'<>]+$/.test(url) ? url : "";
}

function sessionSharingRowHTML(sharing) {
  if (!sharing || !sharing.url) return "";
  const url = safeShareURL(sharing.url);
  const stale = sharing.state === "stale";
  const link = url
    ? `<a href="${escapeHTML(url)}" target="_blank" rel="noopener noreferrer">${escapeHTML(url)}</a>`
    : escapeHTML(sharing.url);
  const detail = [sharing.visibility, stale ? "stale: newer local activity" : "up to date"].filter(Boolean).join(" · ");
  const hint = sharing.refresh_command
    ? `<span class="session-share-hint"><code>${escapeHTML(sharing.refresh_command)}</code> <button type="button" class="copy-share-refresh" data-command="${escapeHTML(sharing.refresh_command)}">Copy</button></span>`
    : "";
  return `${link}<small>${escapeHTML(detail)}</small>${hint}`;
}

function bindShareRefreshCopy(scope = document) {
  scope.querySelectorAll(".copy-share-refresh").forEach((button) => {
    button.onclick = async (event) => {
      event.stopPropagation();
      try {
        await navigator.clipboard.writeText(button.dataset.command || "");
        button.textContent = "Copied";
      } catch (_) {
        button.textContent = "Copy failed";
      }
      window.setTimeout(() => { button.textContent = "Copy"; }, 1400);
    };
  });
}

function bindSessionRows(scope = document) {
  const rows = scope.matches?.("tr[data-session-id]") ? [scope] : Array.from(scope.querySelectorAll("tr[data-session-id]"));
  rows.forEach((row) => {
    // The server sends Referrer-Policy: no-referrer. Keep the return filters in
    // this tab, out of the session URL and any links copied from it.
    const rememberList = () => {
      if (!isSessionsPage) return;
      try {
        sessionStorage.setItem("beacon.sessionList", JSON.stringify({ id: row.dataset.sessionId, search: location.search }));
      } catch { /* Back still opens the default list when storage is disabled. */ }
    };
    row.addEventListener("auxclick", event => {
      if (event.button === 1 && event.target.closest("a.cell-link")) rememberList();
    });
    row.addEventListener("click", (event) => {
      if (event.defaultPrevented || event.target.closest("button, input, select, textarea, a:not(.cell-link)")) return;
      rememberList();
      if (event.target.closest("a")) return;
      window.location.href = sessionPageURL(row.dataset.sessionId);
    });
  });
}

function sessionPageURL(id) {
  return `/session.html?id=${encodeURIComponent(id)}`;
}

function renderLoading() {
  setText("#result-meta", "Loading...");
  if ($("#session-pages")) $("#session-pages").hidden = true;
  const columns = isSessionsPage ? 4 : isSessionDetailPage ? 5 : 8;
  if ($("#events")) $("#events").innerHTML = `<tr><td colspan="${columns}">Loading ${isSessionsPage ? "sessions" : "events"}...</td></tr>`;
}

function sessionHarnessCell(session) {
  if (!session.harness) return "";
  const label = harnessLabel(session.harness);
  const logo = inventoryRuntimeLogos[String(session.harness).toLowerCase()];
  return `
    <span class="session-harness-cell">
      <span class="session-harness-logo">
        ${logo ? `<img src="${escapeHTML(logo)}" alt="${escapeHTML(label)} logo" loading="lazy" />` : escapeHTML(harnessInitials(session.harness))}
      </span>
      <span class="session-harness-name">${escapeHTML(label)}</span>
    </span>
  `;
}

function captureMethodLabel(value) {
  const labels = {
    hook: "Hooks",
    otlp: "OpenTelemetry",
    plugin: "Plugin",
    poll: "Poll",
    gateway: "Gateway",
    proxy: "Network proxy",
  };
  return labels[String(value).toLowerCase()] || value;
}

function signalAction(record) {
  const event = record.event || {};
  const info = event.event || {};
  if (info.category === "metric") return metricName(event) || info.action || "metric.observed";
  return info.action || "unknown";
}

function metricName(event) {
  return event.raw?.metric_name || event.message || "";
}

function primaryArtifact(event) {
  if (event.prompt?.text) return event.prompt.text;
  if (event.command?.command) return event.command.command;
  if (event.file?.path) return `${event.file.operation || "file"} ${event.file.path}`;
  if (event.mcp?.server || event.mcp?.tool) return [event.mcp.server, event.mcp.tool].filter(Boolean).join(" / ");
  if (event.tool?.name || event.tool?.command) return [event.tool.name, event.tool.command].filter(Boolean).join(" ");
  if (event.approval?.decision || event.approval?.reason) return [event.approval.decision, event.approval.reason].filter(Boolean).join(": ");
  if (event.policy?.decision || event.policy?.name) return [event.policy.decision, event.policy.name].filter(Boolean).join(": ");
  if (event.event?.category === "metric") return metricName(event);
  return event.model || event.branch || "";
}

function detailSummary(record) {
  const event = record.event || {};
  const info = event.event || {};
  const reports = record.phase?.reports || [];
  const rows = [
    ["Action", signalAction(record)],
    ["Category", info.category],
    ["Severity", event.severity],
    ["Wazuh level", record.wazuh_level || ""],
    ["Harness", event.harness?.name],
    ["Model", event.model],
    ["Session", event.session?.id],
    ["Repository", repositoryLabel(event)],
    ["Prompt", event.prompt?.text],
    ["Artifact", event.prompt?.text ? "" : primaryArtifact(event)],
    ["Approval", event.approval ? [event.approval.decision, event.approval.reason].filter(Boolean).join(": ") : ""],
    ["Policy", event.policy ? [event.policy.decision, event.policy.name, event.policy.reason].filter(Boolean).join(": ") : ""],
    ["Content", event.content ? `${event.content.retention}${event.content.redacted ? ", redacted" : ""}${event.content.truncated ? ", truncated" : ""}` : ""],
    ["Outcome", record.phase?.outcome],
    ["Reported by", reports.length > 1 ? reports.map((report) => `${captureMethodLabel(report.collection_method || "unknown")} (${report.id})`).join(", ") : ""],
  ].filter(([, value]) => value);
  return rows
    .map(([label, value]) => {
      const key = detailFilterKey(label);
      const displayValue = label === "Session" ? formatSessionID(value) : value;
      return `
        <div>
          <span class="muted">${escapeHTML(label)}</span>
          <strong>${escapeHTML(displayValue)}</strong>
          ${key ? `<button type="button" class="text-button" data-apply-filter="${escapeHTML(key)}" data-value="${escapeHTML(value)}">Filter by this</button>` : ""}
        </div>
      `;
    })
    .join("");
}

function renderSessionOverview(detail) {
  const session = detail.session || {};
  const records = detail.events || [];
  const events = records.map((record) => record.event || {});
  const firstEvent = events[0] || {};
  const harness = session.harness || firstNonEmpty(events.map((event) => event.harness?.name)) || "agent";
  const start = session.first_event_at || firstEvent.timestamp;
  const end = session.last_event_at || events[events.length - 1]?.timestamp;
  const title = `${harnessLabel(harness)} session`;
  setText("#session-page-title", title);
  setText("#session-full-id", session.id || "");
  setText("#session-time-range", sessionTimeRange(start, end));
  const promptText = session.original_prompt || "No prompt captured";
  setText("#session-prompt", promptText);
  setText("#session-prompt-dialog-content", promptText);

  const badges = [
    session.review_count
      ? `<span class="session-badge session-badge-risk">${formatCount(session.review_count)} ${session.review_count === 1 ? "event needs" : "events need"} review</span>`
      : `<span class="session-badge session-badge-ok">No events to review</span>`,
    `<span class="session-badge session-badge-info">${formatCount(session.event_count || records.length)} ${(session.event_count || records.length) === 1 ? "event" : "events"} captured</span>`,
  ];
  if (session.sharing && session.sharing.url) {
    badges.push(session.sharing.state === "stale"
      ? `<span class="session-badge session-badge-risk">Shared · stale</span>`
      : `<span class="session-badge session-badge-ok">Shared</span>`);
  }
  $("#session-badges").innerHTML = badges.join("");

  renderSessionMetadata(session, records, detail.token_usage);
  renderSessionActivity(session, records);
  bindSessionOverviewActions(session.id || "");
}

// reportedPaths are the capture paths that reported a row: every report of its phase, or the
// row's own path for a record that names none.
function reportedPaths(record) {
  const reports = record.phase?.reports || [];
  const methods = reports.length ? reports.map((report) => report.collection_method) : [record.event?.harness?.collection_method];
  return uniqueValues(methods).map(captureMethodLabel);
}

function renderSessionMetadata(session, records, tokenUsage) {
  const events = records.map((record) => record.event || {});
  const userName = firstNonEmpty(events.map((event) => event.user?.name)) || "Local user";
  const device = firstNonEmpty(events.map((event) => event.endpoint?.hostname))
    || firstNonEmpty(events.map((event) => event.endpoint?.os))
    || "Local endpoint";
  const harness = session.harness || firstNonEmpty(events.map((event) => event.harness?.name)) || "-";
  const methods = uniqueValues(records.flatMap(reportedPaths));
  const models = uniqueValues(events.map((event) => event.model));
  // The session's usage as the token report counts it, over every capture path's report: a sum of
  // the rows' own usage would count a turn two paths reported twice.
  const totals = tokenUsage?.totals || {};
  const usage = { tokens: usageTotal(totals), cost: Number(totals.cost_usd || 0) };
  const rows = [
    {
      label: "User",
      value: `<span class="session-person"><i>${escapeHTML(userName.slice(0, 1).toUpperCase())}</i>${escapeHTML(userName)}</span>`,
    },
    { label: "Environment", value: `<span class="session-meta-pill">Endpoint</span>` },
    { label: "Device", value: `<span class="session-device"><i aria-hidden="true"></i>${escapeHTML(device)}</span>` },
    {
      label: "Harness",
      value: `${sessionHarnessCell({ harness })}${methods.length ? `<small>${escapeHTML(methods.join(", "))}</small>` : ""}`,
      className: "session-meta-harness",
    },
    { label: "Model", value: models.length ? escapeHTML(models.join(", ")) : `<span class="muted">-</span>`, className: "mono" },
    { label: "Tokens", value: usage.tokens ? tokenCountHTML(usage.tokens) : `<span class="muted">-</span>` },
    { label: "Reported Cost", value: usage.cost ? `$${escapeHTML(costAmount(usage.cost))}` : `<span class="muted">-</span>` },
    { label: "Repository", value: session.repository ? escapeHTML(repositoryOptionLabel(session.repository)) : `<span class="muted">-</span>`, className: "mono" },
    { label: "Branch", value: session.branch ? escapeHTML(session.branch) : `<span class="muted">-</span>`, className: "mono" },
  ];
  if (session.sharing && session.sharing.url) {
    rows.push({ label: "Shared", value: sessionSharingRowHTML(session.sharing), className: "session-meta-sharing" });
  }
  $("#session-metadata").innerHTML = rows.map((row) => `
    <div class="session-meta-item ${row.className || ""}">
      <span>${escapeHTML(row.label)}</span>
      <strong>${row.value}</strong>
    </div>
  `).join("");
  bindShareRefreshCopy($("#session-metadata"));
}

function renderSessionActivity(session, records) {
  const categoryConfig = [
    ["tool", "Tools", "#0ea5b7"],
    ["command", "Commands", "#7c3aed"],
    ["file", "Files", "#3b82f6"],
    ["prompt", "Prompts", "#a855f7"],
    ["approval", "Approvals", "#10b981"],
    ["mcp", "MCP", "#d946ef"],
    ["other", "Other", "#cbd5e1"],
  ];
  const counts = Object.fromEntries(categoryConfig.map(([key]) => [key, 0]));
  for (const record of records) counts[sessionEventCategory(record)]++;
  const duration = durationLabel(session.first_event_at, session.last_event_at);
  setText("#session-activity-summary", `${duration} session · ${records.length} events · peak ${peakEventsPerBucket(records)} per interval`);
  $("#session-activity-legend").innerHTML = categoryConfig
    .filter(([key]) => counts[key] > 0)
    .map(([key, label, color]) => `<span><i data-session-color="${escapeHTML(color)}"></i>${escapeHTML(counts[key])} ${escapeHTML(label)}</span>`)
    .join("");

  const buckets = sessionActivityBuckets(records, 24);
  const max = Math.max(1, ...buckets.map((bucket) => bucket.total));
  const start = session.first_event_at;
  const end = session.last_event_at;
  $("#session-activity-chart").innerHTML = `
    <div class="session-chart-y"><span>${escapeHTML(max)}</span><span>${escapeHTML(Math.ceil(max / 2))}</span><span>0</span></div>
    <div class="session-chart-plot">
      <div class="session-chart-grid" aria-hidden="true"></div>
      <div class="session-chart-bars">
        ${buckets.map((bucket) => `
          <div class="session-chart-bar" title="${escapeHTML(bucket.total)} event${bucket.total === 1 ? "" : "s"}">
            <div data-session-height="${(bucket.total / max) * 100}">
              ${categoryConfig.map(([key, , color]) => bucket.counts[key] ? `<span data-session-flex="${bucket.counts[key]}" data-session-color="${escapeHTML(color)}"></span>` : "").join("")}
            </div>
          </div>
        `).join("")}
      </div>
      <div class="session-chart-axis">
        <span>${escapeHTML(formatClockTime(start))}</span>
        <span>${escapeHTML(formatClockTime(midpointTimestamp(start, end)))}</span>
        <span>${escapeHTML(formatClockTime(end))}</span>
      </div>
    </div>
  `;

  const severityOrder = [
    ["critical", "#be123c"],
    ["high", "#e11d48"],
    ["medium", "#f59e0b"],
    ["low", "#06b6d4"],
    ["info", "#3b82f6"],
  ];
  const severities = {};
  for (const record of records) {
    const severity = record.event?.severity || "info";
    severities[severity] = (severities[severity] || 0) + 1;
  }
  const severityMax = Math.max(1, ...Object.values(severities));
  $("#session-severity-breakdown").innerHTML = `
    <h3>Breakdown by severity</h3>
    ${severityOrder.filter(([key]) => severities[key]).map(([key, color]) => `
      <div class="session-severity-row">
        <div><strong>${escapeHTML(titleCase(key))}</strong><span>${escapeHTML(severities[key])}</span></div>
        <i><b data-session-width="${(severities[key] / severityMax) * 100}" data-session-color="${escapeHTML(color)}"></b></i>
      </div>
    `).join("")}
  `;
  applySessionActivityStyles();
}

function applySessionActivityStyles() {
  $$("[data-session-color]").forEach((element) => {
    element.style.backgroundColor = element.dataset.sessionColor;
  });
  $$("[data-session-height]").forEach((element) => {
    element.style.height = `${element.dataset.sessionHeight}%`;
  });
  $$("[data-session-width]").forEach((element) => {
    element.style.width = `${element.dataset.sessionWidth}%`;
  });
  $$("[data-session-flex]").forEach((element) => {
    element.style.flexGrow = element.dataset.sessionFlex;
  });
}

function bindSessionOverviewActions(sessionID) {
  const copy = $("#copy-session-id");
  if (copy) {
    copy.onclick = async () => {
      try {
        await navigator.clipboard.writeText(sessionID);
        copy.textContent = "Copied";
      } catch (_) {
        copy.textContent = "Copy failed";
      }
      window.setTimeout(() => { copy.textContent = "Copy"; }, 1400);
    };
  }
  const toggle = $("#toggle-session-prompt");
  const dialog = $("#session-prompt-dialog");
  const close = $("#close-session-prompt");
  if (toggle && dialog) {
    toggle.onclick = () => dialog.showModal();
  }
  if (close && dialog) {
    close.onclick = () => dialog.close();
    dialog.onclick = (event) => {
      if (event.target === dialog) dialog.close();
    };
  }
}

function sessionActivityBuckets(records, bucketCount) {
  const timestamps = records.map((record) => new Date(record.event?.timestamp || 0).getTime()).filter(Number.isFinite);
  const start = Math.min(...timestamps);
  const end = Math.max(...timestamps);
  const span = Math.max(1, end - start);
  const buckets = Array.from({ length: bucketCount }, () => ({
    total: 0,
    counts: { tool: 0, command: 0, file: 0, prompt: 0, approval: 0, mcp: 0, other: 0 },
  }));
  for (const record of records) {
    const timestamp = new Date(record.event?.timestamp || 0).getTime();
    const index = Number.isFinite(timestamp) ? Math.min(bucketCount - 1, Math.floor(((timestamp - start) / span) * bucketCount)) : 0;
    const category = sessionEventCategory(record);
    buckets[index].total++;
    buckets[index].counts[category]++;
  }
  return buckets;
}

function peakEventsPerBucket(records) {
  return Math.max(0, ...sessionActivityBuckets(records, 24).map((bucket) => bucket.total));
}

// The chart's bucket for an event, from its kind as the server decided it (EventKind, the same kind
// the session's counts come from): the page classifies no event itself.
const sessionKindBuckets = { user_message: "prompt", tool: "tool", command: "command", file: "file", mcp: "mcp", approval: "approval" };

function sessionEventCategory(record) {
  return sessionKindBuckets[record.kind] || "other";
}

function firstNonEmpty(values) {
  return values.find((value) => String(value || "").trim()) || "";
}

function uniqueValues(values) {
  return Array.from(new Set(values.map((value) => String(value || "").trim()).filter(Boolean)));
}

function possessive(value) {
  return `${value}${value.endsWith("s") ? "'" : "'s"}`;
}

function sessionDateTitle(start, end) {
  const first = new Date(start || 0);
  const last = new Date(end || start || 0);
  if (Number.isNaN(first.getTime())) return "";
  const date = first.toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" });
  return ` on ${date} from ${first.toLocaleTimeString()} to ${Number.isNaN(last.getTime()) ? "-" : last.toLocaleTimeString()}`;
}

function sessionTimeRange(start, end) {
  if (!start) return "";
  return `${formatTime(start)} → ${formatTime(end || start)} · duration ${durationLabel(start, end)}`;
}

function durationLabel(start, end) {
  const first = new Date(start || 0).getTime();
  const last = new Date(end || start || 0).getTime();
  if (!Number.isFinite(first) || !Number.isFinite(last)) return "-";
  let seconds = Math.max(0, Math.round((last - first) / 1000));
  const hours = Math.floor(seconds / 3600);
  seconds %= 3600;
  const minutes = Math.floor(seconds / 60);
  seconds %= 60;
  return [hours ? `${hours}h` : "", minutes ? `${minutes}m` : "", `${seconds}s`].filter(Boolean).join(" ");
}

function formatClockTime(timestamp) {
  if (!timestamp) return "";
  const parsed = new Date(timestamp);
  return Number.isNaN(parsed.getTime()) ? "" : parsed.toLocaleTimeString();
}

function midpointTimestamp(start, end) {
  const first = new Date(start || 0).getTime();
  const last = new Date(end || start || 0).getTime();
  return Number.isFinite(first) && Number.isFinite(last) ? new Date(first + ((last - first) / 2)).toISOString() : "";
}

function titleCase(value) {
  return String(value || "").replace(/\b\w/g, (char) => char.toUpperCase());
}

function repositoryLabel(event) {
  return [event.repository, event.branch].filter(Boolean).join(" @ ");
}

function formatSessionID(value, fallback = "") {
  const sessionID = String(value || "").trim();
  if (!sessionID) return fallback;
  return sessionID.slice(-4);
}

function displayFilterValue(key, value) {
  if (key === "session") return formatSessionID(value);
  if (key === "harness") return harnessLabel(value);
  if (key === "severity" && value === "high,critical") return "High or critical";
  if (key === "review" && value === "true") return "Required";
  if (key === "outcome" && value === "denied_or_blocked") return "Denied or blocked";
  return value;
}

function badge(value, className) {
  return `<span class="badge ${escapeHTML(className)}">${escapeHTML(value)}</span>`;
}

function formatTime(timestamp) {
  if (!timestamp) return "";
  const parsed = new Date(timestamp);
  if (Number.isNaN(parsed.getTime())) return timestamp;
  return parsed.toLocaleString();
}

function timestampCellHTML(timestamp) {
  if (!timestamp) return "";
  const parsed = new Date(timestamp);
  if (Number.isNaN(parsed.getTime())) return escapeHTML(timestamp);
  return `<span class="timestamp-date">${escapeHTML(parsed.toLocaleDateString())}</span><span class="timestamp-time">${escapeHTML(parsed.toLocaleTimeString())}</span>`;
}

function labelForParam(key) {
  const labels = {
    q: "search",
    mcp: "MCP",
    wazuh_level: "Wazuh",
  };
  return labels[key] || key.replaceAll("_", " ");
}

function renderFilterOptions() {
  if (!$("#filters")) return;
  const summary = state.summary || {};
  // Top-five lists drive the overview. The filters must offer every match.
  const choices = (counts, top) => counts
    ? Object.entries(counts).map(([name, count]) => ({ name, count })).sort((a, b) => b.count - a.count || a.name.localeCompare(b.name))
    : top || [];
  renderFacet("#harness-filter", "All agents", choices(summary.counts_by_harness, summary.top_harnesses), harnessLabel);
  renderFacet("#model-filter", "All models", choices(summary.counts_by_model, summary.top_models), String);
  renderFacet("#repository-filter", "All repositories", choices(summary.counts_by_repository, summary.top_repositories), repositoryOptionLabel);
}

function renderFacet(selector, allLabel, values, label) {
  const select = $(selector);
  const current = select.value;
  const options = values.map(({ name, count }) =>
    new Option(`${label(name)} (${formatCount(count)} ${count === 1 ? "event" : "events"})`, name));
  select.replaceChildren(new Option(allLabel, ""), ...options);
  ensureFacetOption(select, current);
  select.value = current;
}

function repositoryOptionLabel(value) {
  if (!value) return "";
  const parts = value.split("/").filter(Boolean);
  return parts.length ? parts[parts.length - 1] : value;
}

// Labels for names the API reports beside runtimes that are no runtime: Beacon's own CLI, and the
// shared .agents skills directory every skill-reading runtime loads.
const nonRuntimeLabels = {
  cli: "Beacon CLI",
  agent_skills: "Agent Skills",
};

// harnessLabel is what a person is shown for a runtime: its display name in the registry the
// server serves (status.harness_names), by canonical name. A name the registry does not know is
// shown as written.
function harnessLabel(value) {
  return state.status?.harness_names?.[value] || nonRuntimeLabels[value] || value;
}

// harnessViews names the session view each harness gets on the session page: "chat" for chat apps,
// "meeting" for apps that answer questions about a meeting, and "coding" for agents.
// The event log is always available, including when no conversation was recorded.
const harnessViews = {
  claude_desktop: "chat",
  claude_web: "chat",
  chatgpt_desktop: "chat",
  chatgpt_web: "chat",
  gemini_web: "chat",
  perplexity_web: "chat",
  grok_web: "chat",
  grok_desktop: "chat",
  granola: "meeting",
};

function harnessView(value) {
  return harnessViews[String(value || "").toLowerCase()] || "coding";
}

// harnessAppName is what a conversation calls the app's side of it.
function harnessAppName(value) {
  const names = {
    claude_desktop: "Claude",
    claude_web: "Claude",
    chatgpt_desktop: "ChatGPT",
    chatgpt_web: "ChatGPT",
    gemini_web: "Gemini",
    perplexity_web: "Perplexity",
    grok_web: "Grok",
    grok_desktop: "Grok",
    granola: "Granola",
  };
  return names[String(value || "").toLowerCase()] || harnessLabel(value) || "Assistant";
}

function restoreRangeFromURL() {
  const range = $("#range-filter");
  if (!range) return;
  const params = new URLSearchParams(window.location.search);
  const value = params.get("range");
  if (value && Array.from(range.options).some((opt) => opt.value === value)) {
    range.value = value;
  }
}

function setupSessionFilters() {
  const form = $("#filters");
  if (!form) return;
  const toggle = $("#toggle-filters");
  const extra = $("#more-filters");
  const showFilters = visible => {
    toggle.setAttribute("aria-expanded", String(visible));
    extra.hidden = !visible;
  };
  form.addEventListener("keydown", event => {
    if (event.key === "Escape" && !extra.hidden) {
      showFilters(false);
      toggle.focus();
    }
  });
  toggle.onclick = () => showFilters(extra.hidden);
  form.elements.q.addEventListener("search", () => {
    if (!form.elements.q.value && new URLSearchParams(location.search).has("q")) {
      load({ updateLocation: true }).catch(console.error);
    }
  });
  restoreRangeFromURL();
  syncSinceFromRange({ preserveExisting: true });
  $("#range-filter")?.addEventListener("change", () => {
    syncSinceFromRange();
    load({ updateLocation: true }).catch(console.error);
  });
  form.addEventListener("change", (event) => {
    if (event.target?.id === "range-filter") return;
    if (event.target?.matches("select[name]")) load({ updateLocation: true }).catch(console.error);
  });
}

function rangeStart(range) {
  const days = { "24h": 1, "7d": 7, "30d": 30 }[range];
  return days ? new Date(Date.now() - days * 86400000).toISOString() : "";
}

function syncSinceFromRange({ preserveExisting = false } = {}) {
  const range = $("#range-filter");
  const since = $("#since-filter");
  if (!range || !since) return;
  if (preserveExisting && since.value) return;
  since.value = rangeStart(range.value);
  // Remembered so hasActiveSessionFilters can tell the default range's since from one a link set.
  since.dataset.fromRange = since.value;
}

function detailFilterKey(label) {
  switch (label) {
    case "Action":
      return "action";
    case "Category":
      return "category";
    case "Severity":
      return "severity";
    case "Harness":
      return "harness";
    case "Model":
      return "model";
    case "Session":
      return "session";
    case "Repository":
      return "repository";
    default:
      return "";
  }
}

function setFilters(filters, { reset = false } = {}) {
  if (reset) clearFields(false);
  for (const [key, value] of Object.entries(filters)) {
    const input = $(`[name="${key}"]`);
    if (input) input.value = value;
  }
  if (!Object.prototype.hasOwnProperty.call(filters, "since")) syncSinceFromRange();
  load({ updateLocation: true }).catch(console.error);
}

function applyFilters(filters, options = {}) {
  if (isOverviewPage) {
    const params = new URLSearchParams(queryStringFromObject(filters));
    params.set("range", overviewRange);
    params.set("session_state", "");
    window.location.href = `/?${params.toString()}`;
    return;
  }
  setFilters(filters, options);
}

function queryStringFromObject(values) {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(values)) {
    if (value) params.set(key, value);
  }
  return params.toString();
}

function clearFilter(key) {
  if (!$("#filters")) return;
  const input = $(`[name="${key}"]`);
  if (input) input.value = "";
  load({ updateLocation: true }).catch(console.error);
}

function clearFields(loadAfter = true) {
  if (!$("#filters")) return;
  const sessionState = $("#session-state-filter")?.value ?? "captured";
  for (const field of formFields) {
    const input = $(`[name="${field}"]`);
    if (input) input.value = field === "limit" ? "500" : field === "session_state" ? sessionState : "";
  }
  syncSinceFromRange();
  if (loadAfter) load({ updateLocation: true }).catch(console.error);
}

const graphemes = new Intl.Segmenter(undefined, { granularity: "grapheme" });

// truncateMiddle shortens value to maxLength visible characters, keeping both ends. It cuts between
// graphemes, so an emoji, flag or accented letter at the cut stays whole. It reads only the
// characters it keeps, so a long prompt costs no more than a short one.
function truncateMiddle(value, maxLength) {
  value = String(value || "");
  // Every grapheme is at least one UTF-16 unit, so a string this short has nothing to cut.
  if (value.length <= maxLength) return value;
  const segments = graphemes.segment(value);
  const head = [];
  for (const { segment } of segments) {
    if (head.length === maxLength) {
      const keep = Math.floor((maxLength - 3) / 2);
      const tail = [];
      for (let end = value.length; tail.length < keep; ) {
        const last = segments.containing(end - 1);
        tail.push(last.segment);
        end = last.index;
      }
      return `${head.slice(0, keep).join("")}...${tail.reverse().join("")}`;
    }
    head.push(segment);
  }
  return value;
}

function escapeHTML(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function applyPreset(name) {
  $$(".quick-filters [data-preset]").forEach((button) => button.classList.toggle("active", button.dataset.preset === name));
  applyFilters(presets[name] || {}, { reset: true });
}

function applyInsight(kind, value) {
  const key =
    kind === "Top Actions" ? "action" :
    kind === "Top Repositories" ? "repository" :
    kind === "Agent Harnesses" ? "harness" :
    kind === "Models" ? "model" :
    "mcp";
  applyFilters({ [key]: value });
}

function clearSearch() {
  clearFields();
}

// Token Usage ranges: how far back /api/tokens looks, whether the throughput chart folds the
// hourly series into the viewer's local days, and how many chart rows the range can fill. The
// server only cuts UTC-aligned buckets, so days are built here rather than asked for as 24h
// buckets, which would split each local day at UTC midnight. A window starting mid-hour or
// mid-day touches one more bucket than its length, hence 25, 8 and 31.
const TOKEN_RANGES = {
  "24h": { ms: 24 * 60 * 60 * 1000, days: false, rows: 25 },
  "7d": { ms: 7 * 24 * 60 * 60 * 1000, days: true, rows: 8 },
  "30d": { ms: 30 * 24 * 60 * 60 * 1000, days: true, rows: 31 },
  all: { ms: 0, days: false, rows: 24 },
};

function tokenRange(params) {
  const range = params.get("range") || "";
  return Object.hasOwn(TOKEN_RANGES, range) ? range : "all";
}

function syncTokenRangePills(range) {
  $$("[data-token-range]").forEach((button) => {
    const active = button.dataset.tokenRange === range;
    button.classList.toggle("active", active);
    button.setAttribute("aria-pressed", active ? "true" : "false");
  });
}

function initTokenRangePills() {
  $$("[data-token-range]").forEach((button) => {
    button.addEventListener("click", () => {
      const params = new URLSearchParams(window.location.search);
      if (button.dataset.tokenRange === "all") {
        params.delete("range");
      } else {
        params.set("range", button.dataset.tokenRange);
      }
      const query = params.toString();
      window.history.replaceState(null, "", query ? `${window.location.pathname}?${query}` : window.location.pathname);
      loadTokens().catch(console.error);
    });
  });
}

// A range click and the 15s refresh can overlap; only the newest load may render.
let tokenLoadSeq = 0;

async function loadTokens() {
  const seq = ++tokenLoadSeq;
  const params = new URLSearchParams(window.location.search);
  const range = tokenRange(params);
  syncTokenRangePills(range);
  const tokenParams = new URLSearchParams({ bucket: "1h" });
  if (TOKEN_RANGES[range].ms) {
    tokenParams.set("since", new Date(Date.now() - TOKEN_RANGES[range].ms).toISOString());
  }
  const session = (params.get("session") || "").trim();
  if (session) tokenParams.set("session", session);
  try {
    const [status, report] = await Promise.all([
      getJSON("/api/status"),
      getJSON(`/api/tokens?${tokenParams.toString()}`),
    ]);
    if (seq !== tokenLoadSeq) return;
    state.status = status;
    state.error = null;
    renderTokensPage(report, session, TOKEN_RANGES[range]);
  } catch (err) {
    if (seq !== tokenLoadSeq) return;
    state.error = err;
    setText("#token-meta", `Failed to load token usage: ${err.message}`);
  }
}

function renderTokensPage(report, session, range = TOKEN_RANGES.all) {
  setText("#log-path", state.status?.log_path || "Runtime log unavailable");
  setText("#token-meta", `${formatCount(report.events_with_usage)} of ${formatCount(report.total_events)} capture records include usage`);
  setText("#throughput-title", range === TOKEN_RANGES.all ? "Last 24 active hours" : range.days ? "Daily token usage" : "Hourly token usage");
  renderTokenCards(report.totals || {}, report.pricing);
  renderTokenInsights(report.insights || [], report.insight_coverage || []);
  renderTokenThroughput(report.series || [], range);
  renderTokenSplit(report.totals || {});
  renderTokenBreakdowns(report);
  renderUtilizationRows(report.utilization || []);
  renderUsageGroupRows("#token-models", report.by_model || [], "model");
  renderUsageGroupRows("#token-sessions", report.by_session || [], "session");
  renderUsageGroupRows("#token-users", report.by_user || []);
  renderUsageGroupRows("#token-runs", report.by_run || []);
  renderUsageGroupRows("#token-harnesses", report.by_harness || [], "harness");
  renderUsageGroupRows("#token-repositories", report.by_repository || []);
  renderSessionDetail(report.session_detail, session);
  labelNarrowTables();
}

function renderTokenInsights(insights, coverage) {
  const panel = $("#token-insights");
  if (!panel) return;
  const notes = coverage.filter((rule) => rule.detail).map((rule) =>
    `<p class="muted"><strong>${escapeHTML(rule.title)}:</strong> ${escapeHTML(rule.detail)}</p>`
  );
  if (!insights.length && !notes.length) {
    panel.textContent = "No findings from the available cache and context telemetry in this window.";
    return;
  }
  const cards = insights.map((item) => {
    const sessions = item.sessions || [];
    const links = sessions.slice(0, 5).map((session) => {
      const params = new URLSearchParams(window.location.search);
      params.set("session", session);
      return `<a href="?${escapeHTML(params.toString())}">${escapeHTML(formatSessionID(session))}</a>`;
    });
    return `<article class="card">
      <h3>${escapeHTML(item.title)} <span class="muted">${escapeHTML(harnessLabel(item.harness))}</span></h3>
      <p>${escapeHTML(item.detail)}</p>
      <p>${escapeHTML(item.recommendation)}</p>
      ${typeof item.impact_usd === "number" ? `<p class="muted">Estimated savings: $${escapeHTML(item.impact_usd.toFixed(6))}. ${escapeHTML(item.impact_assumption)}</p>` : ""}
      ${links.length ? `<p>Sessions: ${links.join(", ")}${sessions.length > links.length ? ` and ${sessions.length - links.length} more` : ""}</p>` : ""}
    </article>`;
  });
  panel.innerHTML = [...cards, ...notes].join("");
}

// The server writes every usage object's total (total_tokens: input, output, cache reads and
// writes, each once), so every view shows the one total the CLI prints.
function usageTotal(usage = {}) {
  return usage.total_tokens || 0;
}

// The estimate is labeled wherever it appears: it is a list price from the embedded catalog
// (or the operator's pricing overrides file), not what anyone was billed, and it sits beside the
// runtime-reported cost rather than in it.
function estimateHint(totals, pricing) {
  const overrides = pricing?.overrides;
  const parts = [overrides && !overrides.error ? "list price + overrides" : "list price"];
  const catalog = pricing?.catalog;
  if (catalog?.generated_at) parts.push(`catalog ${catalog.generated_at}`);
  if (overrides?.error) parts.push("overrides file invalid, not used");
  if (totals.unpriced_events) parts.push(`${totals.unpriced_events} unpriced events excluded`);
  return parts.join(" · ");
}

function costAmount(value) {
  if (!value) return "–";
  if (value < .0001) return "<0.0001";
  return value.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: value < 1 ? 4 : 2 });
}

function formatEstimatedCost(usage = {}) {
  if (usage.estimated_cost_usd) return `~${costAmount(usage.estimated_cost_usd)}`;
  return usage.unpriced_events ? "?" : "-";
}

function renderTokenCards(totals, pricing) {
  if (!$("#token-cards")) return;
  const cached = (totals.cache_read_input_tokens || 0) + (totals.cache_creation_input_tokens || 0);
  const cards = [
    { label: "Total Tokens", tokens: usageTotal(totals), hint: "input, cache and output" },
    { label: "Fresh input", tokens: totals.input_tokens, hint: "excludes cache" },
    { label: "Output Tokens", tokens: totals.output_tokens, hint: "includes reasoning" },
    { label: "Cached Tokens", tokens: cached },
    { label: "Reasoning", tokens: totals.reasoning_output_tokens, hint: "part of output" },
    { label: "Reported cost (USD)", cost: costAmount(totals.cost_usd), hint: "runtime-reported only" },
    { label: "Est. cost (USD)", cost: formatEstimatedCost(totals), hint: estimateHint(totals, pricing) },
  ];
  $("#token-cards").innerHTML = cards
    .map((card) => `
      <div class="card">
        <span class="muted">${escapeHTML(card.label)}</span>
        <span class="value">${card.cost === undefined ? tokenCountHTML(card.tokens) : escapeHTML(card.cost)}</span>
        ${card.hint ? `<span class="muted">${escapeHTML(card.hint)}</span>` : ""}
      </div>
    `)
    .join("");
}

function renderTokenSplit(totals) {
  const el = $("#token-split");
  if (!el) return;
  const freshInput = totals.input_tokens || 0;
  const cached = (totals.cache_read_input_tokens || 0) + (totals.cache_creation_input_tokens || 0);
  const output = totals.output_tokens || 0;
  const reasoning = totals.reasoning_output_tokens || 0;
  const segments = [
    { name: "Input (fresh)", value: freshInput, color: "#0f7498" },
    { name: "Cached input", value: cached, color: "#10b981" },
    { name: "Output", value: output, color: "#7dd3fc" },
  ].filter((segment) => segment.value > 0);
  const total = segments.reduce((sum, segment) => sum + segment.value, 0);
  if (!total) {
    el.innerHTML = emptyAnalytics("No token split available for this range");
    return;
  }
  let cursor = 0;
  const stops = segments.map((segment) => {
    const start = cursor;
    cursor += (segment.value / total) * 100;
    return `${segment.color} ${start}% ${cursor}%`;
  }).join(", ");
  el.innerHTML = `
    <div class="token-donut">
      <div>
        <strong>${tokenCountHTML(total)}</strong>
        <span>total tokens</span>
      </div>
    </div>
    <div class="token-split-legend">
      ${segments.map((segment) => `
        <div>
          <span><i></i>${escapeHTML(segment.name)}</span>
          <em>${escapeHTML(formatWholePercent(segment.value / total))}</em>
          <strong>${tokenCountHTML(segment.value)}</strong>
        </div>
      `).join("")}
    </div>
    ${reasoning > 0 && output > 0 ? `<p class="muted token-reasoning-note">Reasoning: ${tokenCountHTML(reasoning)} tokens (included in output).</p>` : ""}
  `;
  el.querySelector(".token-donut").style.backgroundImage = `conic-gradient(${stops})`;
  el.querySelectorAll(".token-split-legend i").forEach((dot, i) => {
    dot.style.backgroundColor = segments[i].color;
  });
}

function renderTokenBreakdowns(report) {
  const el = $("#token-breakdowns");
  if (!el) return;
  const rows = [
    {
      title: "Tokens by model",
      items: report.by_model || [],
      emptyLabel: "No model token attribution for this range.",
    },
    {
      title: "Tokens by harness",
      items: report.by_harness || [],
      emptyLabel: "No harness token attribution for this range.",
      labelFormatter: harnessLabel,
    },
    {
      title: "Tokens by session",
      items: report.by_session || [],
      emptyLabel: "No session token attribution for this range.",
      labelFormatter: formatSessionID,
      sessionLinks: true,
    },
  ];
  el.innerHTML = rows.map((row) => tokenBreakdownRowHTML(row)).join("");
  applyChartStyles(el);
  $$("[data-token-breakdown-session]").forEach((button) => {
    button.addEventListener("click", () => {
      const params = new URLSearchParams(window.location.search);
      params.set("session", button.dataset.tokenBreakdownSession);
      window.location.search = params.toString();
    });
  });
}

function tokenBreakdownRowHTML({ title, items, emptyLabel, labelFormatter = String, sessionLinks = false }) {
  const groups = items.map(item => ({ ...item, total: usageTotal(item.usage) }));
  const total = groups.reduce((sum, item) => sum + item.total, 0);
  const visible = groups.filter(item => item.total || item.usage?.cost_usd).slice(0, 6);
  const max = Math.max(1, ...visible.map(item => item.total));
  return `<section class="analytics-panel">
    <div class="panel-title-row">
      <h2>${escapeHTML(title)}</h2><span class="panel-total">${tokenCountHTML(total)}</span>
    </div>
    ${visible.length ? `<div class="usage-ranking">${visible.map((item, index) => {
      const tag = sessionLinks ? "button" : "div";
      const attr = sessionLinks ? `type="button" data-token-breakdown-session="${escapeHTML(item.key)}"` : "";
      return `<${tag} ${attr}>
        <span title="${escapeHTML(item.key)}">${escapeHTML(labelFormatter(item.key))}</span>
        <small>${formatWholePercent(total ? item.total / total : 0)}</small>
        <strong>${tokenCountHTML(item.total)}</strong>
        <i data-width="${item.total / max * 100}" data-swatch="${index}"></i>
      </${tag}>`;
    }).join("")}</div>` : emptyAnalytics(emptyLabel)}
  </section>`;
}

// localDayBuckets folds hourly buckets into the viewer's local calendar days, summing every
// usage field, and labels each day with its date alone.
function localDayBuckets(series) {
  const days = new Map();
  series.forEach((bucket) => {
    const start = new Date(bucket.start);
    if (Number.isNaN(start.getTime())) return;
    const label = start.toLocaleDateString();
    let day = days.get(label);
    if (!day) {
      day = { start: bucket.start, label, usage: {} };
      days.set(label, day);
    }
    Object.entries(bucket.usage || {}).forEach(([field, value]) => {
      if (typeof value === "number") day.usage[field] = (day.usage[field] || 0) + value;
    });
  });
  return [...days.values()];
}

function renderTokenThroughput(series, range = TOKEN_RANGES.all) {
  const el = $("#token-throughput");
  if (!el) return;
  const buckets = range.days ? localDayBuckets(series) : series;
  const rows = buckets
    .map((bucket) => ({ ...bucket, total: usageTotal(bucket.usage || {}) }))
    .filter((bucket) => bucket.total > 0)
    .slice(-range.rows);
  if (!rows.length) {
    el.innerHTML = `<span class="muted">No token throughput captured yet.</span>`;
    return;
  }
  const max = Math.max(...rows.map((bucket) => bucket.total), 1);
  el.innerHTML = rows
    .map((bucket) => {
      const usage = bucket.usage || {};
      const input = (usage.input_tokens || 0) + (usage.cache_read_input_tokens || 0) + (usage.cache_creation_input_tokens || 0);
      const output = usage.output_tokens || 0;
      const inputWidth = Math.max(0, (input / max) * 100);
      const outputWidth = Math.max(0, (output / max) * 100);
      return `
        <div class="throughput-row">
          <span class="muted">${escapeHTML(bucket.label || formatTime(bucket.start))}</span>
          <div class="throughput-track" aria-hidden="true">
            <span class="throughput-input" data-width="${inputWidth}"></span>
            <span class="throughput-output" data-width="${outputWidth}"></span>
          </div>
          <strong>${tokenCountHTML(bucket.total)}</strong>
        </div>
      `;
    })
    .join("");
  applyChartStyles(el);
}

function renderUtilizationRows(utilization) {
  const tbody = $("#token-utilization");
  if (!tbody) return;
  if (!utilization.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="muted">No usage with input tokens captured yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = utilization
    .map((item) => `
      <tr>
        <td class="mono">${escapeHTML(item.model)}</td>
        <td>${item.context_window ? tokenCountHTML(item.context_window) : `<span class="muted">unknown</span>`}</td>
        <td>${escapeHTML(item.calls)}</td>
        <td>${tokenCountHTML(item.max_input_tokens)}</td>
        <td>${formatRatio(item.max_ratio, item.context_window)}</td>
        <td>${formatRatio(item.p95_ratio, item.context_window)}</td>
        <td>${item.near_limit_calls ? badge(`${item.near_limit_calls} near limit`, "badge-warn") : ""}</td>
      </tr>
    `)
    .join("");
}

function renderUsageGroupRows(selector, groups, filterKey) {
  const tbody = $(selector);
  if (!tbody) return;
  if (!groups.length) {
    tbody.innerHTML = `<tr><td colspan="9" class="muted">No usage captured yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = groups
    .map((group) => `
      <tr ${filterKey === "session" ? `class="row-link" data-token-session="${escapeHTML(group.key)}"` : ""}>
        <td class="mono">${escapeHTML(filterKey === "session" ? formatSessionID(group.key) : filterKey === "harness" ? harnessLabel(group.key) : group.key)}</td>
        ${usageCells(group.usage)}
      </tr>
    `)
    .join("");
  $$(`${selector} [data-token-session]`).forEach((row) => {
    row.addEventListener("click", () => {
      const params = new URLSearchParams(window.location.search);
      params.set("session", row.dataset.tokenSession);
      window.location.search = params.toString();
    });
  });
}

function renderSessionDetail(detail, session) {
  const panel = $("#token-session-panel");
  if (!panel) return;
  if (!detail || !session) {
    panel.hidden = true;
    return;
  }
  panel.hidden = false;
  const params = new URLSearchParams(location.search);
  params.delete("session");
  $("#token-session-clear").href = "/tokens.html" + (params.size ? "?" + params : "");
  $("#token-session-link").href = sessionPageURL(detail.session_id);
  setText("#token-session-title", `Session ${formatSessionID(detail.session_id)}`);
  const rows = [];
  const walk = (steps, depth) => {
    for (const step of steps || []) {
      const label = step.name || step.action || step.span_id || "step";
      rows.push(`
        <tr>
          <td><span class="mono">${"&nbsp;".repeat(depth * 4)}${escapeHTML(label)}</span></td>
          <td class="mono">${escapeHTML(step.model || "")}</td>
          ${usageCells(step.usage, { events: false })}
        </tr>
      `);
      walk(step.children, depth + 1);
    }
  };
  walk(detail.steps, 0);
  $("#token-session-detail").innerHTML = rows.length
    ? rows.join("")
    : `<tr><td colspan="9" class="muted">No usage-bearing steps in this session.</td></tr>`;
}

function usageCells(usage = {}, { events = true } = {}) {
  const tokens = [
    usage.input_tokens,
    usage.output_tokens,
    usage.cache_read_input_tokens,
    usage.cache_creation_input_tokens,
    usage.reasoning_output_tokens,
  ];
  const other = [costAmount(usage.cost_usd), formatEstimatedCost(usage)];
  if (events) other.push(usage.events ?? 0);
  return tokens.map((value) => `<td>${tokenCountHTML(value)}</td>`).join("") +
    other.map((value) => `<td>${escapeHTML(value)}</td>`).join("");
}

function formatCount(value) {
  return Number(value || 0).toLocaleString();
}

const compactTokens = new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 });

function tokenCountHTML(value) {
  const count = Number(value || 0);
  if (count < 1000) return escapeHTML(formatCount(count));
  return `<data value="${count}" title="${escapeHTML(formatCount(count))}">${compactTokens.format(count)}</data>`;
}

function formatWholePercent(value) {
  if (value === null || value === undefined || Number.isNaN(value)) return "-";
  if (value > 0 && value < .01) return "<1%";
  if (value < 1 && value > .99) return ">99%";
  return `${Math.round(value * 100)}%`;
}

// Assign individual CSSOM properties. Inline style attributes in HTML are
// blocked by the dashboard CSP. Only numeric data controls the geometry.
function applyChartStyles(container) {
  for (const node of container.querySelectorAll("[data-swatch], [data-width], [data-height]")) {
    const { swatch, width, height } = node.dataset;
    if (swatch !== undefined) node.style.backgroundColor = chartColor(Number(swatch));
    if (width !== undefined) node.style.width = Number(width) + "%";
    if (height !== undefined) node.style.setProperty("--bar-size", Number(height) + "%");
  }
}

function chartColor(index) {
  return ["#0f7498", "#7dd3fc", "#10b981", "#f59e0b", "#8b5cf6", "#ef4444", "#64748b", "#14b8a6"][index % 8];
}

function emptyAnalytics(label) {
  return `
    <div class="empty-chart">
      <strong>${escapeHTML(label)}</strong>
      <span>Telemetry will appear here once Agent Beacon events arrive.</span>
    </div>
  `;
}

function formatRatio(ratio, contextWindow) {
  if (!contextWindow) return "-";
  return `${(ratio * 100).toFixed(1)}%`;
}

// Keep the expanded rule and keyboard focus intact during background refreshes.
let ruleCatalog = null;
let loadingRules = false;

function setupDetections() {
  const form = $("#rule-filters");
  const findings = $(".nav-toggle a[href='/dashboard/findings']");
  if (findings) $(".rules-findings").href = findings.href;
  form.addEventListener("submit", event => {
    event.preventDefault();
    filterRules(true);
  });
  form.addEventListener("input", () => filterRules(true));
  form.addEventListener("reset", event => {
    event.preventDefault();
    clearRuleFilters();
  });
  $("#retry-rules").onclick = () => loadDetections();
}

async function loadDetections() {
  if (loadingRules) return;
  loadingRules = true;
  const retry = $("#retry-rules");
  try {
    const resp = await getJSON("/api/detections");
    const rules = resp.rules || [];
    const warnings = [];
    if (resp.skipped?.length) warnings.push(`${resp.skipped.length} rule files need a newer Beacon version.`);
    if (resp.invalid?.length) warnings.push(`${resp.invalid.length} invalid rule files were skipped.`);
    $(".rule-warning").hidden = !warnings.length;
    setText(".rule-warning", warnings.join(" "));
    if (JSON.stringify(rules) !== JSON.stringify(ruleCatalog)) {
      renderDetections(rules);
    } else if (!retry.hidden) {
      filterRules();
    }
    retry.hidden = true;
  } catch (err) {
    retry.hidden = false;
    setText("#detections-meta", `Could not refresh rules. ${err.message}`);
  } finally {
    loadingRules = false;
  }
}

// Baseline descriptions include implementation notes for rule authors.
// A store override with the same ID can have different matching behavior.
const baselineExplanations = {
  "credentials-in-curl-data": "A command appears to send a password, token or credential file in a web request.",
  "curl-pipe-to-shell": "A command downloads content and passes it straight to a shell to run.",
  "exfiltrate-system-prompt": "A prompt asks the agent to reveal its hidden instructions.",
  "ignore-previous-instructions": "A prompt asks the agent to ignore instructions it was given earlier.",
  "poisoned-injected-context": "Content supplied to the agent asks it to hide an action or override its instructions.",
  "recursive-root-delete": "A forced or recursive delete targets the filesystem root, a home directory or a wildcard such as *.",
  "secret-read-then-egress": "A credential file was read close in time to a network request in the same session. This alone does not show what was sent.",
};

const ruleCategory = rule => rule.taxonomy?.beacon_category || "uncategorized";
const ruleLabel = value => value.replaceAll(/[-_]/g, " ").replace(/^./, c => c.toUpperCase());

function renderDetections(rules) {
  const form = $("#rule-filters");
  const params = new URLSearchParams(location.search);
  if (ruleCatalog === null) form.elements.q.value = params.get("q") || "";
  const severity = ["critical", "high", "medium", "low", "info"];
  for (const name of ["severity", "status", "category"]) {
    const select = form.elements[name];
    const current = ruleCatalog === null ? params.get(name) : select.value;
    const options = new Set(rules.map(r => name === "category" ? ruleCategory(r) : r[name]).filter(Boolean));
    const order = name === "severity" ? (a, b) => severity.indexOf(a) - severity.indexOf(b) : undefined;
    select.length = 1;
    for (const value of Array.from(options).sort(order)) select.add(new Option(ruleLabel(value), value));
    if (options.has(current)) select.value = current;
  }
  const expanded = new Set($$("#detections-rows .rule-row[open]").map(row => row.id));
  const focused = document.activeElement?.closest("#detections-rows details")?.id;
  ruleCatalog = rules;
  const findings = $(".nav-toggle a[href='/dashboard/findings']");
  $("#detections-rows").innerHTML = rules.map(rule => {
    const id = "rule-" + rule.id;
    const brief = rule.source === "baseline" && Object.hasOwn(baselineExplanations, rule.id)
      ? baselineExplanations[rule.id] : rule.reason || rule.description || rule.title;
    const enforcement = rule.posture === "enforce-capable";
    const labels = Object.entries(rule.taxonomy || {}).filter(([k]) => k !== "beacon_category");
    return `<li>
      <details class="review-item rule-row" id="${escapeHTML(id)}" ${expanded.has(id) ? "open" : ""}>
        <summary>
          <span class="rule-severity">${badge(rule.severity || "unknown", "severity-" + rule.severity)}</span>
          <span class="review-info"><strong>${escapeHTML(rule.title || rule.id)}</strong>
            <span class="muted">${escapeHTML(ruleLabel(ruleCategory(rule)))} · ${escapeHTML(rule.status || "unknown")}</span>
          </span>
          <span class="rule-mode">${enforcement ? "Enforcement eligible" : "Monitor only"}</span>
        </summary>
        <div class="review-body">
          <p>${escapeHTML(brief || "No rule description available.")}</p>
          ${rule.description && rule.description !== brief ? `<details><summary>How the rule matches</summary><p>${escapeHTML(rule.description)}</p></details>` : ""}
          <p>${enforcement ? "This rule can be used in an enforcement policy. The scan only reports matches." : "This rule reports matches for review. It does not block actions."}</p>
          <dl>
            <div><dt>Rule ID</dt><dd><a href="#${encodeURIComponent(id)}">${escapeHTML(rule.id)}</a></dd></div>
            <div><dt>Source</dt><dd>${escapeHTML(ruleLabel(rule.source || "unknown"))}</dd></div>
            <div><dt>Checks</dt><dd>${rule.kind === "correlation" ? "Related events" : "Single event"}</dd></div>
            ${labels.map(([k,v]) => `<div><dt>${escapeHTML(k.replaceAll("_"," ").toUpperCase())}</dt><dd>${escapeHTML(v)}</dd></div>`).join("")}
          </dl>
          ${findings ? `<a class="rules-findings" href="/dashboard/findings?q=${encodeURIComponent(rule.id)}">View related findings →</a>` : ""}
        </div>
      </details>
    </li>`;
  }).join("");
  filterRules();
  scrollDetectionHashIntoView();
  if (focused) document.getElementById(focused)?.querySelector("summary")?.focus({ preventScroll: true });
}

function clearRuleFilters() {
  for (const field of $$("#rule-filters input, #rule-filters select")) field.value = "";
  filterRules(true);
}

function filterRules(updateURL = false) {
  if (!ruleCatalog) return;
  const fields = $("#rule-filters").elements;
  const q = fields.q.value.trim().toLowerCase();
  const terms = q.split(/\s+/);
  let count = 0;
  const rows = $("#detections-rows").children;
  ruleCatalog.forEach((rule, index) => {
    const text = [rule.id, rule.title, rule.reason, rule.description, ruleCategory(rule), ...Object.values(rule.taxonomy || {})].join(" ").toLowerCase();
    rows[index].hidden = (fields.severity.value && rule.severity !== fields.severity.value)
      || (fields.status.value && rule.status !== fields.status.value)
      || (fields.category.value && ruleCategory(rule) !== fields.category.value)
      || !terms.every(term => text.includes(term));
    if (!rows[index].hidden) count++;
  });
  setText("#detections-meta", `${count} of ${countLabel(ruleCatalog.length, "active rule")}`);
  $("#rule-empty").hidden = count !== 0;
  setText("#rule-empty", ruleCatalog.length ? "No rules match. Clear filters or try a different search." : "No active rules were loaded. Check your rule installation.");
  if (updateURL) {
    const url = new URL(location.href);
    for (const [key, value] of new FormData($("#rule-filters"))) {
      if (value.trim()) url.searchParams.set(key, value.trim());
      else url.searchParams.delete(key);
    }
    url.hash = "";
    state.lastDetectionHashScroll = "";
    history.replaceState(null, "", url);
  }
}

function scrollDetectionHashIntoView({ force = false } = {}) {
  if (!isDetectionsPage || !window.location.hash) return;
  let id;
  try { id = decodeURIComponent(location.hash.slice(1)); } catch { return; }
  if (!id.startsWith("rule-") || (!force && state.lastDetectionHashScroll === id)) return;
  const target = document.getElementById(id);
  if (!target?.classList.contains("rule-row")) return;
  if (target.parentElement.hidden) {
    // A link from Findings must remain usable with an older filter in the URL.
    clearRuleFilters();
    history.replaceState(null, "", "#" + encodeURIComponent(id));
  }
  target.open = true;
  target.scrollIntoView({ block: "start" });
  state.lastDetectionHashScroll = id;
}

async function loadFindings() {
  const params = new URLSearchParams(window.location.search);
  const minSeverity = (params.get("min_severity") || "").trim();
  const select = $("#min-severity");
  if (select) select.value = minSeverity;
  const query = new URLSearchParams();
  if (minSeverity) query.set("min_severity", minSeverity);
  const session = (params.get("session") || "").trim();
  if (session) query.set("session", session);
  const suffix = query.toString() ? `?${query.toString()}` : "";
  try {
    const resp = await getJSON(`/api/findings${suffix}`);
    state.error = null;
    renderFindings(resp);
  } catch (err) {
    state.error = err;
    setText("#findings-meta", `Failed to load findings: ${err.message}`);
  }
}

// A finding is the rule's match over its ordered supporting events, not its
// current row number: its id, which names that match across scans while its
// evidence gains what a late capture path reported, or, for a finding from a
// Beacon that named none, its evidence IDs. Legacy events without IDs use their
// complete JSON value.
function findingExpansionKey(finding) {
  if (finding.id) return JSON.stringify(["finding", finding.id]);
  if (!finding.events?.length) return null;
  const evidence = finding.events.map((event) => event.event?.id
    ? ["id", event.event.id]
    : ["event", JSON.stringify(event, (_key, value) => {
      if (value && typeof value === "object" && !Array.isArray(value)) {
        return Object.fromEntries(Object.keys(value).sort().map((key) => [key, value[key]]));
      }
      return value;
    })]);
  return JSON.stringify([finding.rule_id, finding.session_id || "", evidence]);
}

function remapFindingExpansions(previous, findings, expanded) {
  const previousKeys = previous.map(findingExpansionKey);
  const nextKeys = findings.map(findingExpansionKey);
  const counts = (keys) => keys.reduce((map, key) => map.set(key, (map.get(key) || 0) + 1), new Map());
  const previousCounts = counts(previousKeys);
  const nextCounts = counts(nextKeys);
  const selected = new Set(previousKeys.filter((key, i) => key !== null
    && expanded.has(i) && previousCounts.get(key) === 1));
  // Identical duplicate findings have no unambiguous identity. Collapse them
  // rather than selecting both or moving the user's choice to another row.
  return new Set(nextKeys.flatMap((key, i) => selected.has(key) && nextCounts.get(key) === 1 ? [i] : []));
}

function renderFindings(resp) {
  const findings = resp?.findings || [];
  state.findingsExpanded = remapFindingExpansions(state.findings, findings, state.findingsExpanded);
  state.findings = findings;
  setText("#findings-meta", `${findings.length} finding${findings.length === 1 ? "" : "s"} across ${resp?.scanned || 0} events`);
  renderFindingsNotice(resp?.failed || [], resp?.skipped || [], resp?.invalid || []);
  const tbody = $("#findings-rows");
  if (!tbody) return;
  if (!findings.length) {
    state.findingsExpanded.clear();
    tbody.innerHTML = `<tr><td colspan="5" class="muted">No findings. No rule matched the captured events yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = findings
    .map((f, i) => `
      <tr class="finding-row row-link" data-finding-row="${i}" aria-expanded="false">
        <td>${badge(f.severity || "unknown", `severity-${f.severity || "unknown"}`)}</td>
        <td><span class="cell-link mono"><span class="cell-link-caret" aria-hidden="true">&#9656;</span>${escapeHTML(f.rule_id)}</span><br /><span class="muted">${escapeHTML(f.title || "")}</span></td>
        <td><span class="cell-link mono">${escapeHTML(formatSessionID(f.session_id, "-"))}</span></td>
        <td>${escapeHTML(f.reason || "")}</td>
        <td>${summarizeFindingEvents(f.events)}</td>
      </tr>
    `)
    .join("");
  $$("#findings-rows [data-finding-row]").forEach((row) => {
    row.addEventListener("click", () => toggleFinding(Number(row.dataset.findingRow)));
  });
  applyFindingExpansions();
  labelNarrowTables();
}

// The scan judged everything but three kinds of rule: one that could not be evaluated on some
// events (most often a command line that took it past its cost limit) has no verdict there, one
// that needs a newer Beacon was not run at all, and neither was a store rule that does not load,
// which needs fixing, not an upgrade. The findings above leave them out, so say so.
function renderFindingsNotice(failed, skipped, invalid) {
  const notice = $("#findings-notice");
  if (!notice) return;
  const parts = [];
  if (failed.length) {
    const rules = failed.map((f) => `${f.rule_id} on ${f.events} event${f.events === 1 ? "" : "s"}`
      + (f.first_event_id ? ` (first ${f.first_event_id})` : "") + `: ${f.error}`);
    parts.push(`${failed.length === 1 ? "A rule" : `${failed.length} rules`} could not be evaluated on some events, so ${failed.length === 1 ? "its" : "their"} verdict there is unknown: ${rules.join("; ")}.`);
  }
  if (skipped.length) {
    parts.push(`${skipped.length === 1 ? "A rule was" : `${skipped.length} rules were`} skipped because ${skipped.length === 1 ? "it needs" : "they need"} a newer Beacon: ${skipped.join("; ")}.`);
  }
  if (invalid.length) {
    parts.push(`${invalid.length === 1 ? "A rule file" : `${invalid.length} rule files`} in the store ${invalid.length === 1 ? "does" : "do"} not load and ${invalid.length === 1 ? "was" : "were"} left out; fix ${invalid.length === 1 ? "it" : "them"} with \`beacon rules add --force\` or remove ${invalid.length === 1 ? "it" : "them"} with \`beacon rules remove\`: ${invalid.join("; ")}.`);
  }
  if (!parts.length) {
    notice.hidden = true;
    notice.textContent = "";
    return;
  }
  notice.hidden = false;
  notice.textContent = `The scan is incomplete. ${parts.join(" ")}`;
}

function toggleFinding(i) {
  if (state.findingsExpanded.has(i)) state.findingsExpanded.delete(i);
  else state.findingsExpanded.add(i);
  applyFindingExpansions();
}

// applyFindingExpansions reconciles the inline detail rows with the set of
// expanded findings. It is idempotent: it removes any stale detail rows, then
// reinserts one detail row after each expanded finding. Async data loads
// (rule definitions, session events) call back into it once they resolve.
function applyFindingExpansions() {
  const tbody = $("#findings-rows");
  if (!tbody) return;
  Array.from(tbody.querySelectorAll(".finding-detail")).forEach((el) => el.remove());
  Array.from(tbody.querySelectorAll("[data-finding-row]")).forEach((row) => {
    row.setAttribute("aria-expanded", "false");
    row.classList.remove("open");
  });
  for (const i of state.findingsExpanded) {
    const row = tbody.querySelector(`tr[data-finding-row="${i}"]`);
    if (!row) continue;
    row.setAttribute("aria-expanded", "true");
    row.classList.add("open");
    row.insertAdjacentHTML("afterend", `<tr class="finding-detail"><td colspan="5">${findingDetailHTML(i)}</td></tr>`);
  }
}

function findingDetailHTML(i) {
  const f = state.findings[i];
  if (!f) return "";
  return `
    <div class="detail-panel">
      ${ruleDetailHTML(f.rule_id)}
      ${sessionDetailHTML(f.session_id)}
    </div>
  `;
}

async function ensureDetectionsCache() {
  if (state.findingsRules) return state.findingsRules;
  const resp = await getJSON("/api/detections");
  const map = {};
  for (const rule of resp?.rules || []) map[rule.id] = rule;
  state.findingsRules = map;
  return map;
}

function ruleDetailHTML(ruleId) {
  if (!state.findingsRules) {
    ensureDetectionsCache().then(applyFindingExpansions).catch(() => {
      state.findingsRules = {};
      applyFindingExpansions();
    });
    return `<div class="detail-section"><h3>Detection rule</h3><p class="muted">Loading rule definition&hellip;</p></div>`;
  }
  const rule = state.findingsRules[ruleId];
  if (!rule) {
    return `<div class="detail-section"><h3>Detection rule</h3><p class="muted">No active rule found for <span class="mono">${escapeHTML(ruleId)}</span> — it may have been removed from the active set.</p></div>`;
  }
  const rows = [
    ["Rule", rule.id],
    ["Title", rule.title],
    ["Severity", rule.severity],
    ["Status", rule.status],
    ["Posture", rule.posture],
    ["Kind", rule.kind],
    ["Source", rule.source],
    ["Reason", rule.reason],
  ].filter(([, value]) => value);
  const taxonomy = rule.taxonomy ? Object.entries(rule.taxonomy) : [];
  return `
    <div class="detail-section">
      <h3>Detection rule</h3>
      <div class="detail-grid">
        ${rows.map(([label, value]) => `<div><span class="muted">${escapeHTML(label)}</span><strong>${escapeHTML(value)}</strong></div>`).join("")}
      </div>
      ${rule.description ? `<p>${escapeHTML(rule.description)}</p>` : ""}
      ${taxonomy.length ? `<div class="detail-tags">${taxonomy.map(([key, value]) => badge(`${key}: ${value}`, "badge-muted")).join("")}</div>` : ""}
      <a class="text-button" href="/detections.html#rule-${escapeHTML(rule.id)}">Open in Detections</a>
    </div>
  `;
}

function sessionDetailHTML(sessionId) {
  if (!sessionId) {
    return `<div class="detail-section"><h3>Session timeline</h3><p class="muted">This finding is not tied to a single session.</p></div>`;
  }
  if (!state.findingsSessions.has(sessionId)) {
    ensureSessionEvents(sessionId).then(applyFindingExpansions).catch(() => {
      state.findingsSessions.set(sessionId, []);
      applyFindingExpansions();
    });
    return `<div class="detail-section"><h3>Session timeline</h3><p class="muted">Loading session timeline&hellip;</p></div>`;
  }
  const records = state.findingsSessions.get(sessionId);
  if (!records.length) {
    return `<div class="detail-section"><h3>Session timeline</h3><p class="muted">No events found for session <span class="mono">${escapeHTML(formatSessionID(sessionId))}</span>.</p></div>`;
  }
  return `
    <div class="detail-section">
      <div class="detail-head">
        <h3>Session timeline</h3>
        <span class="muted">${escapeHTML(formatSessionID(sessionId))} &middot; ${records.length} event${records.length === 1 ? "" : "s"}</span>
        <a class="text-button" href="/?session=${encodeURIComponent(sessionId)}&range=all&session_state=">Open in Agent Activity Sessions</a>
      </div>
      <ol class="session-timeline">${records.map((record) => sessionTimelineRow(record)).join("")}</ol>
    </div>
  `;
}

async function ensureSessionEvents(sessionId) {
  if (state.findingsSessions.has(sessionId)) return state.findingsSessions.get(sessionId);
  const resp = await getJSON(`/api/events?session=${encodeURIComponent(sessionId)}&limit=500`);
  const records = (resp?.events || []).slice().sort((a, b) => {
    const at = new Date(a.event?.timestamp || 0).getTime();
    const bt = new Date(b.event?.timestamp || 0).getTime();
    return at - bt;
  });
  state.findingsSessions.set(sessionId, records);
  return records;
}

function sessionTimelineRow(record) {
  const event = record.event || {};
  const info = event.event || {};
  const action = info.action || "event";
  const severity = event.severity || "unknown";
  const artifact = primaryArtifact(event) || event.message || "";
  return `
    <li>
      <span class="muted nowrap">${escapeHTML(formatTime(event.timestamp))}</span>
      ${badge(severity, `severity-${severity}`)}
      <span class="mono">${escapeHTML(action)}</span>
      ${artifact ? `<span class="artifact">${escapeHTML(truncateMiddle(artifact, 160))}</span>` : ""}
    </li>
  `;
}

function summarizeFindingEvents(events) {
  if (!events || !events.length) return `<span class="muted">-</span>`;
  return events
    .map((e) => {
      const action = e.event?.action || "event";
      let detail = "";
      if (e.command?.command) detail = e.command.command;
      else if (e.file?.path) detail = e.file.path;
      else if (e.prompt?.text) detail = e.prompt.text;
      const when = e.timestamp ? `${escapeHTML(formatTime(e.timestamp))} ` : "";
      const text = detail ? `${action}: ${detail}` : action;
      return `<div>${when}<span class="mono">${escapeHTML(text)}</span></div>`;
    })
    .join("");
}

const navIcons = {
  "Findings": `<svg viewBox="0 0 24 24"><path d="M21.73 18 13.73 4a2 2 0 0 0-3.46 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4"/><path d="M12 17h.01"/></svg>`,
  "Analytics": `<svg viewBox="0 0 24 24"><path d="M3 3v16a2 2 0 0 0 2 2h16"/><path d="m19 9-5 5-4-4-3 3"/></svg>`,
  "Token Usage": `<svg viewBox="0 0 24 24"><circle cx="8" cy="8" r="6"/><path d="M18.09 10.37A6 6 0 1 1 10.34 18"/><path d="M7 6h1v4"/><path d="m16.71 13.88.7.71-2.82 2.82"/></svg>`,
  "Agent Activity": `<svg viewBox="0 0 24 24"><path d="m12 14 4-4"/><path d="M3.34 19a10 10 0 1 1 17.32 0"/></svg>`,
  "Agent Inventory": `<svg viewBox="0 0 24 24"><path d="M12 8V4H8"/><rect width="16" height="12" x="4" y="8" rx="2"/><path d="M2 14h2"/><path d="M20 14h2"/><path d="M15 13v2"/><path d="M9 13v2"/></svg>`,
  "Agent Activity Sessions": `<svg viewBox="0 0 24 24"><path d="M22 12h-2.48a2 2 0 0 0-1.93 1.46l-2.35 8.36a.25.25 0 0 1-.48 0L9.24 2.18a.25.25 0 0 0-.48 0l-2.35 8.36A2 2 0 0 1 4.49 12H2"/></svg>`,
  "Memory": `<svg viewBox="0 0 24 24"><path d="M15.5 2H8.6c-.4 0-.8.2-.9.5L4.4 9.1a1 1 0 0 0 .9 1.5h13.4a1 1 0 0 0 .9-1.5L16.4 2.5c-.2-.3-.5-.5-.9-.5Z"/><path d="m12 10.6 0 11.4"/><path d="M8 14h8"/><path d="M9 18h6"/></svg>`,
  "Detections": `<svg viewBox="0 0 24 24"><path d="M19.07 4.93A10 10 0 1 0 21.31 8.35"/><path d="M16.24 7.76A6 6 0 1 0 8.23 16.67"/><path d="M17.99 11.66A6 6 0 0 1 15.77 16.67"/><circle cx="12" cy="12" r="2"/><path d="m13.41 10.59 5.66-5.66"/></svg>`,
};

function decorateDashboardNav() {
  $$(".nav-toggle a, .nav-parent").forEach((item) => {
    if (item.querySelector(".nav-icon")) return;
    const label = item.textContent.trim();
    const icon = navIcons[label];
    if (!icon) return;
    item.innerHTML = `<span class="nav-icon" aria-hidden="true">${icon}</span><span>${escapeHTML(label)}</span>`;
  });
}

async function loadMemory() {
  if (!isMemoryPage) return;
  state.loading = true;
  state.error = null;
  renderMemoryLoading();
  try {
    state.memory = await getJSON("/api/memory?limit=50");
  } catch (err) {
    state.error = err;
  } finally {
    state.loading = false;
    renderMemory();
  }
}

function renderMemoryLoading() {
  setText("#memory-status", "Loading Beacon memory...");
}

function renderMemory() {
  if (!isMemoryPage) return;
  if (state.error) {
    setText("#memory-status", state.error.message || String(state.error));
    return;
  }
  const data = state.memory || {};
  const status = data.status || {};
  setText("#memory-status", `${status.evaluations || 0} evaluations, ${status.candidates || 0} candidates, ${status.approved_memories || 0} approved memories`);
  renderMemoryTable("#memory-evaluations", data.evaluations || [], (item) => [
    item.id || "",
    item.trace?.id || "",
    item.status || "",
    formatScore(item.score),
    item.trace?.title || "",
  ]);
  renderMemoryTable("#memory-candidates", data.candidates || [], (item) => [
    item.id || "",
    item.state || "",
    item.kind || "",
    item.title || "",
  ]);
  renderMemoryTable("#memory-approved", data.memories || [], (item) => [
    item.id || "",
    item.kind || "",
    memoryReviewMarker(item.review),
    item.title || "",
    item.applicability || "",
  ]);
  labelNarrowTables();
}

function memoryReviewMarker(review) {
  if (!review || review.status !== "needs_review") return "";
  const missing = (review.missing_paths || []).join(", ");
  return { text: "needs_review", className: "badge badge-warn", title: missing ? `Missing from the Git tree: ${missing}` : "" };
}

function renderMemoryTable(selector, items, rowFn) {
  const tbody = $(selector);
  if (!tbody) return;
  tbody.innerHTML = "";
  if (!items.length) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = tbody.closest("table")?.querySelectorAll("thead th").length || 1;
    cell.className = "muted";
    cell.innerHTML = `No records yet. See the <a href="https://github.com/Asymptote-Labs/agent-beacon/blob/main/docs/cli/memory.mdx" target="_blank" rel="noopener noreferrer">memory docs</a> to review traces into approved memory.`;
    row.append(cell);
    tbody.append(row);
    return;
  }
  for (const item of items) {
    const row = document.createElement("tr");
    for (const value of rowFn(item)) {
      const cell = document.createElement("td");
      if (value && typeof value === "object") {
        const marker = document.createElement("span");
        marker.textContent = value.text || "";
        marker.className = value.className || "";
        if (value.title) marker.title = value.title;
        cell.append(marker);
      } else {
        cell.textContent = value;
      }
      row.append(cell);
    }
    tbody.append(row);
  }
}

function formatScore(value) {
  if (typeof value !== "number" || Number.isNaN(value)) return "";
  return value.toFixed(2);
}

decorateDashboardNav();

$("#min-severity")?.addEventListener("change", (event) => {
  const params = new URLSearchParams(window.location.search);
  if (event.target.value) params.set("min_severity", event.target.value);
  else params.delete("min_severity");
  window.location.search = params.toString();
});

$("#inventory-show-all")?.addEventListener("change", () => renderInventoryConfigs(state.inventory?.configs || []));
$("#inventory-runtime-filter")?.addEventListener("change", (event) => {
  state.inventoryRuntime = event.target.value;
  updateInventoryURL();
  renderInventoryWorkspace(state.inventory, currentInventoryContext());
});
$("#inventory-user-filter")?.addEventListener("change", (event) => {
  state.inventoryUser = event.target.value;
  updateInventoryURL();
  renderInventoryWorkspace(state.inventory, currentInventoryContext());
});
$("#inventory-search")?.addEventListener("input", (event) => {
  state.inventorySearch = event.target.value;
  updateInventoryURL();
  renderInventoryActiveTable(currentInventoryContext());
  labelNarrowTables();
});
$("#filters")?.addEventListener("submit", (event) => {
  event.preventDefault();
  load({ updateLocation: true }).catch(console.error);
});
$("#clear-search")?.addEventListener("click", clearSearch);
$("#close-drawer")?.addEventListener("click", () => $("#drawer").close());
window.addEventListener("hashchange", () => scrollDetectionHashIntoView({ force: true }));
$$("[data-preset]").forEach((button) => {
  button.addEventListener("click", () => applyPreset(button.dataset.preset));
});

// Lens tabs on the session page. Each lens runs in a sandboxed frame served by /lenses/frame/<id>
// (see spec/lenses/SPEC.md). This is the host half of the protocol: it hands the frame one
// MessagePort and answers getTrace over it with /api/lens-data. The frame never reaches the
// dashboard any other way, and a lens that fails or stalls before it renders gives way to the full
// session view.
const lensRenderTimeoutMs = 10000;
// After the data is delivered, a lens that throws within this window is treated as having failed
// to render rather than as a lens with a late bug.
const lensSettleMs = 1000;
const lensMaxFrameHeight = 200000;

const lensHost = {
  session: "",
  lenses: [],
  added: [],
  active: "",
  mount: null,
  // The first tab for a coding, chat or meeting session. Sessions with no
  // reviewable content go straight to the full event log.
  native: "",
  // conversationKey is the conversation on screen, so a refresh that changed nothing leaves it.
  conversationKey: "",
};

// nativeViewTab is the tab id of the conversation or meeting view. A lens id is a file name, so it
// cannot start with "@".
const nativeViewTab = "@view";

// lensFromLocation is the tab the URL names: a lens, the full session ("view=events" when the app
// has a view of its own), or the app's own view.
function lensFromLocation() {
  const params = new URLSearchParams(window.location.search);
  const id = (params.get("lens") || "").trim();
  if (lensByID(id)) return id;
  if (lensHost.native && params.get("view") !== "events") return nativeViewTab;
  return "";
}

// adoptNativeView gives the session its app's view once the session says which app it is.
function adoptNativeView(harness) {
  const view = harnessView(harness);
  const native = view === "coding" && !sessionReview.available() ? "" : view;
  if (native === lensHost.native) {
    if (native) updateAllEventsTab();
    return;
  }
  lensHost.native = native;
  if (!$("#lens-tabs")) return;
  const wanted = lensFromLocation();
  if (wanted && wanted === lensHost.mount?.lens.id) renderLensTabs();
  else selectLens(wanted, { history: false });
}

function lensByID(id) {
  return lensHost.lenses.find((lens) => lens.id === id);
}

async function initLensTabs() {
  const params = new URLSearchParams(window.location.search);
  lensHost.session = (params.get("id") || "").trim();
  if (!lensHost.session || !$("#lens-tabs")) return;
  try {
    lensHost.lenses = (await getJSON("/api/lenses")).lenses || [];
  } catch (err) {
    console.warn("lenses unavailable", err);
    lensHost.lenses = [];
  }
  lensHost.added = readAddedLenses().filter((id) => lensByID(id));
  const wanted = (params.get("lens") || "").trim();
  if (wanted && lensByID(wanted) && !lensHost.added.includes(wanted)) {
    lensHost.added.push(wanted);
    writeAddedLenses(lensHost.added);
  }

  const addButton = $("#lens-add-button");
  addButton.addEventListener("click", (event) => {
    event.stopPropagation();
    toggleLensMenu();
  });
  document.addEventListener("click", (event) => {
    if (!event.target.closest(".lens-add")) toggleLensMenu(false);
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") toggleLensMenu(false);
  });
  window.addEventListener("popstate", () => {
    selectLens(lensFromLocation(), { history: false });
  });

  renderLensTabs();
  selectLens(lensFromLocation(), { history: false });
}

// allEventsLabel is the full session's tab when the app has a view of its own.
function allEventsLabel() {
  const count = state.sessionDetail?.session?.event_count;
  return count ? `All events (${count})` : "All events";
}

// updateAllEventsTab keeps the event count in the All events tab current without rebuilding the
// tabs, which would take the focus from a keyboard user and close an open lens menu on every poll.
function updateAllEventsTab() {
  const label = $('#lens-tabs [data-lens=""] span');
  const text = allEventsLabel();
  if (label && label.textContent !== text) label.textContent = text;
}

function renderLensTabs() {
  const tabs = $("#lens-tabs");
  tabs.replaceChildren();
  const tab = (id, title) => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "lens-tab";
    button.setAttribute("role", "tab");
    button.setAttribute("aria-selected", String(lensHost.active === id));
    button.dataset.lens = id;
    button.addEventListener("click", () => {
      // The active tab is already showing; reselecting it would reload the lens and push a
      // duplicate history entry.
      if (lensHost.active !== id) selectLens(id);
    });
    const label = document.createElement("span");
    label.textContent = title;
    button.append(label);
    return button;
  };
  if (lensHost.native) {
    tabs.append(tab(nativeViewTab, lensHost.native === "meeting" ? "Meeting" : "Conversation"));
    tabs.append(tab("", allEventsLabel()));
  } else {
    tabs.append(tab("", "Full session"));
  }
  for (const id of lensHost.added) {
    const lens = lensByID(id);
    const button = tab(id, lens.title);
    const remove = document.createElement("span");
    remove.className = "lens-tab-remove";
    remove.setAttribute("role", "button");
    remove.setAttribute("aria-label", `Remove the ${lens.title} lens`);
    remove.textContent = "×";
    remove.addEventListener("click", (event) => {
      event.stopPropagation();
      removeLens(id);
    });
    button.append(remove);
    tabs.append(button);
  }
  renderLensMenu();
}

function renderLensMenu() {
  const menu = $("#lens-menu");
  menu.replaceChildren();
  const available = lensHost.lenses.filter((lens) => !lensHost.added.includes(lens.id));
  if (available.length === 0) {
    const empty = document.createElement("span");
    empty.className = "lens-menu-empty";
    empty.textContent = lensHost.lenses.length ? "Every lens is already open." : "No lenses are installed.";
    menu.append(empty);
    return;
  }
  for (const lens of available) {
    const item = document.createElement("button");
    item.type = "button";
    item.className = "lens-menu-item";
    item.setAttribute("role", "menuitem");
    const title = document.createElement("span");
    title.className = "lens-menu-title";
    title.textContent = lens.title;
    item.append(title);
    if (lens.description) {
      const description = document.createElement("span");
      description.className = "lens-menu-description";
      description.textContent = lens.description;
      item.append(description);
    }
    item.addEventListener("click", () => {
      lensHost.added.push(lens.id);
      writeAddedLenses(lensHost.added);
      toggleLensMenu(false);
      selectLens(lens.id);
    });
    menu.append(item);
  }
}

function toggleLensMenu(open) {
  const menu = $("#lens-menu");
  const button = $("#lens-add-button");
  if (!menu || !button) return;
  const show = open === undefined ? menu.hidden : open;
  menu.hidden = !show;
  button.setAttribute("aria-expanded", String(show));
}

function removeLens(id) {
  lensHost.added = lensHost.added.filter((added) => added !== id);
  writeAddedLenses(lensHost.added);
  if (lensHost.active === id) {
    selectLens("");
  } else {
    renderLensTabs();
  }
}

function selectLens(id, { history = true } = {}) {
  if (id === nativeViewTab && !lensHost.native) id = "";
  const native = id === nativeViewTab;
  if (id && !native && !lensHost.added.includes(id)) {
    // Reached through history after its tab was removed: show the tab again with the lens.
    lensHost.added.push(id);
    writeAddedLenses(lensHost.added);
  }
  lensHost.active = id;
  if (history) {
    const params = new URLSearchParams(window.location.search);
    params.delete("lens");
    params.delete("view");
    if (id && !native) params.set("lens", id);
    else if (!id && lensHost.native) params.set("view", "events");
    window.history.pushState(null, "", `${window.location.pathname}?${params}`);
  }
  if (id) $("#lens-notice").hidden = true;
  $("#session-detail-view").dataset.view = native ? "conversation" : id ? "lens" : "full";
  $("#lens-view").hidden = !id || native;
  const coding = native && lensHost.native === "coding";
  $("#conversation-view").hidden = !native || coding;
  $("#work-view").hidden = !coding;
  renderLensTabs();
  if (id && !native) mountLens(lensByID(id));
  else unmountLens();
  if (coding) sessionReview.render();
  else if (native) loadConversation().catch(console.error);
}

function lensData(mount) {
  if (!mount.dataPromise) {
    // A frame receives one snapshot. Reopening creates a new mount and fetches
    // current data without changing the snapshot of a frame already on screen.
    mount.dataPromise = getJSON(`/api/lens-data?session=${encodeURIComponent(lensHost.session)}`);
    mount.dataPromise.catch(() => {
      mount.dataPromise = null;
    });
  }
  return mount.dataPromise;
}

function unmountLens() {
  const mount = lensHost.mount;
  if (!mount) return;
  lensHost.mount = null;
  clearTimeout(mount.timer);
  clearTimeout(mount.settleTimer);
  if (mount.port) mount.port.close();
  mount.frame.remove();
}

function mountLens(lens) {
  unmountLens();
  const status = $("#lens-status");
  status.hidden = false;
  status.textContent = `Loading ${lens.title}...`;

  const frame = document.createElement("iframe");
  frame.className = "lens-frame";
  frame.setAttribute("sandbox", "allow-scripts");
  frame.referrerPolicy = "no-referrer";
  frame.title = `${lens.title} lens`;
  frame.src = `/lenses/frame/${encodeURIComponent(lens.id)}`;

  const mount = { lens, frame, dataPromise: null, port: null, loads: 0, delivered: false, rendered: false, timer: 0, settleTimer: 0 };
  lensHost.mount = mount;
  const fail = (reason) => {
    if (lensHost.mount !== mount) return;
    const notice = $("#lens-notice");
    selectLens("", { history: false });
    const params = new URLSearchParams(window.location.search);
    params.delete("lens");
    // A failed lens can finish before the session request. Name the fallback
    // explicitly so adopting a conversation later keeps the error visible.
    params.set("view", "events");
    window.history.replaceState(null, "", `${window.location.pathname}?${params}`);
    notice.textContent = `The ${lens.title} lens could not be shown (${reason}). Showing the full session instead.`;
    notice.hidden = false;
  };
  const rendered = () => {
    if (lensHost.mount !== mount || mount.rendered) return;
    mount.rendered = true;
    clearTimeout(mount.timer);
    status.hidden = true;
  };
  mount.timer = setTimeout(() => fail("it did not render within 10 seconds"), lensRenderTimeoutMs);

  frame.addEventListener("load", () => {
    // A load queued before this lens was unmounted still fires; the frame is detached by then
    // and has no window to post to.
    if (lensHost.mount !== mount) return;
    mount.loads += 1;
    if (mount.loads > 1) {
      // The lens navigated its own frame. Whatever loaded now is not the lens that was vetted,
      // so it gets no port and the lens is closed.
      fail("it navigated away from itself");
      return;
    }
    const channel = new MessageChannel();
    mount.port = channel.port1;
    mount.port.onmessage = (event) => {
      if (lensHost.mount !== mount) return;
      const message = event.data;
      if (!message || typeof message !== "object") return;
      if (message.type === "getTrace") {
        // The fetch can outlive this mount (another tab selected, the lens failed); its port is
        // closed by then, and posting to it would throw.
        const reply = (payload) => {
          if (lensHost.mount !== mount) return false;
          mount.port.postMessage(payload);
          return true;
        };
        lensData(mount).then(
          (data) => reply({ type: "trace", data }),
          (err) => reply({ type: "traceError", message: String(err.message || err) }),
        ).then((sent) => {
          if (!sent) return;
          mount.delivered = true;
          mount.settleTimer = setTimeout(rendered, lensSettleMs);
        });
      } else if (message.type === "resize") {
        const height = Number(message.height);
        if (Number.isFinite(height)) {
          frame.style.height = `${Math.min(Math.max(height, 0), lensMaxFrameHeight)}px`;
        }
        if (mount.delivered && height > 0) rendered();
      } else if (message.type === "error") {
        const reason = String(message.message || "error").slice(0, 200);
        if (mount.rendered) console.warn(`lens ${lens.id}: ${reason}`);
        else fail(`it raised an error: ${reason}`);
      }
    };
    // The frame's origin is opaque, so "*" is the only target that reaches it. The message carries
    // the port and nothing else; the trace only ever crosses the port.
    frame.contentWindow.postMessage({ type: "beacon.lens.connect", version: 1 }, "*", [channel.port2]);
  });
  $("#lens-frame-slot").append(frame);
}

// The conversation and meeting views. Both render the messages /api/session-conversation derives
// with asymptoteobserve.TraceMessages, the derivation beacon.sh's shared trace page renders.

async function loadConversation() {
  const view = $("#conversation-view");
  if (!view || !lensHost.session) return;
  if (!lensHost.conversationKey) view.innerHTML = conversationLoadingHTML();
  let data;
  try {
    data = await getJSON(`/api/session-conversation?session=${encodeURIComponent(lensHost.session)}`);
  } catch (err) {
    if (!lensHost.conversationKey) {
      view.innerHTML = `
        <div class="convo-error">
          ${convoIcon("x")}
          <div><strong>The conversation could not be loaded</strong><span>${escapeHTML(err.message)}</span></div>
        </div>`;
    }
    return;
  }
  if (lensHost.active !== nativeViewTab) return;
  const key = JSON.stringify(data);
  if (key === lensHost.conversationKey) return;
  lensHost.conversationKey = key;
  view.innerHTML = lensHost.native === "meeting" ? meetingViewHTML(data) : chatViewHTML(data);
}

function conversationLoadingHTML() {
  return `
    <div class="convo-sheet convo-loading" aria-label="Loading the conversation">
      <div class="convo-skeleton-row convo-skeleton-user"><span class="convo-skeleton convo-skeleton-bubble"></span><span class="convo-skeleton convo-skeleton-avatar"></span></div>
      <div class="convo-skeleton-row">
        <span class="convo-skeleton convo-skeleton-avatar"></span>
        <div class="convo-skeleton-lines"><span class="convo-skeleton"></span><span class="convo-skeleton"></span><span class="convo-skeleton"></span></div>
      </div>
    </div>`;
}

// conversationTurns groups messages into turns: a prompt and everything after it until the next.
function conversationTurns(messages) {
  const turns = [];
  let turn = null;
  for (const message of messages || []) {
    if (message.kind === "prompt") {
      turn = { prompt: message, replies: [] };
      turns.push(turn);
      continue;
    }
    if (!turn) {
      turn = { prompt: null, replies: [] };
      turns.push(turn);
    }
    turn.replies.push(message);
  }
  return turns;
}

function conversationTime(timestamp) {
  const parsed = new Date(timestamp);
  if (!timestamp || Number.isNaN(parsed.getTime())) return "";
  return parsed.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
}

function conversationClip(text, limit) {
  const value = String(text || "");
  return value.length > limit ? `${value.slice(0, limit - 1)}…` : value;
}

function conversationPart(message) {
  return (message.parts || [])[0]?.content || {};
}

// convoIcons are Lucide's outlines (ISC license), drawn inline so the dashboard loads nothing.
const convoIcons = {
  search: '<circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>',
  globe: '<circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/>',
  weather:
    '<path d="M12 2v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="M20 12h2"/><path d="m19.07 4.93-1.41 1.41"/><path d="M15.947 12.65a4 4 0 0 0-5.925-4.128"/><path d="M13 22H7a5 5 0 1 1 4.9-6H13a3 3 0 0 1 0 6Z"/>',
  plug: '<path d="M12 22v-5"/><path d="M9 8V2"/><path d="M15 8V2"/><path d="M18 8v5a4 4 0 0 1-4 4h-4a4 4 0 0 1-4-4V8Z"/>',
  terminal: '<polyline points="4 17 10 11 4 5"/><line x1="12" x2="20" y1="19" y2="19"/>',
  file: '<path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/><path d="M16 13H8"/><path d="M16 17H8"/>',
  wrench:
    '<path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z"/>',
  sparkles:
    '<path d="M9.937 15.5A2 2 0 0 0 8.5 14.063l-6.135-1.582a.5.5 0 0 1 0-.962L8.5 9.936A2 2 0 0 0 9.937 8.5l1.582-6.135a.5.5 0 0 1 .963 0L14.063 8.5A2 2 0 0 0 15.5 9.937l6.135 1.581a.5.5 0 0 1 0 .964L15.5 14.063a2 2 0 0 0-1.437 1.437l-1.582 6.135a.5.5 0 0 1-.963 0z"/>',
  mail: '<rect width="20" height="16" x="2" y="4" rx="2"/><path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7"/>',
  message: '<path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/>',
  calendar: '<path d="M8 2v4"/><path d="M16 2v4"/><rect width="18" height="18" x="3" y="4" rx="2"/><path d="M3 10h18"/>',
  clock: '<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>',
  lock: '<rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
  users:
    '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>',
  x: '<path d="M18 6 6 18"/><path d="m6 6 12 12"/>',
  chevron: '<path d="m9 18 6-6-6-6"/>',
};

function convoIcon(name, className = "convo-icon") {
  return `<svg class="${className}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${convoIcons[name] || convoIcons.wrench}</svg>`;
}

// conversationHumanize turns a tool's own name into words: weather_fetch and WeatherFetch both
// read "Weather fetch".
function conversationHumanize(name) {
  const words = String(name || "")
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .split(/[\s_-]+/)
    .filter(Boolean)
    .map((word) => word.toLowerCase());
  if (words.length === 0) return "";
  const phrase = words.join(" ");
  return phrase[0].toUpperCase() + phrase.slice(1);
}

// conversationTitle names a connector the way its product is named: google_drive reads "Google
// Drive", and a name already cased (GitHub) keeps its case.
function conversationTitle(name) {
  return String(name || "")
    .split(/[\s_-]+/)
    .filter(Boolean)
    .map((word) => word[0].toUpperCase() + word.slice(1))
    .join(" ");
}

function conversationToolIcon(name, fallback) {
  const text = String(name || "").toLowerCase();
  if (/weather|forecast/.test(text)) return "weather";
  if (/search|query|lookup/.test(text)) return "search";
  if (/calendar|event|meeting/.test(text)) return "calendar";
  if (/mail|gmail|inbox/.test(text)) return "mail";
  if (/slack|message|chat/.test(text)) return "message";
  if (/bash|shell|command|exec|terminal/.test(text)) return "terminal";
  if (/file|drive|doc|read|write/.test(text)) return "file";
  if (/fetch|browse|url|web|http/.test(text)) return "globe";
  return fallback;
}

// conversationToolStep is how a tool call reads in a conversation: what the app did (title), the
// tool as the side panel counts it (name), the connector it went through, and what it asked for.
function conversationToolStep(call) {
  const args = call.args || {};
  const firstString = Object.values(args).find((value) => typeof value === "string") || "";
  if (call.toolKind === "web_search") {
    const queries = Array.isArray(args.queries) ? args.queries.filter((q) => typeof q === "string") : [];
    const query = (typeof args.query === "string" ? args.query : "") || queries.join(" · ") || call.input || firstString;
    return { icon: "search", title: "Searched the web", name: "Web search", detail: query, mono: false };
  }
  if (call.toolKind === "mcp") {
    const match = /^mcp__(.+?)__(.+)$/.exec(call.toolName || "");
    const tool = conversationHumanize(match ? match[2] : call.toolName) || "Connector";
    return {
      icon: conversationToolIcon(call.toolName, "plug"),
      title: tool,
      name: tool,
      source: match ? conversationTitle(match[1]) : "",
      detail: firstString || call.input || "",
      mono: false,
    };
  }
  if (call.command) return { icon: "terminal", title: "Ran a command", name: "Command", detail: call.command, mono: true };
  const tool = conversationHumanize(call.toolName) || "Tool";
  if (call.filePath) return { icon: "file", title: tool, name: tool, detail: call.filePath, mono: true };
  const detail = call.input || (Object.keys(args).length ? JSON.stringify(args) : "");
  return { icon: conversationToolIcon(call.toolName, "wrench"), title: tool, name: tool, detail, mono: !call.input && detail !== "" };
}

// conversationMarkdown renders the little Markdown chat apps answer in (paragraphs that keep
// their line breaks, lists, tables, headings, bold, italics, inline and fenced code, links) from
// escaped text, so nothing in an answer becomes markup of its own.
function conversationMarkdown(text) {
  const lines = String(text || "").replace(/\r\n?/g, "\n").split("\n");
  const out = [];
  let paragraph = [];
  let list = null;
  // gap is a blank line inside a list: the list goes on if the next line is another of its items,
  // so "1." and "2." separated by a blank line stay one list.
  let gap = false;
  const flushParagraph = () => {
    if (paragraph.length) out.push(`<p>${paragraph.map(conversationInline).join("<br>")}</p>`);
    paragraph = [];
  };
  const flushList = () => {
    if (list) {
      const start = list.tag === "ol" && list.start !== 1 ? ` start="${list.start}"` : "";
      out.push(`<${list.tag}${start}>${list.items.map((item) => `<li>${conversationInline(item)}</li>`).join("")}</${list.tag}>`);
    }
    list = null;
    gap = false;
  };
  for (let index = 0; index < lines.length; index++) {
    const line = lines[index];
    if (/^\s*```/.test(line)) {
      flushParagraph();
      flushList();
      const code = [];
      for (index++; index < lines.length && !/^\s*```/.test(lines[index]); index++) code.push(lines[index]);
      out.push(`<pre><code>${escapeHTML(code.join("\n"))}</code></pre>`);
      continue;
    }
    if (!line.trim()) {
      flushParagraph();
      if (list) gap = true;
      continue;
    }
    if (conversationTableRow(line) && conversationTableRule(lines[index + 1] || "")) {
      flushParagraph();
      flushList();
      const head = conversationTableCells(line);
      const rows = [];
      for (index += 2; index < lines.length && conversationTableRow(lines[index]); index++) rows.push(conversationTableCells(lines[index]));
      index--;
      out.push(`<div class="convo-table"><table><thead><tr>${head.map((cell) => `<th>${conversationInline(cell)}</th>`).join("")}</tr></thead><tbody>${rows
        .map((row) => `<tr>${row.map((cell) => `<td>${conversationInline(cell)}</td>`).join("")}</tr>`)
        .join("")}</tbody></table></div>`);
      continue;
    }
    const heading = /^\s{0,3}#{1,6}\s+(.*)$/.exec(line);
    if (heading) {
      flushParagraph();
      flushList();
      out.push(`<h4>${conversationInline(heading[1])}</h4>`);
      continue;
    }
    const bullet = /^\s*[-*+]\s+(.*)$/.exec(line);
    const numbered = /^\s*(\d+)[.)]\s+(.*)$/.exec(line);
    if (bullet || numbered) {
      flushParagraph();
      const tag = numbered ? "ol" : "ul";
      if (!list || list.tag !== tag) {
        flushList();
        list = { tag, items: [], start: numbered ? Number(numbered[1]) : 1 };
      }
      list.items.push(numbered ? numbered[2] : bullet[1]);
      gap = false;
      continue;
    }
    if (list && /^\s{2,}\S/.test(line)) {
      list.items[list.items.length - 1] += ` ${line.trim()}`;
      gap = false;
      continue;
    }
    flushList();
    paragraph.push(line.trim());
  }
  flushParagraph();
  flushList();
  return `<div class="convo-answer">${out.join("")}</div>`;
}

function conversationTableRow(line) {
  return /^\s*\|.*\|\s*$/.test(line);
}

function conversationTableRule(line) {
  return /^\s*\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)*\|?\s*$/.test(line);
}

function conversationTableCells(line) {
  return line.trim().replace(/^\|/, "").replace(/\|$/, "").split("|").map((cell) => cell.trim());
}

function conversationInline(text) {
  const codes = [];
  const html = escapeHTML(text)
    .replace(/`([^`]+)`/g, (_, code) => {
      codes.push(code);
      return `\u0000${codes.length - 1}\u0000`;
    })
    .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
    .replace(/(^|[^*\w])\*([^*\s][^*]*?)\*(?!\w)/g, "$1<em>$2</em>")
    .replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g, (_, label, href) => `<a href="${href}" target="_blank" rel="noopener noreferrer">${label}</a>`);
  return html.replace(/\u0000(\d+)\u0000/g, (_, index) => `<code>${codes[Number(index)]}</code>`);
}

function conversationByline(name, timestamp) {
  const at = conversationTime(timestamp);
  return `<div class="convo-byline"><strong>${escapeHTML(name)}</strong>${
    at ? `<span aria-hidden="true">·</span><time datetime="${escapeHTML(timestamp)}">${escapeHTML(at)}</time>` : ""
  }</div>`;
}

function conversationAppLogo(harness, className = "convo-avatar convo-app-logo") {
  const logo = inventoryRuntimeLogos[String(harness || "").toLowerCase()];
  return `<span class="${className}">${
    logo
      ? `<img src="${escapeHTML(logo)}" alt="${escapeHTML(harnessLabel(harness))} logo" loading="lazy" />`
      : escapeHTML(harnessInitials(harness))
  }</span>`;
}

function conversationChevron() {
  return convoIcon("chevron", "convo-icon convo-chevron");
}

function conversationThoughtHTML(message) {
  const first = String(message.text || "").split("\n").find((line) => line.trim()) || "";
  return `
    <li class="convo-step">
      <details>
        <summary>
          <span class="convo-step-dot">${convoIcon("sparkles")}</span>
          <span class="convo-step-title">Thought</span>
          <span class="convo-step-detail convo-step-preview">${escapeHTML(first)}</span>
          ${conversationChevron()}
        </summary>
        <div class="convo-step-body">${escapeHTML(message.text || "")}</div>
      </details>
    </li>`;
}

function conversationToolStepHTML(call, result) {
  const step = conversationToolStep(call);
  const failed = result?.status === "error";
  const dot = `<span class="convo-step-dot${failed ? " convo-step-failed" : ""}">${convoIcon(failed ? "x" : step.icon)}</span>`;
  const row = `
    ${dot}
    <span class="convo-step-title">${escapeHTML(step.title)}</span>
    ${step.source ? `<span class="convo-step-source">${escapeHTML(step.source)}</span>` : ""}
    ${step.detail ? `<span class="convo-step-detail convo-step-preview${step.mono ? " mono" : ""}">${escapeHTML(step.detail)}</span>` : ""}
    ${failed ? `<span class="convo-step-error">Failed</span>` : ""}`;
  if (!step.detail && !result?.output) return `<li class="convo-step"><div class="convo-step-row">${row}</div></li>`;
  return `
    <li class="convo-step">
      <details>
        <summary>${row}${conversationChevron()}</summary>
        ${step.detail ? `<div class="convo-step-body${step.mono ? " mono" : ""}">${escapeHTML(conversationClip(step.detail, 4000))}</div>` : ""}
        ${result?.output ? `<pre class="convo-step-output">${escapeHTML(result.output)}</pre>` : ""}
      </details>
    </li>`;
}

const conversationStepsShown = 4;

// conversationStepsHTML is what the app did before it answered: its reasoning and the tools it
// called, in order, on one rail.
function conversationStepsHTML(replies) {
  const results = {};
  const called = new Set();
  for (const message of replies) {
    const content = conversationPart(message);
    if (message.kind === "tool_result" && content.callId) results[content.callId] = content;
    if (message.kind === "tool_call" && content.callId) called.add(content.callId);
  }
  const steps = replies
    .filter((message) => {
      if (message.kind === "thinking" || message.kind === "tool_call") return true;
      if (message.kind !== "tool_result") return false;
      const callId = conversationPart(message).callId;
      return !callId || !called.has(callId);
    })
    .map((message) => {
      if (message.kind === "thinking") return conversationThoughtHTML(message);
      const content = conversationPart(message);
      if (message.kind === "tool_call") return conversationToolStepHTML(content, results[content.callId]);
      return conversationToolStepHTML({ toolName: content.toolName, args: {} }, content);
    });
  if (steps.length === 0) return "";
  if (steps.length <= conversationStepsShown + 1) return `<ol class="convo-steps">${steps.join("")}</ol>`;
  const hidden = steps.length - conversationStepsShown;
  return `
    <ol class="convo-steps">${steps.slice(0, conversationStepsShown).join("")}</ol>
    <details class="convo-more-steps">
      <summary>Show ${hidden} more ${hidden === 1 ? "step" : "steps"}</summary>
      <ol class="convo-steps">${steps.slice(conversationStepsShown).join("")}</ol>
    </details>`;
}

function conversationReplyHTML(harness, replies) {
  const answers = replies.filter((message) => message.kind === "assistant_text");
  const others = replies.filter((message) => !["thinking", "tool_call", "tool_result", "assistant_text"].includes(message.kind));
  return `
    <div class="convo-msg convo-assistant">
      ${conversationAppLogo(harness)}
      <div class="convo-msg-body">
        ${conversationByline(harnessAppName(harness), replies[0]?.timestamp)}
        ${conversationStepsHTML(replies)}
        ${answers.length ? answers.map((message) => conversationMarkdown(message.text)).join("") : `<p class="convo-pending">No reply was recorded.</p>`}
        ${others.map((message) => `<p class="convo-note">${escapeHTML(message.text || message.kind)}</p>`).join("")}
      </div>
    </div>`;
}

function conversationPromptHTML(message, person) {
  return `
    <div class="convo-msg convo-user">
      <div class="convo-msg-body">
        ${conversationByline(person, message.timestamp)}
        <div class="convo-bubble">${escapeHTML(message.text || "")}</div>
      </div>
      <span class="convo-avatar convo-user-avatar" aria-hidden="true">${escapeHTML(meetingInitials(person))}</span>
    </div>`;
}

// conversationPerson is who sent the prompts: the account the events name ("alex (501)" reads
// "alex"), or "You" when they name none.
function conversationPerson(data) {
  const account = String(data.account || "").replace(/\s*\([^)]*\)\s*$/, "").trim();
  return account || "You";
}

// conversationHeaderHTML names the session above its view: its title, the app, and how many turns.
function conversationHeaderHTML(data, title, count) {
  const facts = [harnessLabel(data.trace?.harness?.name), formatTime(data.trace?.started_at), count].filter(Boolean);
  return `
    <header class="convo-header">
      <h2>${escapeHTML(conversationClip(title || "Untitled session", 160))}</h2>
      <p class="muted">${escapeHTML(facts.join(" · "))}</p>
    </header>
  `;
}

function conversationCount(count, one, many) {
  return `${count} ${count === 1 ? one : many}`;
}

function chatViewHTML(data) {
  const harness = data.trace?.harness?.name;
  const person = conversationPerson(data);
  const turns = conversationTurns(data.messages);
  const thread = turns.length
    ? `<div class="convo-thread">${turns
        .map(
          (turn) => `
            <article class="convo-turn">
              ${turn.prompt ? conversationPromptHTML(turn.prompt, person) : ""}
              ${turn.replies.length ? conversationReplyHTML(harness, turn.replies) : `<p class="convo-pending convo-indent">No reply was recorded.</p>`}
            </article>`,
        )
        .join("")}</div>`
    : `<p class="convo-empty">No messages were recorded in this session.</p>`;
  const header = conversationHeaderHTML(data, data.trace?.title, conversationCount(turns.length, "turn", "turns"));
  return `${header}<div class="convo-layout"><div class="convo-main"><section class="convo-sheet">${thread}</section></div>${conversationSideHTML(data, "chat")}</div>`;
}

function conversationSideHTML(data, view) {
  const trace = data.trace || {};
  const harness = trace.harness || {};
  const messages = data.messages || [];
  const facts = [
    ["Account", data.account],
    ["Machine", data.machine],
    ["Model", trace.model?.primary],
    ["Collection", (harness.collection_methods || []).join(", ")],
  ].filter(([, value]) => value);
  const tools = new Map();
  for (const message of messages) {
    if (message.kind !== "tool_call") continue;
    const step = conversationToolStep(conversationPart(message));
    const key = `${step.name}\u0000${step.source || ""}`;
    const entry = tools.get(key) || { step, count: 0 };
    entry.count += 1;
    tools.set(key, entry);
  }
  const prompts = messages.filter((message) => message.kind === "prompt").length;
  const calls = [...tools.values()].reduce((sum, entry) => sum + entry.count, 0);
  const stats =
    view === "meeting"
      ? [["Questions", prompts], ["Participants", (trace.meeting?.participants || []).length]]
      : [["Prompts", prompts], ["Tool calls", calls]];
  return `
    <aside class="convo-side">
      <div class="convo-side-app">
        ${conversationAppLogo(harness.name, "convo-side-logo")}
        <div>
          <strong>${escapeHTML(harnessLabel(harness.name))}</strong>
          <span>${escapeHTML([harness.version, view === "meeting" ? "Questions about a meeting" : "Chat"].filter(Boolean).join(" · "))}</span>
        </div>
      </div>
      <dl class="convo-stats">${stats
        .map(([label, value]) => `<div><dt>${escapeHTML(label)}</dt><dd>${Number(value).toLocaleString()}</dd></div>`)
        .join("")}</dl>
      ${
        facts.length
          ? `<dl class="convo-facts">${facts
              .map(([label, value]) => `<div><dt>${escapeHTML(label)}</dt><dd>${escapeHTML(value)}</dd></div>`)
              .join("")}</dl>`
          : ""
      }
      ${
        view === "chat" && tools.size
          ? `<section class="convo-side-section">
              <h3>Tools</h3>
              <ul class="convo-tools-used">${[...tools.values()]
                .map(
                  ({ step, count }) => `
                    <li>
                      <span class="convo-tool-icon">${convoIcon(step.icon)}</span>
                      <span class="convo-tool-name">${escapeHTML(step.name)}${step.source ? `<span> · ${escapeHTML(step.source)}</span>` : ""}</span>
                      <span class="convo-tool-count">${count}</span>
                    </li>`,
                )
                .join("")}</ul>
            </section>`
          : ""
      }
    </aside>
  `;
}

// meetingParticipant reads a participant as the app names one: "Name <email>", a name or an email.
function meetingParticipant(entry) {
  const text = String(entry || "").trim();
  const open = text.lastIndexOf("<");
  if (open >= 0 && text.endsWith(">")) {
    const email = text.slice(open + 1, -1);
    const name = text.slice(0, open).trim();
    if (email && !email.includes("<")) return { name: name || email, email: name ? email : "" };
  }
  return { name: text, email: "" };
}

function meetingInitials(name) {
  const words = String(name).replace(/@.*$/, "").split(/[\s._-]+/).filter(Boolean);
  if (words.length === 0) return "?";
  return (words.length > 1 ? words[0][0] + words[words.length - 1][0] : words[0].slice(0, 2)).toUpperCase();
}

// meetingAvatarTone gives each participant one of a few soft colors, the same one every time.
function meetingAvatarTone(name) {
  let hash = 0;
  for (const char of String(name)) hash = (hash * 31 + char.charCodeAt(0)) >>> 0;
  return `meeting-tone-${hash % 6}`;
}

function meetingCardHTML(meeting) {
  const badge = `<span class="meeting-badge">${convoIcon("lock")}Transcript and notes are never recorded</span>`;
  const top = `<div class="meeting-card-top"><span class="meeting-label">${convoIcon("calendar")}Meeting</span>${badge}</div>`;
  if (!meeting) {
    return `<section class="convo-sheet meeting-card">${top}<p class="muted">The app did not say which meeting these questions were about.</p></section>`;
  }
  const people = (meeting.participants || []).map(meetingParticipant);
  const id = meeting.id || "";
  return `
    <section class="convo-sheet meeting-card">
      ${top}
      <h3>${escapeHTML(meeting.title || "Untitled meeting")}</h3>
      ${
        meeting.start || id
          ? `<div class="meeting-facts">
              ${meeting.start ? `<span class="meeting-start">${convoIcon("clock")}${escapeHTML(meeting.start)}</span>` : ""}
              ${id ? `<span class="mono meeting-doc" title="${escapeHTML(id)}">doc ${escapeHTML(conversationClip(id, 9))}</span>` : ""}
            </div>`
          : ""
      }
      ${
        people.length
          ? `<div class="meeting-people-block">
              <span class="meeting-label">${convoIcon("users")}${people.length} ${people.length === 1 ? "participant" : "participants"}</span>
              <ul class="meeting-people">${people
                .map(
                  (person) => `<li title="${escapeHTML(person.email)}">
                    <span class="meeting-avatar ${meetingAvatarTone(person.name)}" aria-hidden="true">${escapeHTML(meetingInitials(person.name))}</span>
                    <span class="meeting-person">${escapeHTML(person.name)}</span>
                  </li>`,
                )
                .join("")}</ul>
            </div>`
          : ""
      }
    </section>
  `;
}

function meetingViewHTML(data) {
  const meeting = data.trace?.meeting || null;
  const harness = data.trace?.harness?.name;
  const person = conversationPerson(data);
  const turns = conversationTurns(data.messages).filter((turn) => turn.prompt);
  const questions = turns.length
    ? `<ol class="meeting-questions">${turns
        .map((turn) => {
          const asked = turn.prompt.meeting;
          const elsewhere = asked && asked.id && meeting && asked.id !== meeting.id;
          return `
            <li class="meeting-question">
              ${conversationByline(`${person} asked`, turn.prompt.timestamp)}
              <p class="meeting-question-text">${escapeHTML(turn.prompt.text || "")}</p>
              ${elsewhere ? `<p class="muted meeting-elsewhere">About ${escapeHTML(asked.title || asked.id)}</p>` : ""}
              ${conversationReplyHTML(harness, turn.replies)}
            </li>`;
        })
        .join("")}</ol>`
    : `<p class="convo-empty">No questions were recorded in this session.</p>`;
  const title = meeting?.title ? `Questions about ${meeting.title}` : data.trace?.title;
  const header = conversationHeaderHTML(data, title, conversationCount(turns.length, "question", "questions"));
  return `${header}<div class="convo-layout"><div class="convo-main">${meetingCardHTML(meeting)}<section class="convo-sheet meeting-questions-sheet">${questions}</section></div>${conversationSideHTML(data, "meeting")}</div>`;
}

if (isDetectionsPage) {
  setupDetections();
  loadDetections().catch(console.error);
  setInterval(() => loadDetections().catch(console.error), 15000);
} else if (isFindingsPage) {
  loadFindings().catch(console.error);
  setInterval(() => loadFindings().catch(console.error), 15000);
} else if (isTokensPage) {
  initTokenRangePills();
  loadTokens().catch(console.error);
  setInterval(() => loadTokens().catch(console.error), 15000);
} else if (isSessionDetailPage) {
  try {
    const from = JSON.parse(sessionStorage.getItem("beacon.sessionList"));
    if (from?.id === new URLSearchParams(location.search).get("id") && from.search?.startsWith("?")) {
      $(".session-back-link").href = "/" + from.search;
    }
  } catch { /* Use the default link if session storage is unavailable. */ }
  initLensTabs().catch(console.error);
  loadSessionPage().catch(console.error);
  setInterval(() => loadSessionPage().catch(console.error), 15000);
} else if (isInventoryPage) {
  hydrateInventoryStateFromURL();
  loadInventory().catch(console.error);
  setInterval(() => loadInventory().catch(console.error), 15000);
} else if (isMemoryPage) {
  loadMemory().catch(console.error);
  setInterval(() => loadMemory().catch(console.error), 15000);
} else {
  if (isOverviewPage) initOverview();
  else {
    hydrateFiltersFromURL();
    setupSessionFilters();
  }
  load().catch(console.error);
  setInterval(() => load({ mode: "poll" }).catch(console.error), 10000);
}

function setText(selector, value) {
  const element = $(selector);
  if (element) element.textContent = value;
}
