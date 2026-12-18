// Coding sessions use the existing session snapshot. Keep each source index so
// opening an event here uses the same inspector and raw report as All events.
const sessionReview = (() => {
  const pageSize = 6;
  const batchSize = 20;
  const types = {
    command: ["command", "terminal"], file: ["file operation", "file"], mcp: ["MCP call", "plug"],
    tool: ["tool call", "wrench"], approval: ["decision", "lock"], error: ["error", "x"],
  };
  let turns = [];
  let groups = new Map();
  let snapshot = "";
  let agent = "";
  let bound = false;
  let dirty = false;

  function describe(row) {
    const e = row.event || {};
    const name = e.event?.action || row.kind;
    switch (row.kind) {
      case "command": return e.command?.command || e.tool?.command || name;
      case "file": return [e.file?.operation || name, e.file?.path || e.tool?.path].filter(Boolean).join(" ");
      case "mcp": return [e.mcp?.server, e.mcp?.tool].filter(Boolean).join(" / ") || name;
      case "tool": return [e.tool?.name, e.tool?.command || e.command?.command || e.tool?.path].filter(Boolean).join(" ") || name;
      case "approval": return e.approval?.decision || e.policy?.decision || name;
      case "error": return e.error?.type || name;
      default: return name || "Review event";
    }
  }

  // Some runtimes report the same reply through two paths milliseconds
  // apart. Fold only adjacent, identical replies to the same known prompt.
  // Both reports stay inspectable, even when their event IDs differ.
  function sameReply(previous, current) {
    const a = previous.event, b = current.event;
    const gap = Math.abs(Date.parse(a.timestamp) - Date.parse(b.timestamp));
    return previous.dialogue === current.dialogue && a.prompt?.id && a.prompt.id === b.prompt?.id
      && gap < 1000 && a.message !== b.message;
  }

  // A call can span a message boundary. Keep its result with its first phase,
  // and never merge two unkeyed calls just because their commands look alike.
  function buildTurns(records) {
    const result = [];
    const calls = new Map();
    groups = new Map();
    let turn;
    let number = 0;
    for (const [index, row] of records.entries()) {
      if (row.internal) continue;
      const prompt = row.kind === "user_message" && row.dialogue;
      const reply = row.kind === "agent_message" && row.dialogue;
      const connection = row.event?.event?.action === "mcp.connection";
      if (!prompt && !reply && !row.needs_review && (!Object.hasOwn(types, row.kind) || connection)) continue;
      if (prompt || !turn) {
        turn = { id: index, number: prompt ? ++number : 0, prompt, blocks: [] };
        result.push(turn);
      }
      if (prompt || reply) {
        const last = turn.blocks.at(-1);
        if (reply && last?.text && !last.prompt && sameReply(records[last.index], row)) {
          last.sources.push(index);
          last.review ||= row.needs_review;
        } else {
          turn.blocks.push({ index, sources: [index], text: row.dialogue, prompt: !!prompt, review: row.needs_review });
        }
        continue;
      }
      const key = row.phase?.call_key;
      let action = key && calls.get(key);
      if (!action) {
        let group = turn.blocks.at(-1);
        if (!group?.actions) {
          group = { index, actions: [] };
          groups.set(index, group);
          turn.blocks.push(group);
        }
        action = { sources: [], kind: row.kind, label: describe(row) };
        group.actions.push(action);
        if (key) calls.set(key, action);
      }
      action.sources.push(index);
      if ((action.kind === "approval" && row.kind !== "approval") ||
          (action.kind === "tool" && ["command", "file", "mcp"].includes(row.kind))) {
        action.kind = row.kind;
        action.label = describe(row);
      }
      action.review ||= row.needs_review;
      action.outcome = row.phase?.outcome || action.outcome || row.event?.approval?.decision;
      if (row.event?.command?.output || row.event?.file?.diff) action.result = index;
    }
    for (const item of result) {
      item.review = item.blocks.some(block => block.review || block.actions?.some(action => action.review));
    }
    return result;
  }

  function update(detail) {
    if (!bound) bindControls();
    const session = detail.session;
    const records = detail.events || [];
    // Leave focus, expanded details and text selection untouched on idle polls.
    const key = JSON.stringify([session, records.map(r => [r.id, r.dialogue, r.needs_review, r.phase?.outcome, r.phase?.call_key])]);
    if (snapshot === key) return;
    snapshot = key;
    turns = buildTurns(records);
    agent = harnessLabel(session.harness) || "Agent";
    const start = session.first_event_at;
    const context = [repositoryOptionLabel(session.repository), session.model,
      start && [sessionActivityTime(start), conversationTime(start)].filter((part, i, parts) => parts.indexOf(part) === i).join(" "),
      start && session.last_event_at && durationLabel(start, session.last_event_at)].filter(Boolean);
    $("#work-identity").innerHTML = `${conversationAppLogo(session.harness || "", "session-harness-logo")}
      <strong>${escapeHTML(agent)}</strong><span>${escapeHTML(context.join(" · "))}</span>`;
    const review = $("#work-review");
    review.hidden = !turns.some(turn => turn.review);
    if (review.hidden) review.setAttribute("aria-pressed", "false");
    dirty = true;
    if (!$("#work-view").hidden) render();
  }

  function speech(block, query) {
    const row = state.events[block.index];
    const time = conversationTime(row.event?.timestamp);
    const long = !query && (block.text.length > 950 || block.text.split("\n").length > 12);
    const expanded = $("#work-turns").querySelector(`[data-expand="${block.index}"]`)?.ariaExpanded === "true";
    return `<div class="work-message ${block.prompt ? "work-prompt" : "work-reply"}">
      <div class="work-byline"><strong>${block.prompt ? "You" : escapeHTML(agent)}</strong>
        <time title="${escapeHTML(formatTime(row.event?.timestamp))}">${escapeHTML(time)}</time>
        ${block.review ? '<span class="review-flag">Needs review</span>' : ""}
        <span class="work-reports">${block.sources.map((index, i) =>
          `<button type="button" data-source="${index}" title="View original event" aria-label="Inspect message event ${i + 1}">
            <span aria-hidden="true">{ }${block.sources.length > 1 ? " " + (i + 1) : ""}</span>
          </button>`).join("")}</span>
      </div>
      <div class="convo-answer work-copy${long && !expanded ? " folded" : ""}" id="work-text-${block.index}">${conversationMarkdown(block.text)}</div>
      ${long ? `<button type="button" data-expand="${block.index}" aria-expanded="${!!expanded}" aria-controls="work-text-${block.index}">${expanded ? "Show less" : "Read more"}</button>` : ""}
      ${row.dialogue_truncated ? '<small class="muted">Only part of this message was recorded.</small>' : ""}
    </div>`;
  }

  function actionRow(action) {
    const result = state.events[action.result]?.event;
    const sources = action.sources.map(index => {
      const row = state.events[index];
      const label = row.event?.event?.action || row.kind;
      return `<button type="button" data-source="${index}" title="View original event">${escapeHTML(label)}</button>`;
    });
    return `<li>${convoIcon(types[action.kind]?.[1])}
      <div><code>${escapeHTML(action.label)}</code>
        <div class="work-sources">${escapeHTML(conversationTime(state.events[action.sources[0]].event?.timestamp))}
          ${action.outcome ? `<strong>${escapeHTML(action.outcome)}</strong>` : ""}
          ${action.review ? '<span class="review-flag">Needs review</span>' : ""}
          ${sources.join("")}
        </div>
        ${result ? `<details class="work-output" data-result="${action.result}">
          <summary>${conversationChevron()}${result.file?.diff ? "File diff" : "Command output"}
            ${result.content?.truncated ? " (truncated)" : ""}</summary>
          <pre></pre>
        </details>` : ""}
      </div></li>`;
  }

  function actionList(actions, limit) {
    return `<ul>${actions.slice(0, limit).map(actionRow).join("")}</ul>
      ${actions.length > limit ? `<button type="button" data-more="${limit}">Show ${Math.min(batchSize, actions.length - limit)} more</button>` : ""}`;
  }

  function actionGroup(block, query, reviewOnly) {
    const counts = new Map();
    for (const action of block.actions) {
      const name = types[action.kind]?.[0] || "event";
      counts.set(name, (counts.get(name) || 0) + 1);
    }
    const summary = [...counts].map(([name, n]) => countLabel(n, name)).join(" · ");
    const flagged = block.actions.filter(action => action.review).length;
    const previous = $("#work-turns").querySelector(`[data-group="${block.index}"]`);
    const matches = query || reviewOnly ? block.actions.filter(action =>
      (!reviewOnly || action.review) && (!query || matchesAction(action, query))) : [];
    block.visible = matches.length ? matches : block.actions;
    const open = matches.length || previous?.open;
    const showing = block.visible.length < block.actions.length
      ? `<div class="work-showing">Showing ${block.visible.length} of ${countLabel(block.actions.length, "action")} in this group</div>` : "";
    const limit = Math.max(batchSize, previous?.querySelectorAll("li").length || 0);
    return `<details data-group="${block.index}" ${open ? "open" : ""}>
      <summary>${conversationChevron()}${convoIcon(types[block.actions[0].kind]?.[1])}
        <span>${escapeHTML(summary)}${block.actions.length === 1 ? `<code>${escapeHTML(truncateMiddle(block.actions[0].label, 100))}</code>` : ""}</span>
        ${flagged ? `<span class="review-flag">${flagged} to review</span>` : ""}
      </summary>
      ${showing}<div class="work-actions">${open ? actionList(block.visible, limit) : ""}</div>
    </details>`;
  }

  function matchesAction(action, query) {
    return [action.kind, action.label, action.outcome].join(" ").toLowerCase().includes(query);
  }

  function render() {
    if (!dirty) return;
    dirty = false;
    const query = $("#work-search").value.trim().toLowerCase();
    const reviewOnly = $("#work-review").getAttribute("aria-pressed") === "true";
    const filtered = turns.filter(turn => (!reviewOnly || turn.review) && (!query || turn.blocks.some(block =>
      block.text?.toLowerCase().includes(query) ||
      block.actions?.some(action => (!reviewOnly || action.review) && matchesAction(action, query)))));
    const jump = $("#work-jump");
    jump.innerHTML = '<option value="">Jump to prompt</option>' + filtered.map((turn, i) => turn.prompt
      ? `<option value="${i}">${turn.number}. ${escapeHTML(truncateMiddle(turn.prompt, 65))}</option>` : "").join("");
    jump.hidden = jump.options.length < 3;
    const rows = pageRows(filtered, pageSize, "workPage", "#work-pages", refresh, $("#work-view"));
    const results = $("#work-results");
    results.textContent = !rows.length ? "No matching conversation or actions." :
      !turns.some(turn => turn.blocks.some(block => block.text)) ? "No message text was retained. Recorded actions are shown below." :
      query || reviewOnly ? countLabel(filtered.length, "matching turn") :
      filtered.length > pageSize ? `Turns ${(state.workPage - 1) * pageSize + 1}–${(state.workPage - 1) * pageSize + rows.length} of ${filtered.length}` : "";
    results.hidden = !results.textContent;
    $("#work-turns").innerHTML = rows.map(turn =>
      `<article class="work-turn" id="work-turn-${turn.id}" tabindex="-1">
        ${turn.blocks.map(block => block.actions ? actionGroup(block, query, reviewOnly) : speech(block, query)).join("")}
      </article>`).join("");
  }

  function refresh() {
    dirty = true;
    render();
  }

  function bindControls() {
    bound = true;
    $("#work-search").addEventListener("input", () => {
      state.workPage = 1;
      refresh();
    });
    $("#work-review").addEventListener("click", event => {
      const button = event.currentTarget;
      button.setAttribute("aria-pressed", String(button.getAttribute("aria-pressed") !== "true"));
      state.workPage = 1;
      refresh();
    });
    $("#work-jump").addEventListener("change", event => {
      if (!event.target.value) return;
      const index = Number(event.target.value);
      state.workPage = Math.floor(index / pageSize) + 1;
      refresh();
      const turn = $("#work-turns").children[index % pageSize];
      turn.focus({ preventScroll: true });
      turn.scrollIntoView({ block: "start" });
    });
    $("#work-turns").addEventListener("toggle", event => {
      const details = event.target;
      if (details.dataset.result != null) {
        const result = state.events[Number(details.dataset.result)].event;
        details.querySelector("pre").textContent = details.open ? result.file?.diff || result.command?.output : "";
        return;
      }
      const group = groups.get(Number(details.dataset.group));
      if (!group || !details.open || details.querySelector("li")) return;
      details.querySelector(".work-actions").innerHTML = actionList(group.visible, batchSize);
    }, true);
    $("#work-turns").addEventListener("click", event => {
      const button = event.target.closest("button");
      if (!button) return;
      const { source, expand, more } = button.dataset;
      if (source != null) showRawSessionEvent(Number(source));
      if (expand != null) {
        const folded = $(`#work-text-${expand}`).classList.toggle("folded");
        button.setAttribute("aria-expanded", String(!folded));
        button.textContent = folded ? "Read more" : "Show less";
      }
      if (more != null) {
        const group = groups.get(Number(button.closest("details").dataset.group));
        button.parentElement.innerHTML = actionList(group.visible, Number(more) + batchSize);
      }
    });
  }

  return { update, render, available: () => turns.length > 0 };
})();
