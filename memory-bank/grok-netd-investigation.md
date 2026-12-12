# Grok capture investigation: grok.com vs Grok Bot

**Date:** 2026-12-11  
**Branch:** `netd-grok-adapter`  
**Question:** Can `beacon-netd` record Grok the way it records Claude/ChatGPT chat, and does that include Grok Bot.app?

**Short answer:** Yes for **grok.com browser chat** (`grok_web`). No for **Grok Bot.app’s agent** via the proxy — that traffic is Cursor-hosted; keep it on harness `grok_bot` via Cursor OTLP. Do not decrypt `api2.cursor.sh`.

---

## 1. Two different products (easy to conflate)

| Surface | What it is | Where chat/agent traffic goes | Beacon path |
|---------|------------|-------------------------------|-------------|
| **grok.com** | xAI’s consumer web chat | `grok.com` REST chat API | `beacon-netd` adapter, opt-in `--apps grok` → `grok_web` |
| **Grok Bot.app** | xAI desktop agent built on Cursor/Anysphere | Cursor hosts (`api2.cursor.sh`, …), not grok.com chat | Existing `grok_bot` harness via Cursor OTLP export — **not** netd |
| **Grok Build** | Separate coding CLI product | Hooks / its own harness | `harness.name=grok` (Grok Build) — unrelated to this adapter |

Claude Code and Cursor IDE are **not** recorded by decrypting their agent APIs either. They use hooks/plugins/OTLP. `beacon-netd` only covers chat apps whose vendor chat hosts Beacon chose to decrypt (e.g. `claude.ai`, `chatgpt.com`, `grok.com`).

---

## 2. How grok.com works (wire shape)

**Live (2026-12):** browser chat uses WebSocket `GET /ws/mgw/` (OpenAI-realtime-shaped + `x_grok`). The older REST `/rest/app-chat/conversations/{new,id/responses}` path is kept for fixtures and any remaining traffic.

### WebSocket `/ws/mgw/` (production)

- **Prompt:** client `response.create` with `item.role=user` and `item.x_grok.input_chunks` (`[{"text":{"text":"..."}}]`); `session_id` / `x_grok.conversation_id` is the session.
- **Bind:** server `response.created` → `response.id` pairs with the pending prompt.
- **Stream:** server `response.chunk` with protobuf-JSON `chunk.text` and `channel`:
  - `CHANNEL_ASSISTANT_RESPONSE` → answer text
  - `CHANNEL_ASSISTANT_NOTETAKER_*` / thinking channels → reasoning
  - `phase_marker`, `ui_layout`, `follow_up_suggestions` → ignored
- **Finish:** `response.done` (and `response.persisted`). Live `response.output_text.done.text` is often empty; do not rely on it when chunks already filled the reply.
- Older `response.output_text.delta` still works when present.
- **Unrecorded:** a client `response.create` with `role=user` but no readable prompt text, or a bound turn that reaches `response.done` with no answer text, emits `proxy.chat_unrecorded` (`unreadable`). Ping/presence/metadata-only chunks do not.
- **Tests:** unit + fuzz cover MGW frames; e2e `TestAMGWTurnBecomesBeaconEvents` drives `/ws/mgw/` through the real proxy (REST e2e remains for the legacy path).

### REST (fixtures / legacy)

- **New chat:** `POST /rest/app-chat/conversations/new`
- **Follow-up:** `POST /rest/app-chat/conversations/{conversationId}/responses`
- Body is JSON. Prompt field: `message`. Optional mode: `modeId` (also tolerate `modelName`).
- Same request may carry account/SSO fields; the adapter **must not** copy those into events.
- Response: concatenated JSON under `result` (`conversation.conversationId`, `response.token` / `modelResponse`).

### What Beacon records

| Event | Source |
|-------|--------|
| `prompt.submitted` | WS `response.create` input_chunks (or REST `message`) |
| `agent.reasoning` | Thinking / notetaker chunk text when present |
| `agent.message` | Accumulated `CHANNEL_ASSISTANT_RESPONSE` chunks (or REST `modelResponse`) |

Provenance: `harness.collection_method=proxy`, `gen_ai.provider.name=xai`.

- Browser (or anything not inside Grok Bot.app) → `harness.name=grok_web`
- Program path inside `Grok Bot.app` that nonetheless hits `grok.com` → `grok_desktop` (defensive labeling; agent path does not use these endpoints today)

**Enable:**

```bash
sudo beacon endpoint proxy enable --system --apps claude,chatgpt,grok --yes
```

Host decrypted: **only** `grok.com` (and its constrained subdomains via the CA name constraints). Never Cursor hosts.

**Limits:** Signed-out / signup-wall traffic is not a recorded turn. Protocol is private; a vendor change can break the adapter until updated (`proxy.chat_unrecorded` when unreadable).

Implementation: `netproxy/adapter/grok/`, fixtures in `netproxy/internal/grokfake/`, e2e in `netproxy/e2e/grok_test.go`. Docs: `docs/runtimes/ai-apps.mdx#grok`.

---

## 3. How Grok Bot.app works (what the capture showed)

### Product model (from harness registry / product knowledge)

Grok Bot is xAI’s always-on agent product. Runtimes run on a **Cursor-hosted** cloud computer. Cursor’s own export stamps the surface (`cursor.surface=grok_bot`). Beacon already has harness `grok_bot` for that OTLP path.

### Live capture (this investigation)

**Setup:** Beacon system proxy disabled for the capture window. mitmproxy Network Extension used with process filter:

```bash
mitmdump --mode 'local:Grok Bot' -w /tmp/grok-capture/grokbot.flow --set flow_detail=1
```

**Result (file `/tmp/grok-capture/grokbot.flow`, ~36 KiB):** DNS flows only — **zero HTTP** to `grok.com`.

DNS query counts observed:

| Host | Count (approx.) |
|------|-----------------|
| `api2.cursor.sh` | 14 |
| `api3.cursor.sh` | 8 |
| `metrics.cursor.sh` | 4 |
| `api2direct.cursor.sh` | 4 |
| `workoscdn.com` | 2 |
| `api3.cursor.sh.cdn.cloudflare.net` | 2 |

**Conclusion:** While Grok Bot was active under that process filter, the app resolved **Cursor infrastructure**, not xAI’s `grok.com` app-chat API. There is nothing for `adapter/grok` to read on that path without decrypting Cursor.

Raw note also stored in the agent store as `grok-bot-mitm-capture.md`.

### Why not add Cursor hosts to netd for “Grok Bot compatibility”

1. **Wrong analogy.** Cursor IDE / Claude Code are recorded via hooks and OTLP, not by MITMing `api2.cursor.sh`.
2. **Trust surface.** Decrypting Cursor agent APIs for every account on the machine is a large consent and security expansion (auth, agent protocol, possibly unrelated Cursor traffic).
3. **Name constraints.** The CA is deliberately constrained to chosen app hosts. Adding Cursor hosts would authorize impersonation of those domains for any process that trusts the system CA.
4. **Existing coverage.** `grok_bot` + Cursor OTLP already names the surface; netd would be a second, unfinished reverse-engineering project.

If a future product change moves Grok Bot chat onto `grok.com`’s `/rest/app-chat/...` endpoints, the current adapter would already label that traffic `grok_desktop` when the peer is inside Grok Bot.app — without decrypting Cursor.

---

## 4. How to deal with this for Beacon’s use case

### Want grok.com chats on the local dashboard

1. Stop any competing MITM (e.g. mitmdump Network Extension).
2. Install/run a Beacon build that includes the grok adapter (this branch).
3. Enable with `--apps` including `grok`.
4. Quit and reopen the browser; send a signed-in chat on grok.com.
5. Open `beacon endpoint dashboard` — conversation view for `grok_web`.

Verify in the log:

```bash
rg '"name":"grok_web"' /var/log/beacon-agent/runtime.jsonl   # system mode
# or user-mode: ~/.beacon/endpoint/logs/runtime.jsonl
```

### Want Grok Bot.app agent activity

- Use the **existing Cursor / Grok Bot OTLP** path (`harness.name=grok_bot`), not `beacon-netd`.
- Do **not** enable decryption of `*.cursor.sh` in netd for this goal.
- Dashboard will show those sessions under `grok_bot` when Cursor’s export reaches the local collector — same class of capture as other Cursor-surfaced agents.

### Operator messaging (avoid confusion)

- “Grok support in the network proxy” means **grok.com**, opt-in app name `grok`.
- “Grok Bot” in the dashboard means the **agent / Cursor surface**, not the netd adapter.
- Grok Build (`grok`) is a third name; keep spellings separate in docs and queries.

---

## 5. Decision log

| Decision | Rationale |
|----------|-----------|
| Ship `adapter/grok` for `grok.com` only | Matches Claude.ai / ChatGPT web pattern; host list is small and consentable |
| Opt-in `--apps grok` (not default) | Same rule as Granola / Perplexity / Gemini — updates must not start recording a new app alone |
| Label Grok Bot.app + grok.com as `grok_desktop` | Attribution by program path; ready if the app ever uses app-chat |
| Do not list Cursor hosts in `netd.Apps` | Capture proved agent traffic is Cursor-hosted; decrypting it is out of scope |
| Keep `grok_bot` for OTLP | Already the correct harness for Cursor’s Grok Bot export |

---

## 6. Follow-ups (if product asks later)

- Re-capture Grok Bot after a major app update; if DNS/HTTP moves to `grok.com`, re-test `grok_desktop` end-to-end.
- If product ever requires Cursor-API capture, that is a **new** investigation (protocol, consent, CA hosts, bypass/pinning) — not an extension of the grok.com adapter.
- Optional: browser-extension adapter for grok.com (parity with Claude/ChatGPT/Perplexity/Gemini); netd already covers Safari and all Chromium browsers once enabled.

---

## Related code and docs

| Path | Role |
|------|------|
| `cli/beacon/internal/endpoint/netd/apps.go` | `--apps grok` → host `grok.com` |
| `netproxy/adapter/grok/` | Parser |
| `netproxy/cmd/beacon-netd/main.go` | Open / Bypassed wiring |
| `pkg/asymptoteobserve/harness.go` | `grok_web`, `grok_desktop`, `grok_bot`, `grok` |
| `docs/runtimes/ai-apps.mdx` | Operator docs |
| `docs/runtimes/network-proxy.mdx` | Proxy architecture |
