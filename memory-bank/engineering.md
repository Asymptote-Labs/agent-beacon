# Engineering Overview

**Beacon** — local-only endpoint telemetry for AI agent runtimes: hooks, plugins, OTLP, session-store poll, and (on macOS/Windows) a system network proxy (`beacon-netd`) for chat apps with no other telemetry surface.

This document showcases system design for recruiters and senior engineers. Pair with [product.md](product.md) for product context.

---

## 1. Architectural thesis

Beacon treats every coding agent and chat app as an untrusted source of local activity and normalizes them into one endpoint event schema (`pkg/asymptoteobserve`). Capture paths are adapters (hooks, plugins, OTLP exporter, poll collectors, `beacon-netd` app adapters). Policy and forwarding stay opt-in and outside the hot hook path.

**Boldest design choice for chat apps without hooks:** decrypt only administrator-chosen hosts with a machine-local CA under critical name constraints, relay unchanged, and parse a copy off the relay so a slow disk never stalls apps.

---

## 2. System at a glance

| Package / app | Responsibility |
|---------------|----------------|
| `cli/beacon` | Public CLI, endpoint install/repair, dashboard, scan, share |
| `cli/beacon-hooks` | Runtime hook adapter (fail-open; optional external policy) |
| `collector-builder` | `beacon-otelcol` + Beacon JSONL exporter |
| `netproxy` | `beacon-netd`: PAC, CA, TLS relay, per-app adapters |
| `pkg/asymptoteobserve` | Event schema, harness registry, threat-rules engine |
| `plugins/*` | Managed runtime plugins (OpenCode, Cline, Pi family, …) |

**Tooling:** Go modules per tree, Bun for plugins, TypeScript SDK and browser extension as separate packages, GitHub Actions CI.

### Network proxy adapters (today)

Claude, ChatGPT, Granola, Perplexity, Gemini, **Grok (`grok.com` → `grok_web` / `grok_desktop`)**. Live grok.com chat is WebSocket `/ws/mgw/` (`response.create` + `response.chunk`); REST `/rest/app-chat/...` remains for fixtures. Opt-in apps are named with `--apps`; Claude/ChatGPT are defaults. Grok Bot.app agent traffic resolves to Cursor hosts and stays on harness `grok_bot` via OTLP — not decrypted by netd.

---

## 3. Principles & patterns

- **Local-only default:** hooks never touch the network.
- **Ports/adapters:** one sink contract (`adapter.Sink`) for every netd chat app.
- **Attribution from the kernel:** peer credentials / process path, never the app’s claims.
- **Fail-open capture, fail-closed consent:** enable is the consent point; unread chat is `proxy.chat_unrecorded`.
- **Schema + harness registry as the join key:** `NormalizeHarnessName` keeps one session under one name.

---

## 4. Reliability, security, operability

- CA name-constrained to enabled apps’ hosts; key root/SYSTEM-only.
- Restricted system log mode: ingest socket/pipe with stamped peer identity.
- Threat rules: CEL over the event schema; corpus external to the binary.
- Metadata-only forwarding: field classification tests gate new event fields.

---

## 5. What this stack signals

- Multi-runtime telemetry without a hosted control plane for the open build
- Adapter-per-vendor pragmatism for undocumented chat APIs
- Strong local privacy defaults with explicit, user-initiated cloud paths
- Shared schema across CLI, collector, rules, and dashboard

---

## Further reading

| Doc | Audience |
|-----|----------|
| [product.md](product.md) | PM product context |
| [grok-netd-investigation.md](grok-netd-investigation.md) | grok.com vs Grok Bot capture findings and how Beacon handles each |
| [../docs/runtimes/network-proxy.mdx](../docs/runtimes/network-proxy.mdx) | How `beacon-netd` works |
| [../docs/runtimes/ai-apps.mdx](../docs/runtimes/ai-apps.mdx) | Supported AI apps |
| [../CLAUDE.md](../CLAUDE.md) | Agent / contributor scope |
