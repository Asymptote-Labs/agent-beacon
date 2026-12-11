# Product context

PM-facing product truth for **Beacon**. Engineering detail lives in [engineering.md](engineering.md).

---

## 1. What it is

Beacon is visibility-first endpoint telemetry for local AI agent runtimes and (optionally) AI chat apps. It ships as a CLI/endpoint agent that writes local JSONL by default, with optional customer-managed forwarding and Beacon Cloud.

---

## 2. Why now

Coding agents and chat UIs move sensitive work onto endpoints that traditional EDR and SaaS audit logs do not see. Organizations need a local, opt-in record of what agents and chat apps did — without making the agent path depend on a hosted policy service.

---

## 3. Value proposition

See what AI runtimes on a machine prompted, ran, edited, and replied — across harnesses — in one schema, kept local unless the operator chooses to forward.

---

## 4. Who it’s for

| Layer | Who |
|--------|-----|
| **Company buyers** | Security / platform teams deploying endpoint visibility for AI tooling |
| **Individual buyers/users** | Engineers who want local traces, scan, handoff, and share |
| **Beachhead (priority)** | Macs and Windows PCs running Claude Code, Cursor, Codex, and Claude/ChatGPT apps |
| **Long-tail / vision** | More chat apps via `beacon-netd` adapters; more harnesses via hooks/plugins/poll |

---

## 5. Jobs to be done

- Company: inventory and investigate AI agent activity on endpoints
- Individual: review sessions, share traces, hand off between runtimes
- Operator: install once, choose privacy mode, enable only the apps they consent to

---

## 6. Product principles

- Local-only default; hooks never call the network
- Consent at enable / connect / share — not silent upload
- Visibility first; broad runtime enforcement is out of the open build
- New chat apps are opt-in via `--apps` so updates never start recording a new app alone

---

## 7. Scope

**In:** supported harness hooks/plugins/OTLP/poll; `beacon-netd` for Claude, ChatGPT, Granola, Perplexity, Gemini, Grok (grok.com); local scan and dashboard.

**Out (TBD / non-goals):** general browser monitoring, EDR replacement, decrypting Cursor-hosted Grok Bot agent traffic, hosted SIEM dependencies beyond supported packs.

---

## 8. Success

Operators can enable `beacon-netd` with `--apps …,grok`, send a grok.com chat, and see `harness.name=grok_web` events in the runtime log without secrets or cookies in the payload.
