# Agent guide: agent-beacon

Beacon is a local-only endpoint telemetry agent for AI runtimes: a CLI (`cli/beacon`), a hook
adapter the runtimes invoke (`cli/beacon-hooks`), an OpenTelemetry Collector exporter
(`collector-builder`), a shared Go library they all import (`pkg/asymptoteobserve`, so a change
there reaches all three), plus plugins, a browser extension, an SDK, the threat-rule corpus
(`rules`, `spec/threat-rules`) and the lens format (`spec/lenses`). The code is the reference;
this file holds only what the code and tests cannot tell you.

## Building and testing

Every directory below is its own module; run commands from inside it.

| Where | Command |
| --- | --- |
| `cli/beacon` | `make build-hooks-current` first (tests fail without the embedded hooks binary), then `go test ./...` and `go test -race ./internal/endpoint/...` |
| `cli/beacon-hooks`, `collector-builder/exporter/beaconjsonexporter`, `pkg/asymptoteobserve`, `gateway` | `go test ./...` |
| `plugins/shared` and each `plugins/*-beacon` | `bun run check && bun test` |
| `packages/asymptote-sdk-js` | `npm test && npm run check && npm run build` |
| `browser-extension` | `npm ci && npm run check && npm run test:unit` (`npm test` runs the replay e2e) |
| `terraform/*` | `terraform init -backend=false && terraform test` |
| `packaging` | `sh packaging/macos/test-endpoint-scripts.sh` |

Most cross-file rules in this repository are tests, not prose: copies that must stay identical,
generated references, docs that must list every name, workflow pins, import allowlists. When one
fails, its message names the fix. Tests that read files outside their module (for example
`cli/beacon/internal/repolint`, `cmd/agent_skills_test.go`) are cached by Go regardless of edits to
those files, so run them with `-count=1`.

Regenerating what tests compare against:

- Plugin source edited: `bun run sync` in that plugin. `safeClone` lives only in
  `plugins/shared/safe-clone.ts`; run `bun run sync` in `plugins/shared` after editing it.
- Skill edited under `agent-skills/skills`: copy it to `cli/beacon/internal/agentskills/skills`.
- Event field a rule can match: `beacon rules fields --markdown > spec/threat-rules/FIELDS.md`.
- Credential catalog: `go test ./concepts -run TestCredentialStoresReferenceInSync -update` in
  `pkg/asymptoteobserve`, and `go test ./internal/endpoint/sentinel -run TestCredentialFileFilterIsTheCatalog -update`
  in `cli/beacon`.
- Pricing catalog: `go run ./internal/pricing/internal/gen` in `cli/beacon`, then review the diff.

## Product posture

These are decisions, not facts a test can check. Do not trade them away for a feature.

- Local-only by default. Hooks, plugins and background jobs never make network requests (the hook
  adapter's imports are checked). The only Beacon-hosted channels are Beacon Cloud forwarding
  through Vector, explicit user-initiated commands (`beacon login`, `share`, `intel`,
  `rules pull`, `mcp token create`, `endpoint connect`), CLI telemetry, the update check, and the
  cloud-sandbox shuttle under `BEACON_ORIGIN=cloud`. Do not add another.
- Unattended installs (system/root, package, MDM, CI, piped stdin, dry run) stay noninteractive and
  never gain an account, browser or network dependency.
- Secrets have one home each: the account token in `~/.beacon/auth/session.json`, the device key in
  `<BaseDir>/asymptote/vector-secrets.json`, header values in their 0600 secrets files. Never copy
  one into `config.json`, Vector config, service units, environment, logs, `--json` output or a
  test fixture.
- Visibility first. No dependency vulnerability scanning, OSV/GHSA lookups or remediation, and no
  broad runtime enforcement unless explicitly asked; control is limited to runtime-native
  approvals and the off-by-default, fail-open policy seam.
- Destinations stay shaped like local JSONL plus customer-managed forwarding; no new hosted SIEM
  integrations. The dashboard is read-only.
- Non-goals: kernel/process monitoring, EDR, shell history scraping, cloud audit ingestion, browser
  or SaaS monitoring beyond the supported chat sites, credential-use attribution.
- Never synthesize an approval from a persisted record or a poll; mark anything Beacon derived
  `event.fidelity=inferred`.

## Wording: never claim more than the mechanism gives

- Peer attribution names the account that owns the sending socket, not the person who ran the agent.
- The lens sandbox does not make exfiltration impossible; an installed lens is trusted code.
- The dashboard secret keeps out local accounts that do not have it, nothing more.
- Any local process can send OTLP to the loopback collector.
- Docs must not imply goose is installable (adapter only), and the self-hosted reader Terraform
  modules are documented only outside `docs/`.

## Event schema

- `vendor`, `product`, `schema_version` and the required fields are release contracts; new data
  goes in optional fields.
- Every collection path sets `harness.collection_method` (`hook`, `otlp`, `plugin`, `poll`,
  `gateway`) and `event.fidelity`; do not invent per-runtime confidence fields. Reading a runtime's
  session store is `poll`, and keeps the runtime's own session id and record timestamps.
- `event.id` is derived (`EventIDForLine`); changing its namespace or derivation renames every
  event ever written.
- Token usage has one representation, `gen_ai.usage`, with OTel GenAI names. `cost_usd` is
  runtime-reported only; list-price estimates exist only in reports.
- A new runtime spelling of a tool-call or prompt id goes in `ToolCallIDKeys`/`PromptIDKeys`, and
  a plugin-shaped runtime in `CollectionMethodForPlatform`.
- New signals carry stable ids, counts or hashes next to raw content, and raw content goes through
  redaction, truncation and size limits. Telemetry events carry no content, paths or hostnames.
- A change to the trace projection bumps `historyDerivationVersion`.

## Threat rules and the command parser

- Before changing a predicate, catalog, `shellcmd` or a derived field, run
  `beacon rules diff <before> <after> --log-path <log>` (`beacon rules snapshot` from the old
  binary for engine changes) and put the result in the changelog. A rule's own fixtures do not show
  what a shared change does to other rules.
- Rules call the shared predicates and catalogs; they never list credential stores or network
  senders again (`beacon rules lint` fails them). A rule about a command asks
  `e.command.parsed_commands` and uses `unread_text` only for what the parser cannot see.
- When a rule needs a fact the parser lacks, add it to `shellcmd` (pin it in its tests, update
  SPEC.md, regenerate FIELDS.md) instead of growing a regex. When a rule misses what an opaque
  program was given, widen `spans`, not the rule.
- Anything in the parser that multiplies (expansion, reuse, a loop over commands inside a loop
  over commands) needs a bound or a single pass: add the shape to `hostileLines` and run
  `go test -fuzz FuzzRead ./shellcmd/`. In rules, avoid string concatenation, list-building
  `map`/`filter` and nested loops over `parsed_commands`; pair pipeline stages through
  `later_stages` with the index written out.
- Compare a rule change on real command lines as well as fixtures; fixtures once pinned an
  alternative that fired on 4.9% of real commands.

## Tests

Use `t.TempDir()`, `testenv.SetHome` (a bare `HOME` does not move `os.UserHomeDir` on Windows),
fake binaries and free local ports; gate permission-bit and shell-fixture assertions with the
`testenv` helpers. No root, real service managers, live collectors or external network.

## Elsewhere

- Releases: `RELEASING.md`. Never build untrusted PR code in a signing job; do not cut a second
  tag after a failed release until the failure is understood.
- End-to-end verification in a real agent session: `beacon-sandbox/AGENTS.md`. It costs real
  money and is Linux-only; tell the user before running it.
- Keep `README.md`'s release readiness notes and the `docs/` pages for a command in step with it.
