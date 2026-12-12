# Contributing to Beacon

Thanks for helping improve Beacon. This guide covers the day-to-day workflow for
changes to Beacon's memory workflow, capture paths, CLI, and packaging.

Beacon is open-source, self-improving memory for coding agents. It captures
session history across Claude Code, Cursor, Codex, OpenCode, and 20+ other
harnesses, and turns the workflows, corrections, and debugging patterns in it
into reviewed knowledge that future agents reuse through MCP or Agent Skills.
The loop has four parts, and most contributions improve one of them:

1. **Capture:** hooks, plugins, OpenTelemetry, and session-store backfill record
   what agents did into local JSONL.
2. **Distill:** `beacon memory evaluations` and `beacon memory candidates`
   turn selected traces into candidate lessons.
3. **Review:** a person approves, edits, rejects, or supersedes each candidate
   before it becomes project memory.
4. **Reuse:** approved memory is served to agents by the local MCP server, the
   `beacon-memory-recall` skill, or promoted into a repository as an Agent Skill.

Beacon is local-first. Capture never depends on a hosted account or the
network, and hooks never touch the network. Anything that leaves the machine
(Beacon Cloud forwarding, sharing a trace, calling a trace evaluator) is an
explicit choice the person makes.

New here? Start with an issue labeled
[`good first issue`](https://github.com/Asymptote-Labs/agent-beacon/labels/good%20first%20issue);
see [Starter Issues](#starter-issues).

## Ways to Contribute

Useful contributions include:

- **Memory:** Improve how lessons are distilled, reviewed, searched, and reused:
  the `beacon memory` commands, the memory store, the MCP memory tools, the
  dashboard's Memory view, and the memory Agent Skills.
- **Harness coverage:** Capture another coding agent, or capture more of one
  Beacon already supports (prompts, replies, tool calls, token usage), through
  its hooks, plugins, OpenTelemetry, or its own session store.
- **Agent Skills and lenses:** Improve the skills in `agent-skills`, or build
  lenses that show a trace in a purpose-built view.
- **Bug fixes:** Fix the CLI, hook adapter, Collector exporter, dashboard,
  packaging, or any of the paths above.
- **Documentation:** Clarify examples, walkthroughs, and user-visible behavior
  on [docs.beacon.sh](https://docs.beacon.sh).
- **Tests:** Make runtime, event schema, redaction, memory, and packaging
  behavior easier to verify.
- **Detection rules and packaging:** Add or sharpen threat rules in `rules`,
  and improve install, MDM, and smoke-test assets for macOS, Linux, and Windows.

## Starter Issues

Issues labeled
[`good first issue`](https://github.com/Asymptote-Labs/agent-beacon/labels/good%20first%20issue)
are scoped so a newcomer can finish them in a focused pull request. Each one
names the files to start from, what done looks like, and the tests to run. Many
are in the memory workflow, which is the best place to learn how Beacon fits
together: it reads traces the capture paths wrote, stores reviewed lessons in a
local SQLite store, and hands them back to agents.

To pick one up, comment on the issue so nobody duplicates the work, then open a
draft pull request early if you want feedback on the approach. If an issue turns
out bigger than it looked, say so on the issue; that is useful information too.

A quick map of the memory code:

- `cli/beacon/cmd/memory.go`: the `beacon memory` commands.
- `cli/beacon/internal/learning`: the memory store (`memory.db`), evaluators,
  candidates, and Agent Skill installs.
- `pkg/asymptoteobserve/learning.go` and `learning_skill.go`: the memory record
  types and the `SKILL.md` renderer, shared with Beacon Cloud MCP.
- `cli/beacon/internal/mcpserver`: the `search_memory`, `get_memory`, and
  `get_memory_context` MCP tools.
- `cli/beacon/internal/endpoint/dashboard`: the dashboard's Memory view.
- `agent-skills/skills/beacon-memory-*`: the recall, distill, and promote
  skills. The binary embeds a copy in `cli/beacon/internal/agentskills/skills`;
  copy your change across, since a test keeps the two identical.
- `docs/cli/memory.mdx` and `docs/concepts/cross-harness-memory.mdx`: the docs.

## Project Layout

- `cli/beacon`: public `beacon` CLI, endpoint runtime, memory workflow
  (`internal/learning`), local dashboard, local MCP server, and endpoint
  integrations.
- `cli/beacon-hooks`: hook adapter invoked by supported AI agent runtimes.
- `pkg/asymptoteobserve`: shared endpoint event schema, trace and memory record
  types, provenance markers, and the threat-rules engine. Imported by the
  modules above through a `replace`.
- `collector-builder`: OpenTelemetry Collector distribution and
  `beaconjson` exporter.
- `packages/asymptote-sdk-js`: the `@asymptote/sdk` TypeScript SDK for cloud
  agent telemetry. npm.
- `agent-skills`: the publishable Agent Skills plugin (memory recall, distill and
  promote, lens authoring, trace sharing, session handoff, feedback), with
  manifests for Claude Code, Cursor, Codex, Gemini CLI, and others.
- `plugins/*-beacon`: managed plugin and extension sources for OpenCode, Cline,
  Pi-family runtimes, and OpenClaw. bun. Each is the root source for a copy embedded in `cli/beacon`, and
  tests on both sides fail if the two drift.
- `browser-extension`: optional Chrome MV3 collector for Claude.ai and ChatGPT
  chat telemetry. npm, with a Playwright replay harness that loads the real
  extension into headless Chromium.
- `rules`: the threat-rule corpus, shipped as a release asset rather than
  embedded in the binary.
- `spec/threat-rules`: the open Threat Rules format, its JSON schema, and the
  generated field reference.
- `spec/lenses`: the Lenses format for single-file HTML views of one trace.
- `packaging`: macOS, Linux, and Windows package scripts, deployment helpers,
  and MDM assets.
- `beacon-sandbox`: end-to-end verification tool that runs a real Claude Code
  session in a disposable Linux sandbox and checks what Beacon captured. See
  [Verify Beacon In A Sandbox](https://docs.asymptotelabs.ai/contributing/beacon-sandbox).

Removed mirror trees and old product surfaces are not active contribution
targets. New work should stay focused on the Beacon paths above unless a
maintainer asks otherwise.

## Development Setup

Install Go 1.27 or newer. The repository has separate Go modules for the CLI,
hook adapter, and Collector exporter, so run Go commands from the module you are
working in.

Each module's `go.mod` pins the exact Go release with a `toolchain` line
(currently `go1.27.5`). With the default `GOTOOLCHAIN=auto`, the `go` command
downloads that release on first use, so local builds and CI use the same
standard library. Bump the line in every module together when a Go security
release comes out.

Optional tools are only needed for specific workflows:

- `golangci-lint` for `make lint` in `cli/beacon`.
- `ocb` when building the custom Collector distribution from
  `collector-builder/builder.yaml`.
- macOS for endpoint packaging checks and smoke tests.

Build the public CLI:

```bash
cd cli/beacon
make build
```

Run the local dashboard during manual testing:

```bash
cd cli/beacon
go run . endpoint dashboard
```

## Development Workflow

1. Fork the repository or create a branch in your working copy.
2. Create a focused branch for the change:

   ```bash
   git checkout -b feature/your-change
   ```

3. Make the change, keeping refactors separate from feature or bug-fix work when
   practical.
4. Run the relevant tests and validation commands.
5. Open a pull request against `main` with a clear description of what changed,
   why it changed, and how reviewers can verify it locally.

## Common Workflows

Run CLI tests (`make test` builds the gitignored
`internal/embedded/hooks.bin` first):

```bash
cd cli/beacon
make test
go test -race ./internal/endpoint/...
```

Run hook adapter tests:

```bash
cd cli/beacon-hooks
go test ./...
```

Run Collector exporter tests:

```bash
cd collector-builder/exporter/beaconjsonexporter
go test ./...
```

Check macOS packaging scripts:

```bash
sh packaging/macos/test-endpoint-scripts.sh
```

Check the managed-setting contract before changing a package install setting.
This reads all three installers without needing Windows, macOS, or a running
endpoint. The platform tests still exercise the values that reach Beacon.

```bash
python3 packaging/test-install-settings-parity.py
```

Run the macOS endpoint smoke test:

```bash
sh packaging/macos/smoke-endpoint.sh
```

## Validation Before PRs

Run the checks that match your change. For shared behavior, public CLI behavior,
event schema changes, hook normalization, Collector output, or packaging changes,
prefer the full recommended set:

```bash
cd cli/beacon && make build-hooks-current && go test ./...
cd cli/beacon && go test -race ./internal/endpoint/...
cd cli/beacon-hooks && go test ./...
cd collector-builder/exporter/beaconjsonexporter && go test ./...
cd pkg/asymptoteobserve && go test ./...
cd beacon-sandbox && go test ./...
sh packaging/macos/test-endpoint-scripts.sh
sh packaging/macos/smoke-endpoint.sh
```

The npm and bun subprojects are separate from the Go modules. Run the ones your
change touches:

```bash
cd packages/asymptote-sdk-js && npm ci && npm test && npm run check
cd browser-extension && npm ci && npm run check && npm run test:unit && npm test
cd plugins/opencode-beacon && bun run check && bun test
cd plugins/cline-beacon && bun run check && bun test
cd plugins/pi-beacon && bun run check && bun test
```

The browser extension's `npm test` builds the bundle and runs the Playwright
replay e2e, which needs `openssl` on PATH and a one-time
`npx playwright install chromium`. After editing a plugin or extension source
under `plugins/`, run `bun run sync` in its directory so the copy embedded in
`cli/beacon` matches; a Go test fails if the two drift. Code the plugins share
(`debug-log`, `safe-clone`, `send-to-beacon`, `model-provider`, `session-identity`,
`bounded-map`, `pending-calls`, `extension`) lives only in `plugins/shared/<block>.ts`: edit it
there and run `bun run sync` in `plugins/shared`, which rewrites the generated
copy in every plugin that carries the block and every embedded copy.

If you cannot run a relevant check locally, mention that in the pull request and
explain why.

### Optional End-To-End Verification

For changes to telemetry capture — the CLI, the hook adapter, or the `beaconjson`
exporter — you can verify against a real Claude Code session instead of only
asserting on synthetic payloads:

```bash
cd beacon-sandbox
go run ./cmd/beacon-sandbox doctor
go run ./cmd/beacon-sandbox run --scenario s02-bash-command
```

This runs in a disposable Linux sandbox and costs a small amount of real money,
so it is optional rather than a gate. Its own unit tests, included above, are
hermetic and cost nothing. See
[Verify Beacon In A Sandbox](https://docs.asymptotelabs.ai/contributing/beacon-sandbox)
for setup and limitations, including the fact that it cannot verify the macOS
build.

The `beacon mcp connect` end-to-end tests (`cli/beacon/cmd/mcp_connect_e2e_test.go`)
run the real harness CLIs (`claude`, `codex`, `gemini`, `opencode`, `omp`,
`copilot`) against the configs Beacon writes, in a temporary home. A plain
`go test ./...` skips them; opt in when you change how `beacon mcp connect`
writes a harness's config, or when a harness changes its MCP config format:

```bash
cd cli/beacon && BEACON_E2E_REAL_CLIS=1 go test ./cmd/ -run MCPConnectEndToEnd
```

Each test still skips a CLI that is not installed, and can take up to two
minutes per CLI.

## Contribution Guidelines

- **Preserve local-first behavior:** Do not add hosted account requirements,
  remote policy services, or external network dependencies to capture or hook
  execution. Hooks never touch the network. A feature that sends data off the
  machine, such as a trace evaluator, must run only when the person explicitly
  asks for it, and its docs must say what it sends.
- **Keep people in the loop on memory:** A lesson becomes project memory only
  after someone approves it. Do not add paths that approve, promote, or install
  memory without review, and keep each memory linked to the traces it came from
  so a reader can check it.
- **Keep destinations scoped:** Use the repository's supported local and
  customer-managed forwarding patterns. Do not add vulnerability scanning,
  dependency remediation, broad endpoint enforcement, or new hosted SIEM
  dependencies unless a maintainer explicitly requests that direction.
- **Protect event contracts:** Keep `vendor`, `product`, `schema_version`,
  required event fields, and Wazuh-compatible JSONL output stable. When adding a
  new signal, include stable identifiers, counts, or hashes alongside retained
  raw content, and route raw fields through redaction, sanitization, truncation,
  and event-size controls.
- **Keep the dashboard read-only:** It should inspect local status, JSONL
  events, and memory, not mutate endpoint configuration, telemetry, or the
  memory store.
- **Write deterministic tests:** Prefer `t.TempDir()`, `testenv.SetHome(t, ...)`,
  fake binaries, and free local ports. Avoid tests that require root, real
  `launchctl` service changes, Wazuh, a live Collector, or external network
  access. Gate macOS-only behavior with `runtime.GOOS == "darwin"` or assert the
  non-Darwin contract explicitly. `beacon-sandbox` is the deliberate exception:
  it reaches the network by design, but only when a contributor runs it
  explicitly, and it is developer tooling rather than part of endpoint or hook
  execution, so Beacon's local-only runtime posture is unaffected. Its own unit
  tests follow the rule above and need no network.
- **Update relevant docs:** Keep documentation current when install, packaging,
  Collector, dashboard, or event schema behavior changes. The top-level
  `README.md` and module-level READMEs should stay consistent with user-visible
  behavior.
- **Verify platform support:** Do not claim support for macOS packaging paths,
  runtime harnesses, SIEM forwarding patterns, or other environments you cannot
  actually run or test. Open an issue or draft PR to discuss support you can only
  partially verify.

## AI-Assisted Contributions

AI-assisted development is welcome. Contributors still own the correctness,
security, maintainability, and product fit of every change they submit.

Before opening a PR, make sure you can explain non-trivial parts of the diff:
why the implementation works, what alternatives you considered, what you tested,
and what could break. If an AI tool generated a large portion of the change, a
short note about how you validated the result can help reviewers, but disclosure
is not required unless a maintainer asks.

## Getting Help

If you are unsure whether a change fits Beacon's scope, open a GitHub issue or a
draft pull request with the problem, proposed approach, and what you can verify
locally. You can also join the
[Discord community](https://discord.gg/zdNChS2fBu) for questions and discussion.

## Pull Request Checklist

- **Scope:** Keep the change focused on one contributor-visible problem or
  capability, and avoid mixing unrelated refactors with behavior changes.
- **Summary:** Explain what changed and why in a few sentences.
- **Tests:** Add or update tests for behavior changes.
- **Validation:** Run the relevant validation commands, include them in the PR
  description, and note any relevant checks you could not run.
- **Verification:** Provide local review steps, expected output, a minimal repro,
  or another concrete way to confirm the change works.
- **Tradeoffs:** Call out important edge cases, compatibility concerns, or
  tradeoffs when they are relevant to review.
- **Docs:** Update docs for user-visible behavior, deployment, schema, or
  packaging changes.
- **Artifacts:** Do not commit secrets, local credentials, generated binaries,
  temporary logs, or unrelated build artifacts.
