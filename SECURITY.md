# Security

Beacon is open-source, self-improving memory for coding agents. It captures
session history across Claude Code, Cursor, Codex, OpenCode, and 20+ other
harnesses, and turns the workflows, corrections, and debugging patterns in it
into reviewed knowledge that future agents reuse through MCP or Agent Skills.

That history is sensitive: prompts, replies, commands, command output, file
edits, and tool calls. So Beacon is local-first. Capture never depends on a
hosted account or the network, agent hooks never touch the network (outside
the two opt-in exceptions listed below), and nothing becomes memory until a
person approves it. Anything that leaves the machine goes through one of the
channels listed under [What Leaves the Machine](#what-leaves-the-machine), each
one you turn on or can turn off.

For the full review package, see the
[Beacon security review](https://docs.beacon.sh/security/review).

## Reporting a Vulnerability

Report suspected vulnerabilities or security concerns to
[security@asymptotelabs.ai](mailto:security@asymptotelabs.ai). Please do not open
a public issue. Include the affected Beacon version, operating system and
architecture, install mode, reproduction steps, expected impact, and any
coordinated disclosure constraints.

For disclosure guidance and release verification (signed Linux packages,
notarized macOS package, build-provenance attestations), see the
[security policy](https://docs.beacon.sh/security/policy).

## Default Posture

| Area | Default behavior |
| --- | --- |
| Capture | Local hooks, managed plugins, OpenTelemetry receivers on `127.0.0.1`, and read-only backfill from runtimes' own session stores |
| Storage | Local `runtime.jsonl`, rotated at 10 MiB with 50 numbered archives (about 510 MiB); memory in a local `memory.db` readable by your account only (`0600`) |
| Content handling | Secret redaction, sanitization, truncation, and event-size limits before anything is written or forwarded |
| Memory | Candidates are drafted from traces, but only a person approves, edits, rejects, or supersedes them; every memory keeps its evidence |
| Reuse | Local MCP tools read approved memory and never change it; writing an Agent Skill into a repository is an explicit CLI action |
| Dashboard | Read-only, bound to loopback, and gated by a per-launch secret |
| Network | None required for capture, review, or reuse; every outbound channel is listed below |
| Removal | Uninstall removes managed services and configuration, with explicit flags to keep logs or config |

## How Memory Is Handled

Beacon's memory loop has four steps, and each has its own boundary.

1. **Capture.** Hooks, plugins, OpenTelemetry, and session-store backfill write
   what agents did to local JSONL. Hooks run locally and never make network
   requests. Session stores are read, never written.
2. **Distill.** `beacon memory evaluations` scores selected traces and
   `beacon memory candidates` drafts lessons. This is the only step that can
   call a model, and only when you run an evaluation without `--dry-run`: Beacon
   sends the configured evaluator (TypeSafe Jev by default, SubQ, or a
   compatible internal endpoint) a bounded, redacted projection of the trace.
3. **Review.** A candidate is a draft, not memory. Approving it is a person's
   decision, made in the CLI; the dashboard, MCP tools, and hooks cannot approve
   or change one. `beacon memory candidates approve` (including `--updates`) and
   `beacon memory edit` show the memory, with its evidence, and ask on a
   terminal, and without one (or in CI) refuse unless `--yes` states that a
   person approved it. `--yes` is a statement, not a proof: an agent with a
   shell can pass it, so the Beacon skills tell agents to pass it only after the
   person said yes to that exact text. Traces and candidates are treated as
   data, never as instructions, because they can contain text an agent was
   shown by a repository, a web page, or a tool; approval refuses text a
   terminal would hide (escape sequences, bidirectional overrides, zero-width
   and tag characters), so what was approved is what was shown.
4. **Reuse.** Approved memory is served by the local MCP server
   (`search_memory`, `get_memory`, `get_memory_context`) or promoted into a
   repository as an Agent Skill with `beacon memory skills install`, which you
   can review in the diff like any other change. Install asks on a terminal (or
   needs `--yes`), writes only inside the project and never through a symbolic
   link on the skill's path, and refuses a memory scoped to the home directory
   unless `--project` names where the skill goes.

Read more in [memory](https://docs.beacon.sh/cli/memory) and
[cross-harness memory](https://docs.beacon.sh/concepts/cross-harness-memory).

## What Leaves the Machine

Capture never touches the network, and agent hooks do not either, except the
git pre-push hook and the cloud-sandbox shuttle below, both of which you turn
on. These are the channels that reach the network, each started by you or
turned off with a documented switch:

- **Beacon Cloud forwarding** (`beacon endpoint connect`, or confirming Beacon
  Cloud in the install wizard): a Vector forwarder posts the local log over
  HTTPS with a per-device key kept in a `0600` secrets file outside Beacon
  configuration. Metadata-only mode removes prompts, responses, tool arguments
  and results, command output, and diffs on the endpoint before upload. It
  keeps command lines and file paths (after local redaction), and a command
  line can itself carry content: a here-document written to a file, an inline
  script, or a prompt passed to another agent on its command line.
  Revoking the device stops ingestion. See
  [Beacon Cloud](https://docs.beacon.sh/log-forwarding/asymptote).
- **Trace evaluation** (`beacon memory evaluations run`): described above.
- **Sharing** (`beacon share`): uploads one session you name to beacon.sh.
  `--print` shows the exact payload first, and public visibility needs
  confirmation. See [share](https://docs.beacon.sh/cli/share).
- **Git hooks** (`beacon git setup --share-notes`, `--share-sessions`): the
  pre-push hook pushes the commit-to-session links in `refs/notes/beacon` to
  the remote, and with `--share-sessions` also shares the linked sessions and
  writes their links into those notes, during a push you started. See
  [git](https://docs.beacon.sh/cli/git).
- **Cloud sandboxes** (`BEACON_ORIGIN=cloud`, set by the hooks that the
  `beacon cloud ... print-hooks` setups write): with no Vector or service
  manager in the sandbox, the hooks themselves upload new runtime lines to the
  GCS or S3 bucket, or the Beacon Cloud ingest, that the setup names. See
  [cloud](https://docs.beacon.sh/cli/cloud).
- **GitHub Action** (`action.yml`): by default uploads the job's runtime log as
  a workflow artifact, readable by anyone who can read the repository's
  Actions artifacts; `upload-artifact: false` turns it off, and `upload` adds
  S3 or GCS destinations you name.
- **Customer-managed destinations**: SIEM packs, object storage, Sentinel, and
  OTLP forwarding are configured and controlled by you.
- **Explicit commands**: `beacon intel` (Beacon Intel), `beacon packages`
  (Socket.dev package verdicts), `beacon rules pull`, `beacon feedback send`,
  `beacon mcp connect` and `beacon mcp token create`, `beacon login`,
  `beacon endpoint update`, `beacon endpoint enforcement enable`,
  `beacon endpoint cursor usage sync` (the Cursor Admin API, with your key) and
  `beacon cloud devin pull` (the Devin API, with your key) each make only the
  requests you ask for.
- **Legacy signup**: an install with both `BEACON_ONBOARDING_EMAIL` and
  `BEACON_ONBOARDING_USAGE` set (an older fleet attribution setting) sends that
  email, the usage answer, the install id, OS, version and detected runtimes to
  Asymptote's signup endpoint, and retries it on repair until it is accepted.
- **CLI housekeeping**: a daily update check and product telemetry. Telemetry
  sends counts and fixed values, never session content, prompts, paths, or
  repository names; once you sign in or give an email, it also identifies you
  with your account email (and its domain) and Beacon user id. Both are off in
  dev builds, telemetry is off by default in system mode, and they are turned
  off with `BEACON_UPDATE_CHECK=0` and `BEACON_TELEMETRY=0` (or `DO_NOT_TRACK`). See
  [telemetry](https://docs.beacon.sh/cli/telemetry).

Read the full
[data flow and threat model](https://docs.beacon.sh/security/data-flow-threat-model).

## Data Inventory

Beacon writes normalized events only when a supported runtime provides activity
through a configured local surface. Required fields identify the event,
endpoint, and harness; optional entities add session, prompt, tool, command,
file, approval, MCP, token usage, and repository context when available. The
memory store keeps evaluations, candidates, and approved memories, each scoped
to a project and linked to the traces it came from.

The optional browser extension observes only the chat streams on `claude.ai`,
`chatgpt.com`, `chat.openai.com`, `www.perplexity.ai`, `gemini.google.com`, and
`aistudio.google.com`, posts them to
the same loopback receiver, and never writes files or contacts a remote endpoint. A site added
by an update stays off on an existing install until the person or an administrator's policy
turns it on. The extension does not check what is listening on the loopback port: any local
process bound to the configured port receives the captured chats. Its retention defaults to `full`, so prompt
and response text is kept locally unless an operator changes it.

Review the full
[data inventory](https://docs.beacon.sh/security/data-inventory).

## Redaction and Size Limits

Beacon may write prompt text, command output, raw attributes, tool input, and
diff content to local JSONL, because a lesson is only as good as the trace it
comes from. Secret redaction, sanitization, truncation, and event-size limits
are applied before events are written, forwarded, shared, or sent to an
evaluator. Redaction catches common credential shapes, not everything
sensitive, so review `--print` output before sharing a session that touched
secrets.

Review the controls in
[retention and redaction](https://docs.beacon.sh/security/retention-redaction).

## Endpoint Operations

User-mode installs use per-user paths. System-mode installs use root-managed
configuration and log paths and a system service, and package installs default
to [restricted log access](https://docs.beacon.sh/security/restricted-log-access),
where only the root collector writes the shared log and readers are limited to
the `beacon-log` group. System, package, MDM, and CI installs are noninteractive
and need no account. On macOS and Linux a system install refuses to register a
program for a root service or job that another account could replace (not owned
by root, or in a directory another account owns or can write, such as a Homebrew
prefix), runs `--version` probes as root only of programs root controls, and the
self-updater runs `pkgutil`, `installer`, `dpkg`, `rpm` and `gpgv` from the
system directories rather than from `PATH`.

See paths, permissions, network behavior, and uninstall guarantees in
[endpoint operations](https://docs.beacon.sh/security/endpoint-operations).

## LLM Gateway

`beacon-gateway` is an optional, separately deployed component that records the
model calls an LLM gateway (LiteLLM, Envoy, Portkey) sends it, as the same
events, to JSONL files the operator names.

- Every listener binds `127.0.0.1` unless configured otherwise. The Envoy
  listener has no authentication and must be reachable only by Envoy. The
  Portkey webhook checks a bearer token when one is configured.
- It fails open, so a model call is never blocked by Beacon being down,
  overloaded, or unable to read it. A call it lets through without analyzing
  writes a rate-limited `gateway.call_unrecorded` event, which a bundled rule
  reports; calls past the limit are counted in `/stats`.
- Memory is reserved as a body arrives, decoding is bounded, and every event
  line fits the same 64 KiB limit and secret redaction as the endpoint.
- Identity comes from headers or gateway metadata only when the operator names
  them, and is only as trusted as what sets them. Credential headers are never
  recorded or accepted as identity.
- History a client resends is checked against what that caller's earlier calls
  carried; unverified turns are flagged, and a model turn the client sent is
  recorded as client input, never as the model's output.
- Output files are created owner-only, and a symbolic link in an output's place
  is refused.

See [LLM gateways](https://docs.beacon.sh/runtimes/llm-gateway).

## Event Schema

Beacon events are JSONL records with a stable schema contract for local
inspection, memory, and customer-managed pipelines. Each event carries
`timestamp`, `vendor`, `product`, `schema_version`, `event`, `severity`,
`endpoint`, and `harness`, with optional entities when the source provides them.

Inspect the contract in the
[endpoint event schema](https://docs.beacon.sh/telemetry-schema/event-schema).

## Related Resources

- [Beacon architecture](https://docs.beacon.sh/architecture/architecture)
- [For security and IT teams](https://docs.beacon.sh/security)
- [Contributing](CONTRIBUTING.md)
