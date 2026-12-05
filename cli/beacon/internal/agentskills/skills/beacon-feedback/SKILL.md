---
name: beacon-feedback
description: Draft a bug report or feedback about Beacon with the user and send it to the Beacon team with the Beacon CLI, only after the user has read exactly what will be sent and said yes. Use when the user asks to "report a bug in Beacon", "send feedback to Beacon", "tell the Beacon team", "file a Beacon issue", or says Beacon is missing events, failing to install, or behaving wrongly and wants the team to know. Also use to offer (never to send unasked) a report when you hit a clear defect in Beacon itself while working.
license: MIT
compatibility: Requires the Beacon CLI (beacon) on PATH with the feedback command (beacon feedback). Sends one report to Beacon Cloud, only after the user approves its exact text. Reports are anonymous unless the Beacon sign-in can sign them, which beacon login does not grant yet.
metadata:
  author: asymptote-labs
  homepage: https://docs.beacon.sh/cli/feedback
  version: "0.1.0"
---

# Beacon feedback

`beacon feedback send` sends the Beacon team one bug report or piece of feedback. You draft it
from the conversation; the user reads exactly what will be sent and decides. The CLI adds its own
version and environment, redacts secrets and the home directory from every answer, and sends it.

Two rules hold throughout:

- **Send nothing the user has not read.** Always show the `--print` output first, and send with
  `--yes` only after the user said yes to that exact report. If they change anything, show it
  again.
- **Write what happened, not what you guess.** Observed facts go in the answers; a theory about
  the cause goes in `context`, labelled as a theory.

This skill is for Beacon itself: its CLI, hooks, collector, dashboard, browser extension,
Beacon Cloud and docs. A bug in the user's own code or in another tool is not a Beacon report.

## Step 1: check that the command exists

```bash
beacon feedback schema --json
```

If `beacon` is missing or has no `feedback` command, tell the user the report can go to
https://github.com/Asymptote-Labs/agent-beacon/issues instead, offer to draft the issue text,
and stop. Do not install or upgrade Beacon yourself.

The output lists the questions for each kind of report, their limits and which are required.
Answer those keys and no others.

## Step 2: decide what kind of report it is

| The user wants to... | Kind |
|----------------------|------|
| Report something Beacon did wrong, failed to do, or crashed on | `bug` |
| Suggest, praise, complain, or ask for something new | `general` |

If it is unclear, ask in one sentence. For a bug, read
[references/bug-report.md](references/bug-report.md); for anything else,
[references/feedback.md](references/feedback.md).

## Step 3: gather the facts

Use what is already in the conversation: the commands that ran, their output, what the user said
they expected. Ask the user only for what is missing, in one short message, and never invent an
answer. Keep out anything the user would not want the Beacon team to read: customer data,
credentials, internal hostnames, unrelated code. The CLI redacts secrets and the home directory,
but it cannot know what else is private.

## Step 4: write the draft

Write the draft as one JSON object to a new temporary file outside the repository, for example
from `mktemp`:

```json
{
  "kind": "bug",
  "summary": "beacon scan exits 1 on an empty runtime log",
  "trying": "Run beacon scan right after beacon endpoint install, before any agent session.",
  "expected": "No findings and exit status 0.",
  "actual": "It printed \"no events in the runtime log\" and exited with status 1."
}
```

## Step 5: show the user exactly what will be sent

```bash
beacon feedback send --file <draft> --print
```

If the user asked not to be identified, add `--anonymous` here, so the preview says what will go
out. Show the user the whole output, unchanged, in a code block: every answer, the environment
the CLI added, where it goes, and whether it is signed or anonymous. Then ask whether to send it.
Adding or dropping `--anonymous` after that changes the report: print it again first.

If the CLI refuses the draft, its error names the key at fault. Fix the draft and print again;
do not work around a refusal.

### Attaching the session (only if the user wants it)

Offer this only when the step 5 output says the report is signed: attaching needs a sign-in that
can both sign reports and share traces, which `beacon login` does not grant yet, so an anonymous
report cannot attach one. For a bug that happened in this session, you may then offer to attach
the session so the team can see exactly what happened. Say plainly that this uploads the whole conversation (prompts, answers,
tool calls and their output, after redaction) to beacon.sh as a trace anyone with its link can
open. Only if the user agrees, print again with the session included and show that output:

```bash
beacon feedback send --file <draft> --attach-share --share-harness <runtime> --print
```

`<runtime>` is your own runtime's name as `beacon share --help` lists it (`claude_code`,
`codex`, `cursor`, ...). If the CLI says it cannot attach the session, send the report without
it.

## Step 6: send only after a yes

When the user has said yes to the report you showed, send exactly that draft:

```bash
beacon feedback send --file <draft> --yes --json
```

Use the same flags as the output the user approved: `--attach-share --share-harness <runtime>`
only if they agreed to attach the session, and `--anonymous` only if it was in that preview.

Then delete the draft file, and tell the user the report was sent with its `id` (and the trace
link, `shared_url`, if one was attached). If the output says `"duplicate": true`, the same report
was already sent; nothing more is needed.

## Troubleshooting

**Telemetry is turned off** (`BEACON_TELEMETRY=0` or `DO_NOT_TRACK`). The CLI refuses to send.
Do not change those settings. Offer the user the report text to paste into
https://github.com/Asymptote-Labs/agent-beacon/issues instead.

**The report is anonymous.** That is fine, and for now it is the usual case: `beacon login`
does not yet grant the permission to sign reports, so do not send the user to sign in for it.
Never ask the user to paste a token into the conversation.

**The sign-in was refused.** Print the report again with `--anonymous`, show it, and send that
only after the user says yes.

**Too many reports.** The error says when to try again. Do not retry in a loop.

**Nothing was sent because there is no terminal.** That is the safeguard working: print the
report, get the user's yes, then send with `--yes`.
