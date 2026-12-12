# Writing a Beacon bug report

A good report lets someone on the Beacon team reproduce the problem without asking a question.
Each answer has one job. Run `beacon feedback schema --kind bug` for the exact limits.

| Key | What goes in it | Keep out |
|-----|-----------------|----------|
| `summary` | One line naming the defect: the command or feature, and what went wrong. | Guesses at the cause, "it doesn't work". |
| `trying` | The task, and the Beacon command or feature in use, as typed. | The user's unrelated work. |
| `expected` | What should have happened, concretely. | "It should work". |
| `actual` | What did happen, as observed: the error text, the exit status, the events that are missing. Quote output exactly, trimmed to the relevant lines. | Theories. They go in `context`. |
| `context` | Optional. Steps to reproduce, how often it happens, what was ruled out, and any theory about the cause, labelled "Theory:". | Long logs. Quote the few lines that matter. |

## Collecting evidence

Prefer what the conversation already shows. When more would help and the user agrees, these are
safe to run and summarize:

```bash
beacon version
beacon endpoint doctor
```

```bash
beacon endpoint status --json
```

Quote only the lines that bear on the problem. Do not paste whole outputs: they can name paths,
hostnames and accounts the report does not need, and the CLI already adds the version, operating
system, install mode, configured runtimes and destination itself.

For missing telemetry, say which runtime, what the agent did (for example "ran three Bash
commands"), and which events were expected but absent from the runtime log or dashboard.

## Example

```json
{
  "kind": "bug",
  "summary": "Codex sessions show no agent replies in the dashboard after upgrading",
  "trying": "Review a Codex CLI session in beacon endpoint dashboard after upgrading Beacon with Homebrew.",
  "expected": "The session page shows each of the agent's replies, as it did before the upgrade.",
  "actual": "Prompts and commands appear, but no agent.message events: the runtime log has none for the session since the upgrade.",
  "context": "Happens for every new Codex session; older sessions still show replies. beacon endpoint doctor reports no problems. Theory: the Codex Stop hook was not rewritten by the upgrade."
}
```
