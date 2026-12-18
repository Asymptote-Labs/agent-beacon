# Recorded Crush databases

Real `crush.db` files written by Crush v0.105.0, so the collector is tested against what Crush
actually stores rather than a schema written from its source.

The sessions were driven by a scripted OpenAI-compatible model server (an `openai-compat`
provider with a dummy key), not a real model, so the recordings needed no API key and are the
same every time. Crush ran with a throwaway `HOME` and XDG directories.

| File | Session | What it holds |
|---|---|---|
| `run1.db` | `3d9ef9c6-…` | `crush run`: one prompt, eight scripted calls (`view`, `edit`, `write`, three `bash` including a failing one and one printing a fake `Exit code 3`, `view` of a missing file, an MCP call), then the reply. The model has no price, so the cost is 0. |
| `run1.db` | `1fb9e29d-…` | The TUI's `/init` prompt, then a second prompt; the `write` was denied at the permission prompt, which Crush stores as a failed tool result. |
| `run2.db` | `19611c73-…` | `crush run` with the same script, a model priced at $3/$15 per million tokens, and reasoning before every reply. Cost $0.00105 over ten model calls; the token columns still hold only the latest call's 10/5. |
| `run2-hooks.jsonl` | `19611c73-…` | What the real `beacon-hooks crush-event` wrote for the hook payloads Crush sent during `run2`, each line stamped with the moment Crush fired that hook. |

Scrubbing: the throwaway directory is `/work` in every text column, the databases were rebuilt
with `VACUUM INTO` so no earlier text survives in free pages, and the hook log's account and
host fields are `user` and `workstation`. No key, email or home path is in any file.

Re-record when Crush changes its schema (`internal/db/migrations`) or how it stores message
parts (`internal/message`).
