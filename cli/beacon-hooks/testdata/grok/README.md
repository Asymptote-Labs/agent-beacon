# Grok Build payload fixtures

These are hook inputs **captured from Grok Build CLI 2.0.15** (`grok -p ... --trust --yolo`), saved
from each hook's stdin by a project-level hook in `.grok/hooks/` that wrote its input to a file. The
home directory in the paths is rewritten to `/Users/dev`; everything else is as Grok sent it.

Covered payloads, all from one session (`cf7ee78a-…`):

- `subagent_start.json` — `SubagentStart` for a `general-purpose` subagent the session spawned with
  `spawn_subagent`. It fires in the parent: `sessionId` is the parent session and `subagentId` names
  the child.
- `subagent_stop.json` — the same subagent's `SubagentStop`. It fires inside the subagent, so
  `sessionId` is the child's own session (equal to `subagentId`), and no field names the parent; only
  `transcriptPath`, under `agent-transcripts/<parent>/subagents/<child>/`, does.
- `pre_compact.json` and `post_compact.json` — `PreCompact` and `PostCompact` for a `/compact` run
  headless on the resumed session (`grok -p "/compact" --resume <id>`), so `source` is `manual`.

Replace a fixture with a fresh capture when a Grok Build release changes the shape.
