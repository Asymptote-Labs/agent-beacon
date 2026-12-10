# Recorded Crush hook payloads

Captured from Crush v0.105.0 (`crush version v0.105.0`) on Linux, 2026-12-08, by a recorder hook
registered for all 13 events in a throwaway `HOME`. A file here replaces the `source-derived/` file
of the same name.

The model was a local scripted OpenAI-compatible server (`openai-compat` provider) that asked for a
fixed sequence of tool calls, so the session is reproducible and needed no API key. Crush itself ran
every tool, showed every permission prompt and fired every hook, so the payloads are Crush's own.

- `crush run` session: view, edit, write, `bash` (success, a real failure with Crush's `Exit code 2`
  trailer, and `echo 'Exit code 3'`), a view of a missing file (`PostToolUseFailure`), and the `time`
  MCP server's `get_current_time`.
- Interactive TUI session (tmux): the edit's permission was granted and the write's denied, which
  produced `permission_request_*`, `permission_result_*`, `post_tool_use_failure_denied` and a
  `TurnEnd` with an empty `last_assistant_message` (`turn_end_empty_reply`).

Scrubbed: the scratch directory is rewritten as `/work`. Payloads contain no API keys, emails or home
paths; session ids are Crush's random UUIDs.

Observed differences from the source-derived payloads: `PermissionRequest`/`PermissionResult`
`tool_input` is the permission's own params (absolute `file_path`, `old_content`/`new_content`), not
the model's tool input; a denied permission is followed by `PostToolUseFailure` with
`"error": "User denied permission"`.
