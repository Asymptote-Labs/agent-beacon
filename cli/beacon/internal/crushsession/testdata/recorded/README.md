# Recorded Crush SQLite Fixture

- **Crush version:** `v1.2.1` (`/opt/homebrew/bin/crush`)
- **Schema origin:** Initialized directly by `crush --data-dir <dir> session list` (running Crush `v1.2.1`'s full SQLite migrations and triggers), then populated with deterministic, sanitized session rows for offline unit testing.
- **Covered cases:**
  - Top-level session (`sess-main`) with user prompt + `[beacon-handoff ...]` link, user bang-mode `shell_command` (`exit_code: 2`), assistant reasoning + message, `view` (relative `file_path`), `bash` (no exit code), `mcp__time__get_current_time`, failed `edit` (`is_error: true`), compaction summary row (`is_summary_message = 1`), and running token/cost totals.
  - Subagent session (`sess-sub`, `parent_session_id = 'sess-main'`) whose messages are collected while its cost is not double-counted.
