# Crush hook payloads (source-derived)

These payloads are NOT recorded from a running Crush. They are written by hand from the
Crush v0.105.0 source: `internal/hooks/input.go` (`Payload`, `BuildPayload`),
`internal/app/hooks.go` (SessionStart `source`, SessionEnd `reason`, PermissionRequest /
PermissionResult with `decision` = `granted|denied|cancelled` and `tool_input` = the
permission params), `internal/agent/turn_hooks.go` (TurnEnd / StopFailure / Interrupt),
`internal/agent/hooked_tool.go` (PostToolUseFailure `error`) and the tool parameter structs
in `internal/agent/tools`. `tool_response` is a string, as `Payload.ToolResponse` is `*string`.

Recorded payloads go in `../recorded/` (same file-per-payload layout). The tests in
`cmd/crush_hooks_test.go` iterate every `*.json` in both directories, so adding recorded
payloads is a file drop; the behavior tests look payloads up by file name and prefer
`recorded/` when a file of that name exists there.
