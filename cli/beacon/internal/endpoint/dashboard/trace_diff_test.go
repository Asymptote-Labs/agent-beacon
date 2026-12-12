package dashboard

import (
	"database/sql"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/pricing"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sqliteuri"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/tokens"
)

func TestDiffTracesComparesTokensToolsCommandsFilesAndExcludesApprovals(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	withoutHistory(t)

	// Trace A: Codex session with cumulative turn span + live delta, paired tool call/result,
	// failing command, shared & unique file edits, plus an approval event whose file path must
	// not be counted as touched/modified.
	aPrompt := testSchemaEvent("2026-06-11T10:00:00Z", "codex_cli", "prompt.submitted", "prompt", "repo-a")
	aPrompt.Event.ID = "a-prompt"
	aPrompt.Session = &schema.SessionInfo{ID: "sess-a", WorkingDirectory: "/repo/a"}
	aPrompt.Prompt = &schema.PromptInfo{Text: "Fix auth bug"}

	aUsageTurn := testSchemaEvent("2026-06-11T10:00:30Z", "codex_cli", "token.usage", "metric", "repo-a")
	aUsageTurn.Event.ID = "a-usage-1"
	aUsageTurn.Session = aPrompt.Session
	aUsageTurn.Model = "gpt-5"
	aUsageTurn.GenAI = &schema.GenAIInfo{
		Usage: &schema.GenAIUsageInfo{InputTokens: int64Ptr(1000), OutputTokens: int64Ptr(200)},
	}
	aUsageTurn.Raw = map[string]interface{}{"source": "codex_turn_span", "turn_id": "turn-1"}

	// Paired tool invocation + failed completion sharing tool_call_id => 1 tool call, 1 failure.
	aCall := testSchemaEvent("2026-06-11T10:01:00Z", "codex_cli", "tool.invoked", "tool", "repo-a")
	aCall.Event.ID = "a-tool-call"
	aCall.Session = aPrompt.Session
	aCall.GenAI = &schema.GenAIInfo{
		Tool: &schema.GenAIToolInfo{
			Name: "shell",
			Call: &schema.GenAIToolCallInfo{ID: "call-a1"},
		},
	}
	aCall.Command = &schema.CommandInfo{Command: "go test ./auth"}

	exitOne := 1
	aResult := testSchemaEvent("2026-06-11T10:01:05Z", "codex_cli", "tool.failed", "tool", "repo-a")
	aResult.Event.ID = "a-tool-res"
	aResult.Session = aPrompt.Session
	aResult.GenAI = &schema.GenAIInfo{
		Tool: &schema.GenAIToolInfo{
			Call: &schema.GenAIToolCallInfo{ID: "call-a1"},
		},
	}
	aResult.Command = &schema.CommandInfo{Command: "go test ./auth", ExitCode: &exitOne}

	aEditShared := testSchemaEvent("2026-06-11T10:02:00Z", "codex_cli", "file.modified", "file", "repo-a")
	aEditShared.Event.ID = "a-edit-shared"
	aEditShared.Session = aPrompt.Session
	aEditShared.File = &schema.FileInfo{Path: "auth/login.go", Operation: "modify"}

	aEditOnly := testSchemaEvent("2026-06-11T10:02:30Z", "codex_cli", "file.created", "file", "repo-a")
	aEditOnly.Event.ID = "a-edit-only"
	aEditOnly.Session = aPrompt.Session
	aEditOnly.File = &schema.FileInfo{Path: "auth/session_test.go", Operation: "create"}

	aApproval := testSchemaEvent("2026-06-11T10:02:45Z", "codex_cli", "approval.requested", "approval", "repo-a")
	aApproval.Event.ID = "a-approval"
	aApproval.Session = aPrompt.Session
	aApproval.File = &schema.FileInfo{Path: "secrets/.env", Operation: "modify"}
	aApproval.Approval = &schema.ApprovalInfo{Required: true, Decision: "denied"}

	aError := testSchemaEvent("2026-06-11T10:03:00Z", "codex_cli", "error.raised", "error", "repo-a")
	aError.Event.ID = "a-error"
	aError.Session = aPrompt.Session
	aError.Error = &schema.ErrorInfo{Type: "timeout"}

	// Trace B: Claude session with reported cost, read-only file inspection, shared & unique edits,
	// and two shell commands (one shared, one unique).
	bPrompt := testSchemaEvent("2026-06-11T11:00:00Z", "claude_code", "prompt.submitted", "prompt", "repo-a")
	bPrompt.Event.ID = "b-prompt"
	bPrompt.Session = &schema.SessionInfo{ID: "sess-b", WorkingDirectory: "/repo/a"}
	bPrompt.Prompt = &schema.PromptInfo{Text: "Fix auth bug with claude"}

	bUsage := testSchemaEvent("2026-06-11T11:00:30Z", "claude_code", "token.usage", "metric", "repo-a")
	bUsage.Event.ID = "b-usage"
	bUsage.Session = bPrompt.Session
	bUsage.Model = "claude-sonnet-4-5"
	bUsage.GenAI = &schema.GenAIInfo{
		Usage: &schema.GenAIUsageInfo{
			InputTokens:  int64Ptr(500),
			OutputTokens: int64Ptr(400),
			CacheRead:    &schema.GenAIUsageCacheReadInfo{InputTokens: int64Ptr(200)},
			CostUSD:      float64Ptr(0.025),
		},
	}

	bRead := testSchemaEvent("2026-06-11T11:01:00Z", "claude_code", "file.read", "file", "repo-a")
	bRead.Event.ID = "b-read"
	bRead.Session = bPrompt.Session
	bRead.File = &schema.FileInfo{Path: "README.md", Operation: "read"}

	bEditShared := testSchemaEvent("2026-06-11T11:01:30Z", "claude_code", "file.modified", "file", "repo-a")
	bEditShared.Event.ID = "b-edit-shared"
	bEditShared.Session = bPrompt.Session
	bEditShared.File = &schema.FileInfo{Path: "auth/login.go", Operation: "modify"}

	bEditOnly := testSchemaEvent("2026-06-11T11:02:00Z", "claude_code", "file.modified", "file", "repo-a")
	bEditOnly.Event.ID = "b-edit-only"
	bEditOnly.Session = bPrompt.Session
	bEditOnly.File = &schema.FileInfo{Path: "auth/middleware.go", Operation: "edit"}

	exitZero := 0
	bCmdShared := testSchemaEvent("2026-06-11T11:02:30Z", "claude_code", "command.executed", "command", "repo-a")
	bCmdShared.Event.ID = "b-cmd-shared"
	bCmdShared.Session = bPrompt.Session
	bCmdShared.Command = &schema.CommandInfo{Command: "go test ./auth", ExitCode: &exitZero}

	bCmdOnly := testSchemaEvent("2026-06-11T11:03:00Z", "claude_code", "command.executed", "command", "repo-a")
	bCmdOnly.Event.ID = "b-cmd-only"
	bCmdOnly.Session = bPrompt.Session
	bCmdOnly.Command = &schema.CommandInfo{Command: "go vet ./...", ExitCode: &exitZero}

	logPath := newTestLog(t, marshalEvents(t,
		aPrompt, aUsageTurn, aCall, aResult, aEditShared, aEditOnly, aApproval, aError,
		bPrompt, bUsage, bRead, bEditShared, bEditOnly, bCmdShared, bCmdOnly,
	))

	diff, err := DiffTraces(logPath, "session:codex_cli:sess-a", "session:claude_code:sess-b", TraceDiffOptions{
		UserMode: true,
		Pricer:   pricing.NewPricer(pricing.Default(), nil),
	})
	if err != nil {
		t.Fatalf("DiffTraces returned error: %v", err)
	}

	if diff.A.Tokens.Source != "events" || diff.B.Tokens.Source != "events" {
		t.Fatalf("token sources = %q / %q, want events/events", diff.A.Tokens.Source, diff.B.Tokens.Source)
	}
	if diff.Tokens.A.InputTokens != 1000 || diff.Tokens.A.OutputTokens != 200 || diff.Tokens.A.TotalTokens != 1200 {
		t.Fatalf("tokens A = %+v", diff.Tokens.A)
	}
	// gpt-5: 1000 * $1.25/1M + 200 * $10/1M = $0.00325
	if math.Abs(diff.Tokens.A.EstimatedCostUSD-0.00325) > 1e-9 || diff.Tokens.A.CostSource != "estimated" {
		t.Fatalf("cost A = %+v, want estimated 0.00325", diff.Tokens.A)
	}
	if diff.Tokens.B.TotalTokens != 1100 || math.Abs(diff.Tokens.B.ReportedCostUSD-0.025) > 1e-9 {
		t.Fatalf("tokens B = %+v", diff.Tokens.B)
	}
	if diff.Tokens.Delta.TotalTokens != -100 || diff.Tokens.Delta.InputTokens != -500 || diff.Tokens.Delta.OutputTokens != 200 {
		t.Fatalf("token deltas = %+v", diff.Tokens.Delta)
	}

	// Paired tool call + tool result in A counts as 1 shell call + 2 file calls = 3 total calls, 1 failed call.
	// Note A error event (type "error") is counted in ErrorEventsA (1), not ToolCalls.
	if diff.Tools.TotalA != 3 || diff.Tools.FailedToolsA != 1 || diff.Tools.ErrorEventsA != 1 {
		t.Fatalf("tools A = total %d failed %d errors %d, want 3/1/1", diff.Tools.TotalA, diff.Tools.FailedToolsA, diff.Tools.ErrorEventsA)
	}
	if diff.Tools.TotalB != 5 || diff.Tools.FailedToolsB != 0 || diff.Tools.ErrorEventsB != 0 {
		t.Fatalf("tools B = total %d failed %d errors %d, want 5/0/0", diff.Tools.TotalB, diff.Tools.FailedToolsB, diff.Tools.ErrorEventsB)
	}
	if diff.Tools.Delta != 2 || diff.Tools.FailedDelta != -1 || diff.Tools.ErrorsDelta != -1 {
		t.Fatalf("tool deltas = %+v", diff.Tools)
	}

	if !reflect.DeepEqual(diff.Commands.Both, []string{"go test ./auth"}) {
		t.Fatalf("commands both = %v, want [go test ./auth]", diff.Commands.Both)
	}
	if len(diff.Commands.OnlyA) != 0 || !reflect.DeepEqual(diff.Commands.OnlyB, []string{"go vet ./..."}) {
		t.Fatalf("commands onlyA=%v onlyB=%v", diff.Commands.OnlyA, diff.Commands.OnlyB)
	}
	if diff.Commands.FailedA != 1 || diff.Commands.FailedB != 0 {
		t.Fatalf("command failures = A:%d B:%d, want 1/0", diff.Commands.FailedA, diff.Commands.FailedB)
	}

	// secrets/.env from approval event must be excluded from both Touched and Modified.
	if !reflect.DeepEqual(diff.Files.Touched.OnlyA, []string{"auth/session_test.go"}) ||
		!reflect.DeepEqual(diff.Files.Touched.OnlyB, []string{"README.md", "auth/middleware.go"}) ||
		!reflect.DeepEqual(diff.Files.Touched.Both, []string{"auth/login.go"}) {
		t.Fatalf("files touched = %+v", diff.Files.Touched)
	}
	// README.md (operation "read") is in Touched.OnlyB, NOT Modified.OnlyB.
	if !reflect.DeepEqual(diff.Files.Modified.OnlyA, []string{"auth/session_test.go"}) ||
		!reflect.DeepEqual(diff.Files.Modified.OnlyB, []string{"auth/middleware.go"}) ||
		!reflect.DeepEqual(diff.Files.Modified.Both, []string{"auth/login.go"}) {
		t.Fatalf("files modified = %+v", diff.Files.Modified)
	}

	rawJSON, err := json.Marshal(diff)
	if err != nil {
		t.Fatalf("marshal diff: %v", err)
	}
	if strings.Contains(string(rawJSON), "duration") {
		t.Fatalf("diff JSON must not include duration fields: %s", string(rawJSON))
	}
}

func TestDiffTracesDeduplicatesHistoryEventsWhenRawLogPruned(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	withHistory(t)

	// Trace A: cumulative input datapoints (100 -> 300) that AddTraceUsage sums to 400 on
	// TraceSummaryV1 while tokens.Aggregate deduplicates to 300.
	evA1 := testSchemaEvent("2026-06-11T10:00:00Z", "claude_code", "token.usage", "metric", "repo-a")
	evA1.Event.ID = "h-a1"
	evA1.Session = &schema.SessionInfo{ID: "hist-a"}
	evA1.Model = "claude-sonnet-4-5"
	evA1.GenAI = &schema.GenAIInfo{Usage: &schema.GenAIUsageInfo{InputTokens: int64Ptr(100)}}
	evA1.Raw = map[string]interface{}{"metric_temporality": "cumulative", "metric_name": "gen_ai.client.token.usage"}

	evA2 := testSchemaEvent("2026-06-11T10:01:00Z", "claude_code", "token.usage", "metric", "repo-a")
	evA2.Event.ID = "h-a2"
	evA2.Session = evA1.Session
	evA2.Model = "claude-sonnet-4-5"
	evA2.GenAI = &schema.GenAIInfo{Usage: &schema.GenAIUsageInfo{InputTokens: int64Ptr(300)}}
	evA2.Raw = map[string]interface{}{"metric_temporality": "cumulative", "metric_name": "gen_ai.client.token.usage"}

	evA3 := testSchemaEvent("2026-06-11T10:01:30Z", "claude_code", "token.usage", "metric", "repo-a")
	evA3.Event.ID = "h-a3"
	evA3.Session = evA1.Session
	evA3.Model = "claude-sonnet-4-5"
	evA3.GenAI = &schema.GenAIInfo{Usage: &schema.GenAIUsageInfo{OutputTokens: int64Ptr(50)}}

	evB := testSchemaEvent("2026-06-11T11:00:00Z", "claude_code", "token.usage", "metric", "repo-a")
	evB.Event.ID = "h-b1"
	evB.Session = &schema.SessionInfo{ID: "hist-b"}
	evB.GenAI = &schema.GenAIInfo{Usage: &schema.GenAIUsageInfo{InputTokens: int64Ptr(450), OutputTokens: int64Ptr(100), CostUSD: float64Ptr(0.02)}}

	logPath := newTestLog(t, marshalEvents(t, evA1, evA2, evA3, evB))
	optIn(t, logPath)

	// Prune the live JSONL log so both traces are served from history.db.
	if err := os.Remove(logPath); err != nil {
		t.Fatalf("remove log: %v", err)
	}

	diff, err := DiffTraces(logPath, "session:claude_code:hist-a", "session:claude_code:hist-b", TraceDiffOptions{UserMode: true})
	if err != nil {
		t.Fatalf("DiffTraces from history.db failed: %v", err)
	}
	if diff.A.Tokens.Source != "history" || diff.B.Tokens.Source != "history" || diff.A.Tokens.Approximate || diff.B.Tokens.Approximate || diff.Tokens.Delta.Approximate {
		t.Fatalf("sources = %q/%q approx=%v/%v/%v, want history/history false", diff.A.Tokens.Source, diff.B.Tokens.Source, diff.A.Tokens.Approximate, diff.B.Tokens.Approximate, diff.Tokens.Delta.Approximate)
	}
	// Cumulative 100 -> 300 in plus 50 out deduplicates to 350 total (not 450 summed).
	if diff.Tokens.A.InputTokens != 300 || diff.Tokens.A.OutputTokens != 50 || diff.Tokens.A.TotalTokens != 350 {
		t.Fatalf("history tokens A = %+v, want 300 in / 50 out / 350 total", diff.Tokens.A)
	}
	if diff.Tokens.A.EstimatedCostUSD <= 0 || diff.Tokens.A.CostSource != tokens.CostSourceEstimated {
		t.Fatalf("history cost A = %+v, want estimated cost", diff.Tokens.A)
	}
	if diff.Tokens.Delta.TotalTokens != 200 || math.Abs(diff.Tokens.Delta.ReportedCostUSD-0.02) > 1e-9 {
		t.Fatalf("history delta = %+v", diff.Tokens.Delta)
	}
}

func TestDiffTracesSpanningRotationBoundaryUsesFullHistory(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	withHistory(t)

	// Trace A has two delta turns; Trace B is live.
	evA1 := testSchemaEvent("2026-06-11T10:00:00Z", "codex_cli", "token.usage", "metric", "repo-a")
	evA1.Event.ID = "rot-a1"
	evA1.Session = &schema.SessionInfo{ID: "rot-a"}
	evA1.Model = "gpt-5"
	evA1.GenAI = &schema.GenAIInfo{Usage: &schema.GenAIUsageInfo{InputTokens: int64Ptr(1000), OutputTokens: int64Ptr(100)}}
	evA1.Raw = map[string]interface{}{"source": "codex_turn_span", "turn_id": "t1"}

	evA2 := testSchemaEvent("2026-06-11T10:01:00Z", "codex_cli", "token.usage", "metric", "repo-a")
	evA2.Event.ID = "rot-a2"
	evA2.Session = evA1.Session
	evA2.Model = "gpt-5"
	evA2.GenAI = &schema.GenAIInfo{Usage: &schema.GenAIUsageInfo{InputTokens: int64Ptr(2000), OutputTokens: int64Ptr(200)}}
	evA2.Raw = map[string]interface{}{"source": "codex_turn_span", "turn_id": "t2"}

	evB := testSchemaEvent("2026-06-11T11:00:00Z", "codex_cli", "token.usage", "metric", "repo-a")
	evB.Event.ID = "rot-b1"
	evB.Session = &schema.SessionInfo{ID: "rot-b"}
	evB.Model = "gpt-5"
	evB.GenAI = &schema.GenAIInfo{Usage: &schema.GenAIUsageInfo{InputTokens: int64Ptr(500), OutputTokens: int64Ptr(50)}}
	evB.Raw = map[string]interface{}{"source": "codex_turn_span", "turn_id": "tb1"}

	logPath := newTestLog(t, marshalEvents(t, evA1))
	optIn(t, logPath)

	// Simulate log rotation pruning the archive holding evA1 while a new active log holds evA2 and evB.
	if err := os.Remove(logPath); err != nil {
		t.Fatalf("remove rotated log: %v", err)
	}
	writeTestLog(t, logPath, marshalEvents(t, evA2, evB)...)

	diff, err := DiffTraces(logPath, "session:codex_cli:rot-a", "session:codex_cli:rot-b", TraceDiffOptions{UserMode: true})
	if err != nil {
		t.Fatalf("DiffTraces across rotation boundary failed: %v", err)
	}
	if diff.A.Tokens.Source != "history" || diff.B.Tokens.Source != "events" {
		t.Fatalf("sources = %q / %q, want history/events", diff.A.Tokens.Source, diff.B.Tokens.Source)
	}
	// Trace A must include both rot-a1 and rot-a2 (3000 in / 300 out), not just rot-a2!
	if diff.Tokens.A.InputTokens != 3000 || diff.Tokens.A.OutputTokens != 300 || diff.Tokens.A.TotalTokens != 3300 {
		t.Fatalf("rotated boundary tokens A = %+v, want 3000 in / 300 out / 3300 total", diff.Tokens.A)
	}
	if diff.Tokens.Delta.TotalTokens != (550 - 3300) {
		t.Fatalf("delta total = %d, want -2750", diff.Tokens.Delta.TotalTokens)
	}
}

func TestDiffTracesSelfDiffAndMissingTraces(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	withoutHistory(t)

	ev := testSchemaEvent("2026-06-11T10:00:00Z", "cursor", "file.modified", "file", "repo-a")
	ev.Event.ID = "self-1"
	ev.Session = &schema.SessionInfo{ID: "s-self"}
	ev.File = &schema.FileInfo{Path: "main.go", Operation: "modify"}
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	writeTestLog(t, logPath, marshalEvents(t, ev)...)

	self, err := DiffTraces(logPath, "session:cursor:s-self", "session:cursor:s-self", TraceDiffOptions{UserMode: true})
	if err != nil {
		t.Fatalf("self diff failed: %v", err)
	}
	if self.Tokens.Delta.TotalTokens != 0 || self.Tools.Delta != 0 || self.Events.Delta != 0 ||
		len(self.Files.Modified.OnlyA) != 0 || len(self.Files.Modified.OnlyB) != 0 ||
		!reflect.DeepEqual(self.Files.Modified.Both, []string{"main.go"}) {
		t.Fatalf("unexpected self diff: %+v", self)
	}

	_, err = DiffTraces(logPath, "session:cursor:missing-a", "session:cursor:s-self", TraceDiffOptions{})
	var notFound TraceNotFoundError
	if !errors.As(err, &notFound) || notFound.ID != "session:cursor:missing-a" {
		t.Fatalf("missing A err = %v, want TraceNotFoundError for missing-a", err)
	}

	_, err = DiffTraces(logPath, "session:cursor:s-self", "session:cursor:missing-b", TraceDiffOptions{})
	if !errors.As(err, &notFound) || notFound.ID != "session:cursor:missing-b" {
		t.Fatalf("missing B err = %v, want TraceNotFoundError for missing-b", err)
	}

	if _, err := DiffTraces(logPath, " ", "session:cursor:s-self", TraceDiffOptions{}); err == nil {
		t.Fatal("expected error for blank trace id")
	}
}

func float64Ptr(v float64) *float64 { return &v }

func TestDiffTracesExtractsApplyPatchPaths(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	withoutHistory(t)

	// Trace A: Codex Desktop js_repl apply_patch command wrapper with escaped \n.
	evA := testSchemaEvent("2026-06-11T10:00:00Z", "codex_desktop", "command.executed", "command", "repo-a")
	evA.Event.ID = "patch-a1"
	evA.Session = &schema.SessionInfo{ID: "pa"}
	evA.Command = &schema.CommandInfo{
		Command: `const patch = "*** Begin Patch\n*** Add File: scripts/new_script.py\n+print(1)\n*** Update File: scripts/existing.py\n@@\n*** End Patch"; const r = await tools.apply_patch(patch);`,
	}

	// Trace B: native apply_patch tool arguments plus a command mentioning "*** Begin Patch" without apply_patch (must NOT match).
	evB1 := testSchemaEvent("2026-06-11T11:00:00Z", "codex_cli", "tool.completed", "tool", "repo-a")
	evB1.Event.ID = "patch-b1"
	evB1.Session = &schema.SessionInfo{ID: "pb"}
	evB1.GenAI = &schema.GenAIInfo{
		Tool: &schema.GenAIToolInfo{
			Name: "apply_patch",
			Call: &schema.GenAIToolCallInfo{
				ID: "call-patch-b1",
				Arguments: map[string]interface{}{
					"patch": "*** Begin Patch\n*** Update File: scripts/existing.py\n*** Delete File: scripts/old.py\n*** End Patch",
				},
			},
		},
	}

	evB2 := testSchemaEvent("2026-06-11T11:01:00Z", "codex_cli", "command.executed", "command", "repo-a")
	evB2.Event.ID = "patch-b2"
	evB2.Session = evB1.Session
	evB2.Command = &schema.CommandInfo{Command: `grep -n "*** Begin Patch" README.md`}

	logPath := newTestLog(t, marshalEvents(t, evA, evB1, evB2))
	diff, err := DiffTraces(logPath, "session:codex_desktop:pa", "session:codex_cli:pb", TraceDiffOptions{UserMode: true})
	if err != nil {
		t.Fatalf("DiffTraces returned error: %v", err)
	}

	if !reflect.DeepEqual(diff.Files.Modified.OnlyA, []string{"scripts/new_script.py"}) ||
		!reflect.DeepEqual(diff.Files.Modified.OnlyB, []string{"scripts/old.py"}) ||
		!reflect.DeepEqual(diff.Files.Modified.Both, []string{"scripts/existing.py"}) {
		t.Fatalf("modified = %+v", diff.Files.Modified)
	}
}

func TestTraceDiffHTTPHandler(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	withoutHistory(t)

	evA := testSchemaEvent("2026-06-11T10:00:00Z", "cursor", "file.modified", "file", "repo-a")
	evA.Event.ID = "http-a1"
	evA.Session = &schema.SessionInfo{ID: "sa"}
	evA.File = &schema.FileInfo{Path: "a.go", Operation: "modify"}

	evB := testSchemaEvent("2026-06-11T11:00:00Z", "cursor", "file.modified", "file", "repo-a")
	evB.Event.ID = "http-b1"
	evB.Session = &schema.SessionInfo{ID: "sb"}
	evB.File = &schema.FileInfo{Path: "b.go", Operation: "modify"}

	logPath := newTestLog(t, marshalEvents(t, evA, evB))
	handler, err := Handler(Options{UserMode: true, LogPath: logPath})
	if err != nil {
		t.Fatalf("Handler returned error: %v", err)
	}

	// Missing parameters -> 400.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/trace/diff?a=session:cursor:sa", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("missing b status = %d, want 400", rec.Code)
	}

	// Missing trace -> 404.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/trace/diff?a=session:cursor:sa&b=session:cursor:missing", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing trace status = %d, want 404", rec.Code)
	}

	// Valid request -> 200 JSON diff.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/trace/diff?a=session:cursor:sa&b=session:cursor:sb", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("valid status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var got TraceDiffResultV1
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !reflect.DeepEqual(got.Files.Modified.OnlyA, []string{"a.go"}) || !reflect.DeepEqual(got.Files.Modified.OnlyB, []string{"b.go"}) {
		t.Fatalf("unexpected HTTP diff files = %+v", got.Files.Modified)
	}
}

func TestTraceDiffHTTPHandlerReportsInvalidPricingOverrides(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	withoutHistory(t)

	evA := testSchemaEvent("2026-06-11T10:00:00Z", "codex_cli", "token.usage", "metric", "repo-a")
	evA.Event.ID = "ov-a1"
	evA.Session = &schema.SessionInfo{ID: "ova"}
	evA.Model = "gpt-5"
	evA.GenAI = &schema.GenAIInfo{Usage: &schema.GenAIUsageInfo{InputTokens: int64Ptr(1000), OutputTokens: int64Ptr(200)}}

	evB := testSchemaEvent("2026-06-11T11:00:00Z", "codex_cli", "token.usage", "metric", "repo-a")
	evB.Event.ID = "ov-b1"
	evB.Session = &schema.SessionInfo{ID: "ovb"}
	evB.Model = "gpt-5"
	evB.GenAI = &schema.GenAIInfo{Usage: &schema.GenAIUsageInfo{InputTokens: int64Ptr(1000), OutputTokens: int64Ptr(200)}}

	logPath := newTestLog(t, marshalEvents(t, evA, evB))
	overridesPath := pricing.DefaultOverridesPath(true)
	if err := os.MkdirAll(filepath.Dir(overridesPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(overridesPath, []byte(`{"schema":"beacon.pricing.overrides/v1","models":{"gpt-5":{"input_usd_per_mtok":-1,"output_usd_per_mtok":8}}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	handler, err := Handler(Options{UserMode: true, LogPath: logPath})
	if err != nil {
		t.Fatalf("Handler returned error: %v", err)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/trace/diff?a=session:codex_cli:ova&b=session:codex_cli:ovb", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var got TraceDiffResultV1
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if got.Pricing == nil || got.Pricing.Overrides == nil || got.Pricing.Overrides.Path != overridesPath || got.Pricing.Overrides.Error == "" {
		t.Fatalf("pricing overrides = %+v, want error for invalid file", got.Pricing)
	}
	// Degrades to catalog list prices: gpt-5 1000*$1.25/1M + 200*$10/1M = $0.00325.
	if math.Abs(got.Tokens.A.EstimatedCostUSD-0.00325) > 1e-9 {
		t.Fatalf("estimated cost = %v, want catalog list fallback 0.00325", got.Tokens.A.EstimatedCostUSD)
	}
}

func TestDiffTracesMarksPreUpgradeHistoryRowsAsApproximate(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	histPath := withHistory(t)

	// Ingest trace A first, then mark its stored reports raw_keys_version 1 to simulate a history.db
	// created before this PR whose stored lines lacked token-deduplication raw keys.
	evA := testSchemaEvent("2026-06-11T10:00:00Z", "claude_code", "token.usage", "metric", "repo-a")
	evA.Event.ID = "pre-a1"
	evA.Session = &schema.SessionInfo{ID: "pre-a"}
	evA.Model = "claude-sonnet-4-5"
	evA.GenAI = &schema.GenAIInfo{Usage: &schema.GenAIUsageInfo{InputTokens: int64Ptr(300), OutputTokens: int64Ptr(50)}}

	logPath := newTestLog(t, marshalEvents(t, evA))
	optIn(t, logPath)

	rawDB, err := sql.Open("sqlite", sqliteuri.File(histPath, url.Values{"_pragma": {"busy_timeout(10000)", "journal_mode(WAL)"}}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.Exec(`UPDATE reports SET raw_keys_version = 1`); err != nil {
		_ = rawDB.Close()
		t.Fatalf("mark raw_keys_version 1: %v", err)
	}
	_ = rawDB.Close()

	// Rotate logPath away and write a new post-upgrade trace B, then re-catch-up history and
	// rotate trace B's JSONL away too so both traces come from history.db.
	if err := os.Remove(logPath); err != nil {
		t.Fatal(err)
	}
	evB := testSchemaEvent("2026-06-11T11:00:00Z", "claude_code", "token.usage", "metric", "repo-a")
	evB.Event.ID = "post-b1"
	evB.Session = &schema.SessionInfo{ID: "post-b"}
	evB.Model = "claude-sonnet-4-5"
	evB.GenAI = &schema.GenAIInfo{Usage: &schema.GenAIUsageInfo{InputTokens: int64Ptr(500), OutputTokens: int64Ptr(100)}}
	writeTestLog(t, logPath, marshalEvents(t, evB)...)
	optIn(t, logPath)
	if err := os.Remove(logPath); err != nil {
		t.Fatal(err)
	}

	diff, err := DiffTraces(logPath, "session:claude_code:pre-a", "session:claude_code:post-b", TraceDiffOptions{UserMode: true})
	if err != nil {
		t.Fatalf("DiffTraces on migrated history.db failed: %v", err)
	}
	if diff.A.Tokens.Source != "history_approximate" || !diff.A.Tokens.Approximate {
		t.Fatalf("pre-upgrade trace A tokens = %+v, want history_approximate with Approximate=true", diff.A.Tokens)
	}
	if diff.B.Tokens.Source != "history" || diff.B.Tokens.Approximate {
		t.Fatalf("post-upgrade trace B tokens = %+v, want history with Approximate=false", diff.B.Tokens)
	}
	if !diff.Tokens.Delta.Approximate {
		t.Fatalf("delta should be marked Approximate=true when either side is approximate: %+v", diff.Tokens.Delta)
	}
}
