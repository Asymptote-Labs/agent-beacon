package learning

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func intPtr(v int) *int { return &v }

func minePhase(ev asymptoteobserve.Event) asymptoteobserve.PhaseView {
	return asymptoteobserve.PhaseView{
		ID:    ev.Event.ID,
		Event: ev,
	}
}

func baseMineEvent(id, ts, sessionID, harness, cwd, action string) asymptoteobserve.Event {
	return asymptoteobserve.Event{
		Timestamp: ts,
		Event: asymptoteobserve.EventInfo{
			ID:     id,
			Kind:   asymptoteobserve.KindAgentRuntime,
			Action: action,
		},
		Harness: asymptoteobserve.HarnessInfo{Name: harness},
		Session: &asymptoteobserve.SessionInfo{
			ID:               sessionID,
			WorkingDirectory: cwd,
		},
	}
}

func TestFailureSignatureNormalization(t *testing.T) {
	tests := []struct {
		name string
		ev   asymptoteobserve.Event
		want string
	}{
		{
			name: "shell setup and trailing pipe skipped for go test failure",
			ev: func() asymptoteobserve.Event {
				ev := baseMineEvent("e1", "2026-12-28T10:00:00Z", "s1", "claude_code", "/repo", "command.executed")
				ev.Command = &asymptoteobserve.CommandInfo{
					Command:  "cd cli/beacon && go test ./... | tee /tmp/test.log",
					ExitCode: intPtr(1),
					Output:   "--- FAIL: TestFoo (0.01s)\nFAIL",
				}
				return ev
			}(),
			want: "go:test:test_failure",
		},
		{
			name: "wrapper and global flag skipped for docker build permission denied",
			ev: func() asymptoteobserve.Event {
				ev := baseMineEvent("e2", "2026-12-28T10:00:01Z", "s1", "codex_cli", "/repo", "command.executed")
				ev.Command = &asymptoteobserve.CommandInfo{
					Command:  "sudo /usr/bin/docker -H unix:///var/run/docker.sock build .",
					ExitCode: intPtr(1),
					Output:   "Got permission denied while trying to connect to the Docker daemon socket",
				}
				return ev
			}(),
			want: "docker:build:permission_denied",
		},
		{
			name: "npm run script with prefix flag",
			ev: func() asymptoteobserve.Event {
				ev := baseMineEvent("e3", "2026-12-28T10:00:02Z", "s1", "cursor", "/repo", "command.executed")
				ev.Command = &asymptoteobserve.CommandInfo{
					Command:  "npm --prefix web run test:unit",
					ExitCode: intPtr(1),
				}
				return ev
			}(),
			want: "npm:run:test:unit:exit_1",
		},
		{
			name: "python -m pytest missing dependency",
			ev: func() asymptoteobserve.Event {
				ev := baseMineEvent("e4", "2026-12-28T10:00:03Z", "s1", "claude_code", "/repo", "command.executed")
				ev.Command = &asymptoteobserve.CommandInfo{
					Command:  "python3 -m pytest tests/test_auth.py",
					ExitCode: intPtr(1),
					Output:   "ModuleNotFoundError: No module named 'jwt'",
				}
				return ev
			}(),
			want: "python3:pytest:missing_dependency",
		},
		{
			name: "non-subcommand tool ignores file path argument",
			ev: func() asymptoteobserve.Event {
				ev := baseMineEvent("e5", "2026-12-28T10:00:04Z", "s1", "claude_code", "/repo", "command.executed")
				ev.Command = &asymptoteobserve.CommandInfo{
					Command:  "pytest tests/unit/test_login.py",
					ExitCode: intPtr(1),
				}
				return ev
			}(),
			want: "pytest:exit_1",
		},
		{
			name: "exit 127 maps to command_not_found",
			ev: func() asymptoteobserve.Event {
				ev := baseMineEvent("e6", "2026-12-28T10:00:05Z", "s1", "claude_code", "/repo", "command.executed")
				ev.Command = &asymptoteobserve.CommandInfo{
					Command:  "golangci-lint run",
					ExitCode: intPtr(127),
				}
				return ev
			}(),
			want: "golangci-lint:command_not_found",
		},
		{
			name: "pre-populated parsed_commands used without raw command text",
			ev: func() asymptoteobserve.Event {
				ev := baseMineEvent("e7", "2026-12-28T10:00:06Z", "s1", "claude_code", "/repo", "command.executed")
				ev.Command = &asymptoteobserve.CommandInfo{
					ExitCode: intPtr(2),
					ParsedCommands: []asymptoteobserve.ParsedCommand{
						{Name: "cargo", Argv: []string{"cargo", "check", "--all-targets"}, Args: "check\n--all-targets"},
					},
				}
				return ev
			}(),
			want: "cargo:check:exit_2",
		},
		{
			name: "denied approval uses denied error class",
			ev: func() asymptoteobserve.Event {
				ev := baseMineEvent("e8", "2026-12-28T10:00:07Z", "s1", "claude_code", "/repo", "approval.denied")
				ev.Approval = &asymptoteobserve.ApprovalInfo{Required: true, Decision: "deny"}
				ev.Command = &asymptoteobserve.CommandInfo{Command: "git push --force origin main"}
				return ev
			}(),
			want: "git:push:denied",
		},
		{
			name: "denied MCP tool uses mcp server and tool",
			ev: func() asymptoteobserve.Event {
				ev := baseMineEvent("e9", "2026-12-28T10:00:08Z", "s1", "claude_code", "/repo", "approval.denied")
				ev.Approval = &asymptoteobserve.ApprovalInfo{Required: true, Decision: "deny"}
				ev.MCP = &asymptoteobserve.MCPInfo{Server: "github", Tool: "delete_branch"}
				return ev
			}(),
			want: "mcp.github:delete_branch:denied",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sig, ok := FailureSignatureForEvent(tc.ev)
			if !ok {
				t.Fatalf("FailureSignatureForEvent returned ok=false")
			}
			if got := sig.String(); got != tc.want {
				t.Fatalf("signature = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestMineCandidatesAllFourPatterns(t *testing.T) {
	project := asymptoteobserve.LearningProjectV1{ID: "proj_demo", Path: "/repo/demo"}

	// Pattern 1: Fail then fix (plus an immediate identical blind retry that must be ignored).
	blindFail := baseMineEvent("ev-blind-1", "2026-12-28T09:50:00Z", "s-fail", "claude_code", "/repo/demo", "command.executed")
	blindFail.Command = &asymptoteobserve.CommandInfo{Command: "curl https://example.com/health", ExitCode: intPtr(7)}
	blindPass := baseMineEvent("ev-blind-2", "2026-12-28T09:50:02Z", "s-fail", "claude_code", "/repo/demo", "command.executed")
	blindPass.Command = &asymptoteobserve.CommandInfo{Command: "curl https://example.com/health", ExitCode: intPtr(0)}

	failBuild := baseMineEvent("ev-build-fail", "2026-12-28T10:00:00Z", "s-fail", "claude_code", "/repo/demo", "command.executed")
	failBuild.Command = &asymptoteobserve.CommandInfo{
		Command:  "go build ./cmd/app",
		ExitCode: intPtr(1),
		Output:   "build failed: unknown flag -foo\ncmd/app/main.go:12: undefined: widget",
	}
	passBuild := baseMineEvent("ev-build-pass", "2026-12-28T10:00:10Z", "s-fail", "claude_code", "/repo/demo", "command.executed")
	passBuild.Command = &asymptoteobserve.CommandInfo{
		Command:  "go build -tags=dev ./cmd/app",
		ExitCode: intPtr(0),
	}

	// Pattern 2: Tests red to green (must NOT also emit a duplicate fail_then_fix).
	redTest := baseMineEvent("ev-test-red", "2026-12-28T10:05:00Z", "s-test", "codex_cli", "/repo/demo", "command.executed")
	redTest.Command = &asymptoteobserve.CommandInfo{
		Command:  "go test ./internal/engine/...",
		ExitCode: intPtr(1),
		Output:   "--- FAIL: TestParse (0.01s)\nFAIL",
	}
	edit1 := baseMineEvent("ev-edit-1", "2026-12-28T10:05:20Z", "s-test", "codex_cli", "/repo/demo", "file.modified")
	edit1.File = &asymptoteobserve.FileInfo{Path: "internal/engine/parser.go", Operation: "modify"}
	edit2 := baseMineEvent("ev-edit-2", "2026-12-28T10:05:30Z", "s-test", "codex_cli", "/repo/demo", "file.modified")
	edit2.File = &asymptoteobserve.FileInfo{Path: "internal/engine/parser_test.go", Operation: "modify"}
	greenTest := baseMineEvent("ev-test-green", "2026-12-28T10:05:45Z", "s-test", "codex_cli", "/repo/demo", "command.executed")
	greenTest.Command = &asymptoteobserve.CommandInfo{
		Command:  "go test ./internal/engine/...",
		ExitCode: intPtr(0),
	}

	// Pattern 3: User correction (and a normal follow-up prompt that must NOT fire).
	npmInstall := baseMineEvent("ev-npm-1", "2026-12-28T10:10:00Z", "s-corr", "cursor", "/repo/demo", "command.executed")
	npmInstall.Command = &asymptoteobserve.CommandInfo{Command: "npm install zod", ExitCode: intPtr(0)}
	corrPrompt := baseMineEvent("ev-corr-prompt", "2026-12-28T10:10:15Z", "s-corr", "cursor", "/repo/demo", "prompt.submitted")
	corrPrompt.Prompt = &asymptoteobserve.PromptInfo{Text: "No, use pnpm instead of npm in this monorepo."}
	pnpmInstall := baseMineEvent("ev-pnpm-1", "2026-12-28T10:10:30Z", "s-corr", "cursor", "/repo/demo", "command.executed")
	pnpmInstall.Command = &asymptoteobserve.CommandInfo{Command: "pnpm add zod", ExitCode: intPtr(0)}
	normalPrompt := baseMineEvent("ev-normal-prompt", "2026-12-28T10:11:00Z", "s-corr", "cursor", "/repo/demo", "prompt.submitted")
	normalPrompt.Prompt = &asymptoteobserve.PromptInfo{Text: "Great, now write unit tests for the schema."}

	// Pattern 4: Denied approval followed by alternative action.
	deniedPush := baseMineEvent("ev-deny-1", "2026-12-28T10:15:00Z", "s-deny", "claude_code", "/repo/demo", "approval.denied")
	deniedPush.Approval = &asymptoteobserve.ApprovalInfo{Required: true, Decision: "deny"}
	deniedPush.Action = &asymptoteobserve.ActionInfo{ID: "call-deny-1"}
	deniedPush.Tool = &asymptoteobserve.ToolInfo{Name: "Bash"}
	deniedPush.Command = &asymptoteobserve.CommandInfo{Command: "git push --force origin main"}
	altCmd := baseMineEvent("ev-alt-1", "2026-12-28T10:15:10Z", "s-deny", "claude_code", "/repo/demo", "command.executed")
	altCmd.Action = &asymptoteobserve.ActionInfo{ID: "call-alt-1"}
	altCmd.Tool = &asymptoteobserve.ToolInfo{Name: "Bash"}
	altCmd.Command = &asymptoteobserve.CommandInfo{Command: "git push --force-with-lease origin feat/demo", ExitCode: intPtr(0)}

	// Supply phases intentionally out of timestamp order to verify internal sorting.
	phases := []asymptoteobserve.PhaseView{
		minePhase(altCmd),
		minePhase(greenTest),
		minePhase(passBuild),
		minePhase(normalPrompt),
		minePhase(corrPrompt),
		minePhase(edit2),
		minePhase(blindPass),
		minePhase(deniedPush),
		minePhase(pnpmInstall),
		minePhase(npmInstall),
		minePhase(edit1),
		minePhase(redTest),
		minePhase(failBuild),
		minePhase(blindFail),
	}

	candidates, counts := MineCandidates(project, phases, MineOptions{})
	if counts.FailThenFix != 1 || counts.TestsRedToGreen != 1 || counts.UserCorrection != 1 || counts.DeniedApproval != 1 {
		t.Fatalf("counts = %+v, want 1 of each pattern", counts)
	}
	if len(candidates) != 4 {
		t.Fatalf("len(candidates) = %d, want 4: %+v", len(candidates), candidates)
	}

	bySig := map[string]asymptoteobserve.LearningCandidateV1{}
	for _, c := range candidates {
		if c.FailureSignature == "" {
			t.Fatalf("candidate %s missing FailureSignature", c.ID)
		}
		if strings.Contains(c.Body, "no lesson text was extracted") || strings.TrimSpace(c.Body) == "" {
			t.Fatalf("candidate %s has placeholder/empty body: %q", c.ID, c.Body)
		}
		bySig[c.FailureSignature] = c
	}

	// Verify fail_then_fix.
	cFail, ok := bySig["go:build:invalid_flag"]
	if !ok {
		t.Fatalf("missing go:build:invalid_flag candidate; got keys %v", mapKeys(bySig))
	}
	if cFail.Kind != asymptoteobserve.LearningMemoryKindDebuggingPattern {
		t.Fatalf("fail_then_fix kind = %q", cFail.Kind)
	}
	if !strings.Contains(cFail.Body, "go build ./cmd/app") || !strings.Contains(cFail.Body, "go build -tags=dev ./cmd/app") {
		t.Fatalf("fail_then_fix body missing commands: %q", cFail.Body)
	}
	if !hasEvidenceEventIDs(cFail.Evidence, "ev-build-fail", "ev-build-pass") {
		t.Fatalf("fail_then_fix evidence = %+v", cFail.Evidence)
	}

	// Verify tests_red_to_green.
	cTest, ok := bySig["go:test:test_failure"]
	if !ok {
		t.Fatalf("missing go:test:test_failure candidate; got keys %v", mapKeys(bySig))
	}
	if !strings.Contains(cTest.Body, "internal/engine/parser.go") || !strings.Contains(cTest.Body, "internal/engine/parser_test.go") {
		t.Fatalf("tests_red_to_green body missing edited files: %q", cTest.Body)
	}
	if !hasEvidenceEventIDs(cTest.Evidence, "ev-test-red", "ev-edit-1", "ev-edit-2", "ev-test-green") {
		t.Fatalf("tests_red_to_green evidence = %+v", cTest.Evidence)
	}

	// Verify user_correction.
	cCorr, ok := bySig["npm:install:user_correction"]
	if !ok {
		t.Fatalf("missing npm:install:user_correction candidate; got keys %v", mapKeys(bySig))
	}
	if cCorr.Kind != asymptoteobserve.LearningMemoryKindCorrection {
		t.Fatalf("user_correction kind = %q", cCorr.Kind)
	}
	if !strings.Contains(cCorr.Body, "npm install zod") || !strings.Contains(cCorr.Body, "use pnpm instead") {
		t.Fatalf("user_correction body = %q", cCorr.Body)
	}
	if !hasEvidenceEventIDs(cCorr.Evidence, "ev-npm-1", "ev-corr-prompt") {
		t.Fatalf("user_correction evidence = %+v", cCorr.Evidence)
	}

	// Verify denied_approval.
	cDeny, ok := bySig["git:push:denied"]
	if !ok {
		t.Fatalf("missing git:push:denied candidate; got keys %v", mapKeys(bySig))
	}
	if cDeny.Kind != asymptoteobserve.LearningMemoryKindGotcha {
		t.Fatalf("denied_approval kind = %q", cDeny.Kind)
	}
	if !strings.Contains(cDeny.Body, "git push --force origin main") || !strings.Contains(cDeny.Body, "--force-with-lease") {
		t.Fatalf("denied_approval body = %q", cDeny.Body)
	}
	if !hasEvidenceEventIDs(cDeny.Evidence, "ev-deny-1", "ev-alt-1") {
		t.Fatalf("denied_approval evidence = %+v", cDeny.Evidence)
	}
}

func TestMineCandidatesRedactionHiddenTextSizeLimitsAndApprovalPropagation(t *testing.T) {
	project := asymptoteobserve.LearningProjectV1{ID: "proj_sec", Path: "/repo/sec"}
	secret := "sk-abcdefghijklmnopqrstuvwxyz012345"
	longNoise := strings.Repeat("verbose-output-segment-", 60)

	failEv := baseMineEvent("ev-sec-fail", "2026-12-28T11:00:00Z", "s-sec", "claude_code", "/repo/sec", "command.executed")
	failEv.Command = &asymptoteobserve.CommandInfo{
		Command:  "curl -H \"Authorization: Bearer " + secret + "\" https://api.example.com/\x1b[31m" + longNoise,
		ExitCode: intPtr(1),
		Output:   "Error: token=" + secret + " \u200b " + longNoise,
	}
	passEv := baseMineEvent("ev-sec-pass", "2026-12-28T11:00:10Z", "s-sec", "claude_code", "/repo/sec", "command.executed")
	passEv.Command = &asymptoteobserve.CommandInfo{
		Command:  "curl https://api.example.com/public",
		ExitCode: intPtr(0),
	}

	candidates, counts := MineCandidates(project, []asymptoteobserve.PhaseView{minePhase(failEv), minePhase(passEv)}, MineOptions{})
	if counts.FailThenFix != 1 || len(candidates) != 1 {
		t.Fatalf("got %d candidates, counts=%+v", len(candidates), counts)
	}
	c := candidates[0]
	combined := c.Title + "\n" + c.Body + "\n" + c.Applicability
	if strings.Contains(combined, secret) {
		t.Fatalf("mined candidate leaked secret: %q", combined)
	}
	if strings.Contains(combined, "\x1b") || strings.Contains(combined, "\u200b") {
		t.Fatalf("mined candidate retained hidden terminal characters: %q", combined)
	}
	if len([]rune(c.Body)) > mineBodyLimit {
		t.Fatalf("body length %d exceeds limit %d", len([]rune(c.Body)), mineBodyLimit)
	}
	if len(c.Evidence) != 1 || !c.Evidence[0].Redacted || !c.Evidence[0].Truncated {
		t.Fatalf("expected Redacted=true and Truncated=true on evidence: %+v", c.Evidence)
	}

	// Approving the mined candidate must pass hidden-text review checks and propagate FailureSignature.
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	stored, created, err := store.InsertCandidateIfNew(c)
	if err != nil || !created {
		t.Fatalf("InsertCandidateIfNew: created=%v err=%v", created, err)
	}
	// Re-inserting is idempotent.
	stored2, created2, err := store.InsertCandidateIfNew(c)
	if err != nil || created2 || stored2.ID != stored.ID {
		t.Fatalf("second InsertCandidateIfNew: created=%v id=%q err=%v", created2, stored2.ID, err)
	}

	_, memory, err := ApproveCandidate(store, stored.ID, "verified locally")
	if err != nil {
		t.Fatalf("ApproveCandidate failed on mined candidate: %v", err)
	}
	if memory.FailureSignature != c.FailureSignature {
		t.Fatalf("approved memory FailureSignature = %q, want %q", memory.FailureSignature, c.FailureSignature)
	}

	// Editing the memory preserves FailureSignature across versions.
	edited, err := EditMemory(store, memory.ID, "clarified", ApprovalEdits{Title: "Use public endpoint for health check"})
	if err != nil {
		t.Fatalf("EditMemory: %v", err)
	}
	if edited.FailureSignature != c.FailureSignature {
		t.Fatalf("edited memory FailureSignature = %q, want %q", edited.FailureSignature, c.FailureSignature)
	}
}

func TestMineCandidatesSessionAndSinceFiltersAndCrossSessionGrouping(t *testing.T) {
	project := asymptoteobserve.LearningProjectV1{ID: "proj_multi", Path: "/repo/multi"}

	makePair := func(prefix, tsFail, tsPass, sid, harness string) []asymptoteobserve.PhaseView {
		f := baseMineEvent(prefix+"-f", tsFail, sid, harness, "/repo/multi", "command.executed")
		f.Command = &asymptoteobserve.CommandInfo{Command: "go vet ./...", ExitCode: intPtr(1), Output: "undefined: foo"}
		p := baseMineEvent(prefix+"-p", tsPass, sid, harness, "/repo/multi", "command.executed")
		p.Command = &asymptoteobserve.CommandInfo{Command: "go vet -tags=test ./...", ExitCode: intPtr(0)}
		return []asymptoteobserve.PhaseView{minePhase(f), minePhase(p)}
	}

	var phases []asymptoteobserve.PhaseView
	phases = append(phases, makePair("old", "2026-12-20T10:00:00Z", "2026-12-20T10:00:10Z", "s-old", "claude_code")...)
	phases = append(phases, makePair("new", "2026-12-28T10:00:00Z", "2026-12-28T10:00:10Z", "s-new", "codex_cli")...)

	// Without filters, both sessions collapse into one candidate with 2 evidence traces.
	all, counts := MineCandidates(project, phases, MineOptions{})
	if counts.FailThenFix != 2 || len(all) != 1 || len(all[0].Evidence) != 2 {
		t.Fatalf("cross-session grouping: counts=%+v candidates=%+v", counts, all)
	}
	if !strings.Contains(all[0].Body, "Observed 2 times across 2 sessions.") {
		t.Fatalf("expected recurrence summary in body: %q", all[0].Body)
	}

	// --since filters out the older session.
	since := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	filteredSince, countsSince := MineCandidates(project, phases, MineOptions{Since: since})
	if countsSince.FailThenFix != 1 || len(filteredSince) != 1 || len(filteredSince[0].Evidence) != 1 {
		t.Fatalf("since filter: counts=%+v candidates=%+v", countsSince, filteredSince)
	}
	if filteredSince[0].Evidence[0].TraceID != "session:codex_cli:s-new" {
		t.Fatalf("unexpected trace after --since: %+v", filteredSince[0].Evidence)
	}

	// --session filters to one session ID.
	filteredSess, countsSess := MineCandidates(project, phases, MineOptions{Session: "s-old"})
	if countsSess.FailThenFix != 1 || len(filteredSess) != 1 || filteredSess[0].Evidence[0].TraceID != "session:claude_code:s-old" {
		t.Fatalf("session filter: counts=%+v candidates=%+v", countsSess, filteredSess)
	}

	// Same-ecosystem package manager switch (npm -> pnpm with matching subcommand) pairs as fail_then_fix.
	npmFail := baseMineEvent("pkg-1", "2026-12-28T11:00:00Z", "s-pkg", "claude_code", "/repo/multi", "command.executed")
	npmFail.Command = &asymptoteobserve.CommandInfo{Command: "npm run build", ExitCode: intPtr(1), Output: "build failed"}
	pnpmPass := baseMineEvent("pkg-2", "2026-12-28T11:00:10Z", "s-pkg", "claude_code", "/repo/multi", "command.executed")
	pnpmPass.Command = &asymptoteobserve.CommandInfo{Command: "pnpm run build", ExitCode: intPtr(0)}
	pkgCands, pkgCounts := MineCandidates(project, []asymptoteobserve.PhaseView{minePhase(npmFail), minePhase(pnpmPass)}, MineOptions{})
	if pkgCounts.FailThenFix != 1 || len(pkgCands) != 1 || pkgCands[0].FailureSignature != "npm:run:build:build_error" {
		t.Fatalf("same-ecosystem pair: counts=%+v cands=%+v", pkgCounts, pkgCands)
	}
}

func hasEvidenceEventIDs(evidence []asymptoteobserve.LearningEvidenceV1, wantIDs ...string) bool {
	got := map[string]bool{}
	for _, ev := range evidence {
		for _, id := range ev.EventIDs {
			got[id] = true
		}
	}
	for _, id := range wantIDs {
		if !got[id] {
			return false
		}
	}
	return true
}

func mapKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
