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

func TestMineCandidatesPreservesDistinctLessonsUnderSameSignature(t *testing.T) {
	project := asymptoteobserve.LearningProjectV1{ID: "proj_distinct", Path: "/repo/distinct"}

	// Two distinct user corrections after `git push` share `git:push:user_correction`, but must
	// remain two distinct candidates rather than collapsing into the first prompt only.
	push1 := baseMineEvent("d-1", "2026-12-28T10:00:00Z", "s-1", "claude_code", "/repo/distinct", "command.executed")
	push1.Command = &asymptoteobserve.CommandInfo{Command: "git push --force origin feat", ExitCode: intPtr(0)}
	corr1 := baseMineEvent("d-2", "2026-12-28T10:00:05Z", "s-1", "claude_code", "/repo/distinct", "prompt.submitted")
	corr1.Prompt = &asymptoteobserve.PromptInfo{Text: "No, use --force-with-lease instead."}

	push2 := baseMineEvent("d-3", "2026-12-28T10:10:00Z", "s-2", "codex_cli", "/repo/distinct", "command.executed")
	push2.Command = &asymptoteobserve.CommandInfo{Command: "git push origin main", ExitCode: intPtr(0)}
	corr2 := baseMineEvent("d-4", "2026-12-28T10:10:05Z", "s-2", "codex_cli", "/repo/distinct", "prompt.submitted")
	corr2.Prompt = &asymptoteobserve.PromptInfo{Text: "Don't push directly to main, open a PR."}

	cands, counts := MineCandidates(project, []asymptoteobserve.PhaseView{
		minePhase(push1), minePhase(corr1), minePhase(push2), minePhase(corr2),
	}, MineOptions{})
	if counts.UserCorrection != 2 || len(cands) != 2 {
		t.Fatalf("expected 2 distinct correction candidates under git:push:user_correction, got counts=%+v cands=%+v", counts, cands)
	}
	if cands[0].ID == cands[1].ID {
		t.Fatalf("distinct lessons collided on ID %q", cands[0].ID)
	}
	if cands[0].FailureSignature != "git:push:user_correction" || cands[1].FailureSignature != "git:push:user_correction" {
		t.Fatalf("expected shared coarse signature, got %q and %q", cands[0].FailureSignature, cands[1].FailureSignature)
	}

	// Store insertion preserves both distinct lessons, while re-running stays idempotent.
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	for _, c := range cands {
		if _, created, err := store.InsertCandidateIfNew(c); err != nil || !created {
			t.Fatalf("first insert %s: created=%v err=%v", c.ID, created, err)
		}
	}
	for _, c := range cands {
		if _, created, err := store.InsertCandidateIfNew(c); err != nil || created {
			t.Fatalf("second insert %s should be idempotent: created=%v err=%v", c.ID, created, err)
		}
	}
}

func TestMineCandidatesDoesNotPairUnrelatedSubcommands(t *testing.T) {
	project := asymptoteobserve.LearningProjectV1{ID: "proj_sub", Path: "/repo/sub"}

	cases := []struct {
		name    string
		failCmd string
		passCmd string
	}{
		{name: "git push vs git status", failCmd: "git push origin main", passCmd: "git status"},
		{name: "go test vs go vet", failCmd: "go test ./...", passCmd: "go vet ./..."},
		{name: "docker build vs docker ps", failCmd: "docker build .", passCmd: "docker ps"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := baseMineEvent("f-1", "2026-12-28T10:00:00Z", "s-sub", "claude_code", "/repo/sub", "command.executed")
			f.Command = &asymptoteobserve.CommandInfo{Command: tc.failCmd, ExitCode: intPtr(1)}
			p := baseMineEvent("p-1", "2026-12-28T10:00:05Z", "s-sub", "claude_code", "/repo/sub", "command.executed")
			p.Command = &asymptoteobserve.CommandInfo{Command: tc.passCmd, ExitCode: intPtr(0)}

			cands, counts := MineCandidates(project, []asymptoteobserve.PhaseView{minePhase(f), minePhase(p)}, MineOptions{})
			if counts.FailThenFix != 0 || len(cands) != 0 {
				t.Fatalf("unrelated subcommands %q -> %q must not pair; got counts=%+v cands=%+v", tc.failCmd, tc.passCmd, counts, cands)
			}
		})
	}
}

func TestMineCandidatesSkipsTwoPhaseBlindRetry(t *testing.T) {
	project := asymptoteobserve.LearningProjectV1{ID: "proj_retry", Path: "/repo/retry"}

	// Realistic two-phase log: failing command.executed (call-1), followed by retry's pre-tool
	// tool.invoked (call-2), followed by retry's command.executed exit 0 (call-2).
	failDone := baseMineEvent("r-1", "2026-12-28T10:00:00Z", "s-retry", "claude_code", "/repo/retry", "command.executed")
	failDone.Action = &asymptoteobserve.ActionInfo{ID: "call-1"}
	failDone.Command = &asymptoteobserve.CommandInfo{Command: "curl https://example.com/health", ExitCode: intPtr(7)}

	retryInv := baseMineEvent("r-2", "2026-12-28T10:00:03Z", "s-retry", "claude_code", "/repo/retry", "tool.invoked")
	retryInv.Action = &asymptoteobserve.ActionInfo{ID: "call-2"}
	retryInv.Command = &asymptoteobserve.CommandInfo{Command: "curl https://example.com/health"}

	retryDone := baseMineEvent("r-3", "2026-12-28T10:00:05Z", "s-retry", "claude_code", "/repo/retry", "command.executed")
	retryDone.Action = &asymptoteobserve.ActionInfo{ID: "call-2"}
	retryDone.Command = &asymptoteobserve.CommandInfo{Command: "curl https://example.com/health", ExitCode: intPtr(0)}

	p1 := minePhase(failDone)
	p1.CallKey = "call-1"
	p2 := minePhase(retryInv)
	p2.CallKey = "call-2"
	p3 := minePhase(retryDone)
	p3.CallKey = "call-2"

	cands, counts := MineCandidates(project, []asymptoteobserve.PhaseView{p1, p2, p3}, MineOptions{})
	if counts.FailThenFix != 0 || len(cands) != 0 {
		t.Fatalf("two-phase blind retry should be skipped, got counts=%+v cands=%+v", counts, cands)
	}

	// If an intervening substantive action occurs (e.g. editing a config file), re-running the
	// same command with two phases IS a genuine fail_then_fix.
	edit := baseMineEvent("r-edit", "2026-12-28T10:00:02Z", "s-retry", "claude_code", "/repo/retry", "file.modified")
	edit.File = &asymptoteobserve.FileInfo{Path: "config.yaml", Operation: "modify"}
	candsWithFix, countsWithFix := MineCandidates(project, []asymptoteobserve.PhaseView{p1, minePhase(edit), p2, p3}, MineOptions{})
	if countsWithFix.FailThenFix != 1 || len(candsWithFix) != 1 || !strings.Contains(candsWithFix[0].Body, "config.yaml") {
		t.Fatalf("retry after file edit should mine fail_then_fix: counts=%+v cands=%+v", countsWithFix, candsWithFix)
	}
}

func TestMineCandidatesRedactsSecretSplitByHiddenCharacters(t *testing.T) {
	project := asymptoteobserve.LearningProjectV1{ID: "proj_split", Path: "/repo/split"}
	plainSecret := "sk-abcdefghijklmnopqrstuvwxyz012345"
	// Insert zero-width space and bidi override inside the secret so naive RedactString-first
	// misses it and subsequent stripHiddenText would reassemble the intact credential.
	splitSecret := "sk-abcde\u200bfghij\u202eklmnopqrstuvwxyz012345"

	failEv := baseMineEvent("sp-1", "2026-12-28T12:00:00Z", "s-split", "claude_code", "/repo/split", "command.executed")
	failEv.Command = &asymptoteobserve.CommandInfo{
		Command:  "curl -H \"Authorization: Bearer " + splitSecret + "\" https://api.example.com/v1",
		ExitCode: intPtr(1),
		Output:   "Error: rejected token " + splitSecret,
	}
	passEv := baseMineEvent("sp-2", "2026-12-28T12:00:05Z", "s-split", "claude_code", "/repo/split", "command.executed")
	passEv.Command = &asymptoteobserve.CommandInfo{
		Command:  "curl https://api.example.com/health",
		ExitCode: intPtr(0),
	}

	cands, counts := MineCandidates(project, []asymptoteobserve.PhaseView{minePhase(failEv), minePhase(passEv)}, MineOptions{})
	if counts.FailThenFix != 1 || len(cands) != 1 {
		t.Fatalf("got counts=%+v cands=%+v", counts, cands)
	}
	combined := cands[0].Title + "\n" + cands[0].Body + "\n" + cands[0].Applicability
	if strings.Contains(combined, plainSecret) || strings.Contains(combined, "abcdefghijklmnopqrstuvwxyz") {
		t.Fatalf("hidden-char-split secret reassembled in mined candidate: %q", combined)
	}
	if !strings.Contains(combined, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] marker in candidate text: %q", combined)
	}
}

func TestMineCandidatesIgnoresBenignExitOneCommands(t *testing.T) {
	project := asymptoteobserve.LearningProjectV1{ID: "proj_benign", Path: "/repo/benign"}

	cases := []struct {
		name    string
		first   string
		second  string
		exitOne int
	}{
		{name: "grep no match then match", first: `grep -rn "oldName" src/`, second: `grep -rn "newName" src/`, exitOne: 1},
		{name: "rg no match then match", first: `rg "oldName" src/`, second: `rg "newName" src/`, exitOne: 1},
		{name: "diff differs then equal", first: `diff a.txt b.txt`, second: `diff a.txt c.txt`, exitOne: 1},
		{name: "test -f false then true", first: `test -f missing.txt`, second: `test -f present.txt`, exitOne: 1},
		{name: "which missing then found", first: `which nonexistent-tool`, second: `which go`, exitOne: 1},
		{name: "git diff --quiet dirty then clean", first: `git diff --quiet`, second: `git diff --quiet`, exitOne: 1},
		{name: "git diff --exit-code dirty then clean", first: `git diff --exit-code HEAD`, second: `git diff --exit-code HEAD`, exitOne: 1},
		{name: "piped grep no match", first: `git log -n 5 | grep missing`, second: `git log -n 5 | grep feat`, exitOne: 1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := baseMineEvent("b-1", "2026-12-28T10:00:00Z", "s-b", "claude_code", "/repo/benign", "command.executed")
			f.Command = &asymptoteobserve.CommandInfo{Command: tc.first, ExitCode: intPtr(tc.exitOne)}
			if sig, ok := FailureSignatureForEvent(f); ok {
				t.Fatalf("benign exit 1 for %q produced failure signature %q", tc.first, sig.String())
			}
			p := baseMineEvent("b-2", "2026-12-28T10:00:05Z", "s-b", "claude_code", "/repo/benign", "command.executed")
			p.Command = &asymptoteobserve.CommandInfo{Command: tc.second, ExitCode: intPtr(0)}
			cands, counts := MineCandidates(project, []asymptoteobserve.PhaseView{minePhase(f), minePhase(p)}, MineOptions{})
			if counts.Total() != 0 || len(cands) != 0 {
				t.Fatalf("benign exit 1 %q -> %q must not produce candidates: counts=%+v cands=%+v", tc.first, tc.second, counts, cands)
			}
		})
	}

	// Genuine grep error (exit 2, e.g. bad flag or missing file) still counts as a failure.
	badGrep := baseMineEvent("b-err-1", "2026-12-28T10:05:00Z", "s-b2", "claude_code", "/repo/benign", "command.executed")
	badGrep.Command = &asymptoteobserve.CommandInfo{Command: `grep --bad-flag foo src/`, ExitCode: intPtr(2), Output: "grep: unknown option --bad-flag"}
	goodGrep := baseMineEvent("b-err-2", "2026-12-28T10:05:05Z", "s-b2", "claude_code", "/repo/benign", "command.executed")
	goodGrep.Command = &asymptoteobserve.CommandInfo{Command: `grep -rn foo src/`, ExitCode: intPtr(0)}
	cands, counts := MineCandidates(project, []asymptoteobserve.PhaseView{minePhase(badGrep), minePhase(goodGrep)}, MineOptions{})
	if counts.FailThenFix != 1 || len(cands) != 1 || cands[0].FailureSignature != "grep:invalid_flag" {
		t.Fatalf("exit-2 grep error should still mine: counts=%+v cands=%+v", counts, cands)
	}
}

func TestMineCandidatesDoesNotTreatTeeOrRedirectsAsEdits(t *testing.T) {
	project := asymptoteobserve.LearningProjectV1{ID: "proj_tee", Path: "/repo/tee"}

	t.Run("repeated tee'd failing test then plain pass without edits is not red-to-green", func(t *testing.T) {
		f1 := baseMineEvent("t-1", "2026-12-28T10:00:00Z", "s-t1", "claude_code", "/repo/tee", "command.executed")
		f1.Command = &asymptoteobserve.CommandInfo{Command: "go test ./... | tee test.log", ExitCode: intPtr(1), Output: "--- FAIL: TestFlaky"}
		f2 := baseMineEvent("t-2", "2026-12-28T10:00:05Z", "s-t1", "claude_code", "/repo/tee", "command.executed")
		f2.Command = &asymptoteobserve.CommandInfo{Command: "go test ./... | tee test.log", ExitCode: intPtr(1), Output: "--- FAIL: TestFlaky"}
		p := baseMineEvent("t-3", "2026-12-28T10:00:10Z", "s-t1", "claude_code", "/repo/tee", "command.executed")
		p.Command = &asymptoteobserve.CommandInfo{Command: "go test ./...", ExitCode: intPtr(0)}

		cands, counts := MineCandidates(project, []asymptoteobserve.PhaseView{minePhase(f1), minePhase(f2), minePhase(p)}, MineOptions{})
		if counts.TestsRedToGreen != 0 {
			t.Fatalf("tee'd test log must not trigger tests_red_to_green: counts=%+v cands=%+v", counts, cands)
		}
		for _, c := range cands {
			if strings.Contains(c.Body, "Edited files between runs: test.log") || strings.Contains(c.Title, "test.log") {
				t.Fatalf("tee output file leaked as edited file: %+v", c)
			}
		}
	})

	t.Run("tee'd passing test after real file edit still mines tests_red_to_green", func(t *testing.T) {
		f := baseMineEvent("t-10", "2026-12-28T10:10:00Z", "s-t2", "claude_code", "/repo/tee", "command.executed")
		f.Command = &asymptoteobserve.CommandInfo{Command: "go test ./... | tee test.log", ExitCode: intPtr(1), Output: "--- FAIL: TestReal"}
		edit := baseMineEvent("t-11", "2026-12-28T10:10:05Z", "s-t2", "claude_code", "/repo/tee", "file.modified")
		edit.File = &asymptoteobserve.FileInfo{Path: "engine.go", Operation: "modify"}
		p := baseMineEvent("t-12", "2026-12-28T10:10:10Z", "s-t2", "claude_code", "/repo/tee", "command.executed")
		p.Command = &asymptoteobserve.CommandInfo{Command: "go test ./... | tee test.log", ExitCode: intPtr(0)}

		cands, counts := MineCandidates(project, []asymptoteobserve.PhaseView{minePhase(f), minePhase(edit), minePhase(p)}, MineOptions{})
		if counts.TestsRedToGreen != 1 || len(cands) != 1 {
			t.Fatalf("tee'd green test after real edit should mine tests_red_to_green: counts=%+v cands=%+v", counts, cands)
		}
		if !strings.Contains(cands[0].Body, "engine.go") || strings.Contains(cands[0].Body, "Edited files between runs: test.log") {
			t.Fatalf("unexpected edited files in body: %q", cands[0].Body)
		}
	})

	t.Run("fail_then_fix does not list passing command's redirect target as an edited file", func(t *testing.T) {
		f := baseMineEvent("t-20", "2026-12-28T10:20:00Z", "s-t3", "claude_code", "/repo/tee", "command.executed")
		f.Command = &asymptoteobserve.CommandInfo{Command: "go build ./cmd/app", ExitCode: intPtr(1), Output: "build failed"}
		p := baseMineEvent("t-21", "2026-12-28T10:20:05Z", "s-t3", "claude_code", "/repo/tee", "command.executed")
		p.Command = &asymptoteobserve.CommandInfo{Command: "go build -tags=dev ./cmd/app > build.log", ExitCode: intPtr(0)}

		cands, counts := MineCandidates(project, []asymptoteobserve.PhaseView{minePhase(f), minePhase(p)}, MineOptions{})
		if counts.FailThenFix != 1 || len(cands) != 1 {
			t.Fatalf("counts=%+v cands=%+v", counts, cands)
		}
		if strings.Contains(cands[0].Body, "Edited files between runs") {
			t.Fatalf("passing command redirect leaked into edited files: %q", cands[0].Body)
		}
	})
}

func TestMineCandidatesBlindRetryConsumesFailureSoLaterPassDoesNotPair(t *testing.T) {
	project := asymptoteobserve.LearningProjectV1{ID: "proj_flaky", Path: "/repo/flaky"}

	// Flaky failure -> immediate blind retry passes -> another unrelated pass of the same command
	// a few steps later must NOT retroactively pair with the already-resolved flaky failure.
	fail1 := baseMineEvent("fl-1", "2026-12-28T10:00:00Z", "s-flaky", "claude_code", "/repo/flaky", "command.executed")
	fail1.Action = &asymptoteobserve.ActionInfo{ID: "c-1"}
	fail1.Command = &asymptoteobserve.CommandInfo{Command: "npm test", ExitCode: intPtr(1), Output: "test failed"}

	retryInv := baseMineEvent("fl-2", "2026-12-28T10:00:03Z", "s-flaky", "claude_code", "/repo/flaky", "tool.invoked")
	retryInv.Action = &asymptoteobserve.ActionInfo{ID: "c-2"}
	retryInv.Command = &asymptoteobserve.CommandInfo{Command: "npm test"}

	retryPass := baseMineEvent("fl-3", "2026-12-28T10:00:06Z", "s-flaky", "claude_code", "/repo/flaky", "command.executed")
	retryPass.Action = &asymptoteobserve.ActionInfo{ID: "c-2"}
	retryPass.Command = &asymptoteobserve.CommandInfo{Command: "npm test", ExitCode: intPtr(0)}

	laterPass := baseMineEvent("fl-4", "2026-12-28T10:00:20Z", "s-flaky", "claude_code", "/repo/flaky", "command.executed")
	laterPass.Action = &asymptoteobserve.ActionInfo{ID: "c-3"}
	laterPass.Command = &asymptoteobserve.CommandInfo{Command: "npm test -- --watch=false", ExitCode: intPtr(0)}

	p1, p2, p3, p4 := minePhase(fail1), minePhase(retryInv), minePhase(retryPass), minePhase(laterPass)
	p1.CallKey, p2.CallKey, p3.CallKey, p4.CallKey = "c-1", "c-2", "c-2", "c-3"

	cands, counts := MineCandidates(project, []asymptoteobserve.PhaseView{p1, p2, p3, p4}, MineOptions{})
	if counts.Total() != 0 || len(cands) != 0 {
		t.Fatalf("blind retry should consume failure and prevent pairing with later pass: counts=%+v cands=%+v", counts, cands)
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
