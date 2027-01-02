package gitlink

import (
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/shellcmd"
)

func TestCommandOutcomeAttributionUsesConservativeShellRules(t *testing.T) {
	exit0, exit1 := 0, 1
	tests := []struct {
		name   string
		line   string
		offset int
		exit   *int
		judged string
		want   bool
	}{
		{name: "sole success", line: "go test ./...", offset: 0, exit: &exit0, want: true},
		{name: "sole tool failed with exit", line: "go test ./...", offset: 0, exit: &exit1, want: true},
		{name: "sole tool failed without exit", line: "go test ./...", offset: 0, want: false},
		{name: "all and success proves every command", line: "cd pkg && go test ./...", offset: 10, exit: &exit0, want: true},
		{name: "all and failure is ambiguous", line: "cd pkg && go test ./...", offset: 10, exit: &exit1, want: false},
		{name: "semicolon list", line: "cd pkg; go test ./...", offset: 8, exit: &exit0, want: false},
		{name: "or chain", line: "go test ./... || true", offset: 0, exit: &exit0, want: false},
		{name: "pipeline", line: "go test ./... | tee log", offset: 0, exit: &exit0, want: false},
		{name: "background", line: "go test ./... &", offset: 0, exit: &exit0, want: false},
		{name: "negated", line: "! go test ./...", offset: 2, exit: &exit0, want: false},
		{name: "different offset", line: "go test ./...", offset: 2, exit: &exit0, want: false},
		{name: "literal codex shell wrapper", line: "bash -lc 'go test ./...'", offset: 0, exit: &exit0, judged: "go test ./...", want: true},
		{name: "invalid shell", line: "go test '", offset: 0, exit: &exit0, want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			judged, offset, all := CommandOutcomeAttribution(tc.line, tc.exit)
			got := all || offset >= 0 && offset == tc.offset
			if got != tc.want {
				t.Fatalf("CommandOutcomeAttribution(%q) = (%q, %d, %v), want attributable %v at offset %d", tc.line, judged, offset, all, tc.want, tc.offset)
			}
			wantJudged := tc.judged
			if wantJudged == "" {
				wantJudged = tc.line
			}
			if judged != wantJudged {
				t.Fatalf("CommandOutcomeAttribution(%q) judged %q, want %q", tc.line, judged, wantJudged)
			}
		})
	}
}

func TestIsParsedTestCommandDoesNotRejudgeNestedWrapper(t *testing.T) {
	line := shellcmd.Read(`bash -lc 'go test ./...'`)
	if len(line.Commands) == 0 {
		t.Fatal("nested wrapper produced no parsed commands")
	}
	for _, command := range line.Commands {
		if command.Nested || command.InScript {
			continue
		}
		if IsParsedTestCommand(command, nil) {
			t.Fatalf("top-level nested wrapper command %q classified as a test", command.Name())
		}
	}
}

func TestIsParsedTestCommandMatchesWindowsPathFromParsedCommand(t *testing.T) {
	line := shellcmd.Read(`pytest C:\other\tests`)
	if len(line.Commands) != 1 {
		t.Fatalf("Windows command count = %d, want 1", len(line.Commands))
	}
	if !IsParsedTestCommand(line.Commands[0], nil) {
		t.Fatal("pytest with an unquoted Windows path was not classified as a test")
	}
}
