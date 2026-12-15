package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClaudeSyncPreservesReportedShellExitStatus(t *testing.T) {
	for _, tc := range []struct {
		name, result, metadata string
		want                   *int
	}{
		{"timed out", `"is_error":true,"content":"Exit code 124"`, `"toolUseResult":"Error: Exit code 124"`, new(124)},
		{"failed with output", `"is_error":true,"content":"Exit code 2\n\ninvalid option"`, `"toolUseResult":"Error: Exit code 2\n\ninvalid option"`, new(2)},
		{"completed with misleading stdout", `"is_error":false,"content":"Exit code 124"`, `"toolUseResult":{"stdout":"Exit code 124","stderr":"","interrupted":false}`, new(0)},
		{"interrupted", `"is_error":false,"content":"partial output"`, `"toolUseResult":{"stdout":"partial output","stderr":"","interrupted":true}`, nil},
		{"missing completion flag", `"content":"output"`, `"toolUseResult":{"stdout":"output","stderr":"","interrupted":false}`, nil},
		{"only tool error", `"is_error":true,"content":"Permission denied"`, `"toolUseResult":"Error: Permission denied"`, nil},
		{"unconfirmed exit header", `"is_error":true,"content":"Exit code 124"`, `"toolUseResult":"Error: command interrupted"`, nil},
		{"not an exit header", `"is_error":true,"content":"Exit code 124 was expected"`, `"toolUseResult":"Error: Exit code 124 was expected"`, nil},
		{"out of range", `"is_error":true,"content":"Exit code 256"`, `"toolUseResult":"Error: Exit code 256"`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			projects := filepath.Join(root, "projects")
			transcript := filepath.Join(projects, "-tmp-repo", "session.jsonl")
			if err := os.MkdirAll(filepath.Dir(transcript), 0o700); err != nil {
				t.Fatal(err)
			}
			const call = `{"type":"assistant","uuid":"call","timestamp":"2026-12-01T10:00:00Z","cwd":"/tmp/repo","sessionId":"session","message":{"id":"msg_01","role":"assistant","content":[{"type":"tool_use","id":"toolu_bash","name":"Bash","input":{"command":"make test"}}]}}`
			result := fmt.Sprintf(`{"type":"user","uuid":"result","parentUuid":"call","timestamp":"2026-12-01T10:00:01Z","cwd":"/tmp/repo","sessionId":"session","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_bash",%s}]},%s}`, tc.result, tc.metadata)
			if err := os.WriteFile(transcript, []byte(call+"\n"+result+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			out, err := runBeaconCLI(t, "endpoint", "claude", "sync", "--projects-dir", projects, "--state", filepath.Join(root, "cursor.json"), "--print")
			if err != nil {
				t.Fatalf("claude sync: %v\n%s", err, out)
			}
			dec := json.NewDecoder(strings.NewReader(out))
			for {
				var ev struct {
					Command *struct {
						Text string `json:"command"`
						Exit *int   `json:"exit_code"`
					} `json:"command"`
				}
				if err := dec.Decode(&ev); err == io.EOF {
					t.Fatal("claude sync did not emit the command result")
				} else if err != nil {
					t.Fatal(err)
				}
				if ev.Command == nil || ev.Command.Text != "make test" {
					continue
				}
				got := ev.Command.Exit
				switch {
				case tc.want == nil && got != nil:
					t.Fatalf("exit code = %d, want unknown", *got)
				case tc.want != nil && got == nil:
					t.Fatalf("exit code unknown, want %d", *tc.want)
				case tc.want != nil && *got != *tc.want:
					t.Fatalf("exit code = %d, want %d", *got, *tc.want)
				}
				return
			}
		})
	}
}
