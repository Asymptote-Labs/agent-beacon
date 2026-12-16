package cmd

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestClaudeSessionStartUsesOnlyAnOptedInFreshBrief(t *testing.T) {
	const brief = "[beacon] Last session here: Codex CLI (2026-12-15 10:03 UTC)\nAsked: \"Fix the rotation tests\"\n"
	for _, tc := range []struct {
		name, platform, marker                   string
		enabled, missing, stale, oversized, want bool
	}{
		{name: "enabled", enabled: true, want: true},
		{name: "disabled by default"},
		{name: "clone cannot opt in", marker: ".beacon-context"},
		{name: "marker vetoes consent", enabled: true, marker: ".beacon-context-off"},
		{name: "missing cache", enabled: true, missing: true},
		{name: "stale cache", enabled: true, stale: true},
		{name: "oversized cache", enabled: true, oversized: true},
		{name: "Codex never receives the brief", enabled: true, platform: "codex"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			settings, repo := t.TempDir(), t.TempDir()
			var err error
			repo, err = filepath.EvalSymlinks(repo)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(filepath.Join(repo, ".git"), 0o700); err != nil {
				t.Fatal(err)
			}
			old := sessionBriefDirectory
			sessionBriefDirectory = func() string { return settings }
			t.Cleanup(func() { sessionBriefDirectory = old })
			write := func(path, data string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.enabled {
				key, err := json.Marshal(repo)
				if err != nil {
					t.Fatal(err)
				}
				write(filepath.Join(settings, "context.json"), fmt.Sprintf(`{"projects":{%s:true}}`, key))
			}
			if tc.marker != "" {
				write(filepath.Join(repo, tc.marker), `{"enabled":true}`)
			}
			if !tc.missing {
				folder := filepath.Join(settings, "context")
				if err := os.Mkdir(folder, 0o700); err != nil {
					t.Fatal(err)
				}
				cache := filepath.Join(folder, fmt.Sprintf("%x.md", sha256.Sum256([]byte(repo))))
				data := brief
				if tc.oversized {
					data += strings.Repeat("x", 1200)
				}
				write(cache, data)
				if tc.stale {
					old := time.Now().Add(-48 * time.Hour)
					if err := os.Chtimes(cache, old, old); err != nil {
						t.Fatal(err)
					}
				}
			}
			platform, run := "claude", runSessionStart
			if tc.platform == "codex" {
				platform, run = "codex", runCodexSessionContext
			}
			reply, log := startSession(t, platform, run, "startup", repo)
			if !tc.want && len(reply) != 0 {
				t.Fatalf("want no context, got %v", reply)
			}
			if tc.want {
				output, _ := reply["hookSpecificOutput"].(map[string]interface{})
				if output["hookEventName"] != "SessionStart" || output["additionalContext"] != brief {
					t.Fatalf("want cached brief, got %v", reply)
				}
			}
			if n := len(endpointEvents(t, log)); n != 1 {
				t.Fatalf("want one captured event, got %d", n)
			}
		})
	}
}
