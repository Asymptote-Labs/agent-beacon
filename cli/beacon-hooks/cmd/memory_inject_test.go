package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/memoryinject"
)

// fakeMemoryCLIEnv makes this test binary stand in for the beacon CLI the hook runs; see TestMain.
const fakeMemoryCLIEnv = "BEACON_TEST_FAKE_MEMORY_CLI"

func fakeMemoryCLI(mode string, args []string) int {
	switch mode {
	case "block":
		fmt.Printf("%sblock for %q\n", memoryinject.BlockHeader, args)
	case "help":
		// What a beacon without `memory inject render` prints: cobra's help for `beacon memory`.
		fmt.Print("Review and recall project memory\n\nUsage:\n  beacon memory [command]\n")
	case "empty":
	case "hang":
		time.Sleep(2 * time.Minute)
	case "fail":
		fmt.Print("partial")
		return 1
	case "oversized":
		fmt.Print(strings.Repeat("x", memoryinject.MaxBlockBytes+1))
	}
	return 0
}

// enableMemoryInject turns injection on with this test binary as the CLI, behaving as mode says.
func enableMemoryInject(t *testing.T, mode string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), memoryinject.FileName)
	if err := memoryinject.Save(path, memoryinject.Settings{CLI: self, AllProjects: true}); err != nil {
		t.Fatal(err)
	}
	previous := memoryInjectSettingsPath
	memoryInjectSettingsPath = func() string { return path }
	// A test binary is slower to start and stop than beacon (the race detector alone adds a second),
	// so only the test of the limit keeps it short.
	previousTimeout := memoryInjectTimeout
	memoryInjectTimeout = time.Minute
	if mode == "hang" {
		memoryInjectTimeout = 200 * time.Millisecond
	}
	t.Cleanup(func() { memoryInjectSettingsPath, memoryInjectTimeout = previous, previousTimeout })
	t.Setenv(fakeMemoryCLIEnv, mode)
}

func startSession(t *testing.T, platform string, run func(*cobra.Command, []string), source, cwd string) (reply map[string]interface{}, logPath string) {
	t.Helper()
	setupHookConfigDirs(t)
	logPath = filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	original := platformFlag
	platformFlag = platform
	t.Cleanup(func() { platformFlag = original })
	return runHookWithInput(t, run, map[string]interface{}{
		"hook_event_name": "SessionStart", "session_id": "s1", "source": source, "cwd": cwd,
	}), logPath
}

func TestSessionStartAddsProjectMemory(t *testing.T) {
	for _, tc := range []struct {
		platform string
		run      func(*cobra.Command, []string)
	}{{"claude", runSessionStart}, {"codex", runCodexSessionContext}} {
		for _, source := range []string{"startup", "clear", "compact"} {
			t.Run(tc.platform+"/"+source, func(t *testing.T) {
				enableMemoryInject(t, "block")
				cwd := t.TempDir()
				reply, logPath := startSession(t, tc.platform, tc.run, source, cwd)
				want := map[string]interface{}{"hookSpecificOutput": map[string]interface{}{
					"hookEventName":     "SessionStart",
					"additionalContext": fmt.Sprintf("%sblock for %q\n", memoryinject.BlockHeader, []string{"memory", "inject", "render", "--", cwd}),
				}}
				if !reflect.DeepEqual(reply, want) {
					t.Fatalf("reply = %#v, want %#v", reply, want)
				}
				if n := len(endpointEvents(t, logPath)); n != 1 {
					t.Fatalf("recorded %d events, want the session start", n)
				}
			})
		}
	}
}

func TestSessionStartAddsNothing(t *testing.T) {
	cwd := t.TempDir()
	t.Run("off by default", func(t *testing.T) {
		if reply, _ := startSession(t, "claude", runSessionStart, "startup", cwd); len(reply) != 0 {
			t.Fatalf("reply = %#v", reply)
		}
	})
	for _, tc := range []struct{ name, platform, source, cwd string }{
		{"resumed session already has it", "claude", "resume", cwd},
		{"forked session already has it", "codex", "fork", cwd},
		{"runtime nobody opted in", "factory", "startup", cwd},
		{"no working directory", "claude", "startup", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			enableMemoryInject(t, "block")
			run := runSessionStart
			if tc.platform == "codex" {
				run = runCodexSessionContext
			}
			if reply, _ := startSession(t, tc.platform, run, tc.source, tc.cwd); len(reply) != 0 {
				t.Fatalf("reply = %#v", reply)
			}
		})
	}
	t.Run("Grok running the Claude Code hook", func(t *testing.T) {
		enableMemoryInject(t, "block")
		t.Setenv("GROK_HOOK_EVENT", "session_start")
		setupHookConfigDirs(t)
		t.Setenv("BEACON_ENDPOINT_LOG", filepath.Join(t.TempDir(), "runtime.jsonl"))
		original := platformFlag
		platformFlag = "claude"
		t.Cleanup(func() { platformFlag = original })
		// Grok's payload names the event as GROK_HOOK_EVENT does (runsUnderGrok).
		payload := grokPayload("SessionStart", "s1", map[string]interface{}{"source": "startup", "cwd": cwd})
		if reply := runHookWithInput(t, runSessionStart, payload); len(reply) != 0 {
			t.Fatalf("reply = %#v", reply)
		}
	})
}

// Whatever goes wrong with the CLI, the session starts, its event is recorded and nothing is added.
func TestSessionStartSurvivesAFailingCLI(t *testing.T) {
	for _, mode := range []string{"empty", "fail", "oversized", "hang", "help"} {
		t.Run(mode, func(t *testing.T) {
			enableMemoryInject(t, mode)
			start := time.Now()
			reply, logPath := startSession(t, "claude", runSessionStart, "startup", t.TempDir())
			if took := time.Since(start); took > 30*time.Second {
				t.Fatalf("session start waited %s", took)
			}
			if len(reply) != 0 {
				t.Fatalf("reply = %#v", reply)
			}
			if n := len(endpointEvents(t, logPath)); n != 1 {
				t.Fatalf("recorded %d events, want the session start", n)
			}
		})
	}
}
