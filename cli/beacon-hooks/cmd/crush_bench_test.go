package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// benchLogSeedLines is the size of the runtime log every iteration starts from. The shared logger
// reads the log's tail to drop duplicates, so a log that grows across b.N makes later iterations
// slower and the result depend on b.N. Each iteration starts from the same seeded log instead.
const benchLogSeedLines = 500

func benchLogSeed(b *testing.B) []byte {
	b.Helper()
	var sb strings.Builder
	for i := 0; i < benchLogSeedLines; i++ {
		line, err := json.Marshal(map[string]interface{}{
			"vendor": "beacon", "product": "endpoint", "schema_version": "1",
			"event":   map[string]interface{}{"action": "command.executed", "id": fmt.Sprintf("seed-%d", i)},
			"session": map[string]interface{}{"id": "seed-session"},
			"command": map[string]interface{}{"command": fmt.Sprintf("echo seed %d", i), "output": strings.Repeat("x", 200)},
		})
		if err != nil {
			b.Fatal(err)
		}
		sb.Write(line)
		sb.WriteByte('\n')
	}
	return []byte(sb.String())
}

// resetBenchLog puts the seeded log back, outside the timed region.
func resetBenchLog(b *testing.B, path string, seed []byte) {
	b.StopTimer()
	if err := os.WriteFile(path, seed, 0o600); err != nil {
		b.Fatal(err)
	}
	b.StartTimer()
}

// BenchmarkCrushEvent times one crush-event run in process (stdin decode, mapping, one or two
// JSONL appends to a temp log), the work Crush waits on per hook. Process start is not included.
// BenchmarkJuniePreToolBaseline runs the closest existing adapter the same way, as the baseline.

func benchmarkCrush(b *testing.B, payload map[string]interface{}) {
	setupHookConfigDirs(b)
	origPlatform := platformFlag
	b.Cleanup(func() { platformFlag = origPlatform })
	logPath := filepath.Join(b.TempDir(), "runtime.jsonl")
	seed := benchLogSeed(b)
	b.Setenv("BEACON_ENDPOINT_LOG", logPath)
	b.Setenv("BEACON_ENDPOINT_MODE", "1")
	b.Setenv("BEACON_DISABLE_GIT_METADATA", "1")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		resetBenchLog(b, logPath, seed)
		payload["tool_use_id"] = fmt.Sprintf("call_%d", i)
		stdin, err := json.Marshal(payload)
		if err != nil {
			b.Fatal(err)
		}
		platformFlag = crushPlatform
		runHookWithRawInput(b, runCrushEvent, stdin)
	}
}

func crushBenchPayload(event string, extra map[string]interface{}) map[string]interface{} {
	payload := map[string]interface{}{"event": event, "hook_event_name": event, "session_id": "bench-session", "cwd": "/repo"}
	for k, v := range extra {
		payload[k] = v
	}
	return payload
}

func BenchmarkCrushEvent(b *testing.B) {
	b.Run("PreToolUse_bash", func(b *testing.B) {
		benchmarkCrush(b, crushBenchPayload("PreToolUse", map[string]interface{}{
			"tool_name": "bash", "tool_input": map[string]interface{}{"command": "go test ./... -count=1", "description": "Run tests"},
		}))
	})
	b.Run("PostToolUse_edit", func(b *testing.B) {
		benchmarkCrush(b, crushBenchPayload("PostToolUse", map[string]interface{}{
			"tool_name":     "edit",
			"tool_input":    map[string]interface{}{"file_path": "/repo/main.go", "old_string": "func a() {}\n", "new_string": "func a() { return }\n"},
			"tool_response": "<result>Content replaced in file: /repo/main.go</result>",
		}))
	})
	b.Run("TurnEnd", func(b *testing.B) {
		benchmarkCrush(b, crushBenchPayload("TurnEnd", map[string]interface{}{
			"last_assistant_message": "I refactored the token refresh logic and the tests pass.",
		}))
	})
}

func BenchmarkJuniePreToolBaseline(b *testing.B) {
	setupHookConfigDirs(b)
	origPlatform := platformFlag
	b.Cleanup(func() { platformFlag = origPlatform })
	logPath := filepath.Join(b.TempDir(), "runtime.jsonl")
	seed := benchLogSeed(b)
	b.Setenv("BEACON_ENDPOINT_LOG", logPath)
	b.Setenv("BEACON_ENDPOINT_MODE", "1")
	b.Setenv("BEACON_DISABLE_GIT_METADATA", "1")
	b.ReportAllocs()
	payload := map[string]interface{}{"hook_event_name": "PreToolUse", "session_id": "bench-session", "cwd": "/repo",
		"tool_name": "Bash", "tool_input": map[string]interface{}{"command": "go test ./... -count=1", "description": "Run tests"}}
	for i := 0; i < b.N; i++ {
		resetBenchLog(b, logPath, seed)
		payload["tool_use_id"] = fmt.Sprintf("call_%d", i)
		stdin, _ := json.Marshal(payload)
		platformFlag = juniePlatform
		runHookWithRawInput(b, runPreTool, stdin)
	}
}
