package gitlink

import (
	"context"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"
)

// A tool call that failed wrote nothing: its tool.failed event names the file it was aimed at, with
// the operation it attempted, and an apply_patch that failed carries its patch, but neither is a
// write, and a session whose only "writes" failed is not linked to a commit that changed the file.
// A shell command is the exception: one that failed may have written before it failed (`make &&
// false`), so the files its command line writes still count (#1379).
func TestReadEvidenceSkipsFailedToolCalls(t *testing.T) {
	r := newTestRepo(t)
	repo := r.open()
	root := repo.Root
	logPath := filepath.Join(t.TempDir(), "logs", "runtime.jsonl")
	since, until := t0.Add(-time.Hour), t0
	in := t0.Add(-10 * time.Minute)
	writeLog(t, logPath,
		// A failed Edit: Claude Code's, Qwen's, Grok's, Kimi Code's and goose's failures all carry
		// the target and the attempted operation.
		logEvent{at: in, harness: "claude_code", session: "failed", cwd: root, action: "tool.failed", filePath: filepath.Join(root, "main.go"), operation: "modify"},
		logEvent{at: in, harness: "qwen_code", session: "failed-qwen", cwd: root, action: "tool.failed", filePath: filepath.Join(root, "config.go"), operation: "create"},
		// A failed apply_patch.
		logEvent{at: in, harness: "codex", session: "failed-patch", cwd: root, action: "tool.failed", args: map[string]interface{}{"input": "*** Begin Patch\n*** Update File: p.go\n*** End Patch"}},
		// A failed shell command still wrote what it wrote before it failed.
		logEvent{at: in, harness: "grok", session: "failed-shell", cwd: root, action: "tool.failed", command: "echo ok > out.log && false"},
		// The successful edit beside them still counts.
		logEvent{at: in, harness: "claude_code", session: "ok", cwd: root, action: "file.modified", filePath: filepath.Join(root, "main.go"), operation: "modify"},
	)
	got, err := ReadEvidence(context.Background(), repo, logPath, since, until)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]string{}
	for key, s := range got {
		for f := range s.Files {
			files[key] = append(files[key], f)
		}
		sort.Strings(files[key])
	}
	want := map[string][]string{
		"claude_code/ok":    {"main.go"},
		"grok/failed-shell": {"out.log"},
	}
	if !reflect.DeepEqual(files, want) {
		t.Fatalf("evidence\n got %v\nwant %v", files, want)
	}
}
