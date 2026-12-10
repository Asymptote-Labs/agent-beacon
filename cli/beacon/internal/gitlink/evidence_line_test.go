package gitlink

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReadEvidenceSurvivesAnOversizedLine(t *testing.T) {
	r := newTestRepo(t)
	repo := r.open()
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	writeLog(t, logPath, logEvent{at: t0, harness: "codex", session: "s", cwd: repo.Root, action: "file.modified", filePath: filepath.Join(repo.Root, "x.go"), operation: "modify"})
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	// A corrupt line longer than any event, then a valid one after it.
	_, _ = f.WriteString(`{"session":"` + strings.Repeat("z", maxLineBytes+10) + "\n")
	f.Close()
	writeLogAppend(t, logPath, logEvent{at: t0, harness: "codex", session: "s2", cwd: repo.Root, action: "file.modified", filePath: filepath.Join(repo.Root, "y.go"), operation: "modify"})
	got, err := ReadEvidence(context.Background(), repo, logPath, t0.Add(-time.Hour), t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if got["codex_cli/s"] == nil || got["codex_cli/s2"] == nil {
		t.Fatalf("sessions %v", got)
	}
}
