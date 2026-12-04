package vectorcheckpoint

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeLog(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Checkpoints that do not parse are replaced from the origin: a file that existed when the
// connection started gets its checkpoint at the connection's start again, and a file written since
// is read whole. A file renamed by rotation is still the file the origin names.
func TestAPlanRestoresDamagedCheckpointsFromTheOrigin(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "runtime.jsonl")
	writeLog(t, logPath, "{\"before\":1}\n{\"before\":2}\n")
	files, err := RetainedFiles(logPath)
	if err != nil || len(files) != 1 {
		t.Fatalf("files %v, %v", files, err)
	}
	origin := NewPlan(logPath, files, nil, nil, func(f File) int64 { return f.End }).Origin

	// The log rotates, and a new live file is written after the connection started.
	if err := os.Rename(logPath, logPath+".1"); err != nil {
		t.Fatal(err)
	}
	writeLog(t, logPath, "{\"after\":1}\n")
	data := filepath.Join(dir, "data")
	if err := os.MkdirAll(filepath.Dir(Path(data, "src")), 0o700); err != nil {
		t.Fatal(err)
	}
	writeLog(t, Path(data, "src"), "{not json")

	plan, err := LoadPlan(data, "src", logPath, &origin, func(File) int64 { panic("the origin covers this log") })
	if err != nil || !plan.Needed() || plan.OriginChanged() {
		t.Fatalf("plan %+v, %v", plan, err)
	}
	if err := plan.Apply(data, "src", time.Now()); err != nil {
		t.Fatal(err)
	}
	entries, err := Read(data, "src")
	if err != nil {
		t.Fatal(err)
	}
	positions := ByChecksum(entries)
	rotated, live := plan.Files[0], plan.Files[1]
	if positions[rotated.Checksum] != rotated.End || len(positions) != 1 {
		t.Fatalf("checkpoints %v, want only the file from before the connection, at its end %d (live %v)", positions, rotated.End, live)
	}
	again, err := LoadPlan(data, "src", logPath, &origin, nil)
	if err != nil || again.Needed() {
		t.Fatalf("a second plan = %+v, %v; want nothing to do", again, err)
	}
}
