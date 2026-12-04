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
	if _, err := plan.Apply(data, "src", time.Now()); err != nil {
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

// A plan made while Vector ran is older than the checkpoints Vector saves when it stops. Applying
// it afterwards keeps what Vector saved, and seeds only files that still have no checkpoint, so
// nothing Vector sent after the plan was made is read again.
func TestApplyingAPlanKeepsWhatVectorSavedSinceItWasMade(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "runtime.jsonl")
	writeLog(t, logPath+".2", "{\"old\":2}\n")
	writeLog(t, logPath+".1", "{\"old\":1}\n")
	writeLog(t, logPath, "{\"live\":1}\n{\"live\":2}\n")
	files, err := RetainedFiles(logPath)
	if err != nil || len(files) != 3 {
		t.Fatalf("files %v, %v", files, err)
	}
	live := files[2]
	data := filepath.Join(dir, "data")
	// While Vector ran: the live log at its first line, nothing for the archives.
	if err := Write(data, "src", []Checkpoint{AtChecksum(live.Checksum, 11, time.Now())}); err != nil {
		t.Fatal(err)
	}
	plan, err := LoadPlan(data, "src", logPath, nil, func(f File) int64 { return f.End })
	if err != nil || !plan.RewritesCheckpoints() {
		t.Fatalf("plan %+v, %v", plan, err)
	}
	// Vector stops, having sent the live log to its end and the newest archive whole.
	if err := Write(data, "src", []Checkpoint{AtChecksum(live.Checksum, live.End, time.Now()), AtChecksum(files[1].Checksum, files[1].End, time.Now())}); err != nil {
		t.Fatal(err)
	}
	applied, err := plan.Apply(data, "src", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	entries, err := Read(data, "src")
	if err != nil {
		t.Fatal(err)
	}
	positions := ByChecksum(entries)
	for _, file := range files {
		if positions[file.Checksum] != file.End || applied.Origin.Starts[file.Checksum] != file.End {
			t.Fatalf("%s: checkpoint %d, origin %d, want its end %d", file.Path, positions[file.Checksum], applied.Origin.Starts[file.Checksum], file.End)
		}
	}
	if len(entries) != len(files) {
		t.Fatalf("checkpoints %v, want one per file", entries)
	}
}
