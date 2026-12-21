package asymptoteobserve

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/filelock"
)

// Regression test for NP-05: a held runtime-log lock must not stall AppendRuntimeLogLineContext
// past its context deadline, must return an explicit error (never silently succeed), and must
// allow subsequent writes to proceed once the lock is released.
func TestAppendRuntimeLogLineContextTimesOutOnHeldLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	lockFile, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o666)
	if err != nil {
		t.Fatal(err)
	}
	held, err := filelock.Exclusive(lockFile)
	if err != nil {
		lockFile.Close()
		t.Fatal(err)
	}
	released := false
	defer func() {
		if !released {
			_ = held.Release()
			_ = lockFile.Close()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	start := time.Now()
	err = AppendRuntimeLogLineContext(ctx, path, []byte(`{"event":{"action":"test"}}`+"\n"), DefaultRuntimeLogRotateBytes, DefaultRuntimeLogRotateArchives, RuntimeLogAppendHooks{})
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("AppendRuntimeLogLineContext err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("AppendRuntimeLogLineContext waited %v, want bounded by deadline", elapsed)
	}
	if data, rerr := os.ReadFile(path); rerr == nil && len(data) > 0 {
		t.Fatalf("log file was written despite failing to acquire lock: %q", data)
	}

	if err := held.Release(); err != nil {
		t.Fatal(err)
	}
	if err := lockFile.Close(); err != nil {
		t.Fatal(err)
	}
	released = true

	ctx2, cancel2 := context.WithTimeout(context.Background(), time.Second)
	defer cancel2()
	if err := AppendRuntimeLogLineContext(ctx2, path, []byte(`{"event":{"action":"after"}}`+"\n"), DefaultRuntimeLogRotateBytes, DefaultRuntimeLogRotateArchives, RuntimeLogAppendHooks{}); err != nil {
		t.Fatalf("AppendRuntimeLogLineContext after release failed: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "{\"event\":{\"action\":\"after\"}}\n" {
		t.Fatalf("log contents = %q", data)
	}
}
