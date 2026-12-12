//go:build unix

package shareauto

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A FIFO planted at a repository's marker must not hang the hook that reads it.
func TestLoadMarkerDoesNotWaitOnAFIFO(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Dir(MarkerPath(dir)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(MarkerPath(dir), 0o644); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan bool, 1)
	go func() {
		_, ok := LoadMarker(dir)
		done <- ok
	}()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("a FIFO was read as a marker")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("LoadMarker blocked on a FIFO")
	}
}
