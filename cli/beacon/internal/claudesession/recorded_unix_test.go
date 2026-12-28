//go:build !windows

package claudesession

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/activesession"
)

// The record is a list of paths a sweep then opens, so a path that is not one of the person's own
// transcript files is skipped rather than read: not a FIFO that would block the sweep, not a link
// to a device, not a directory.
func TestRecordedPathsThatAreNotTranscriptFilesAreSkipped(t *testing.T) {
	home, _, record := defaultClaudeHome(t)
	shared := filepath.Join(home, "shared")
	good := filepath.Join(shared, "good.jsonl")
	writeFile(t, good, userLine("good", "u1", "readable")+"\n")
	fifo := filepath.Join(shared, "fifo.jsonl")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	device := filepath.Join(shared, "zero.jsonl")
	if err := os.Symlink("/dev/zero", device); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(shared, "dir.jsonl")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{good, fifo, device, dir} {
		if err := activesession.RecordTranscript(record, Harness, path, time.Now()); err != nil {
			t.Fatal(err)
		}
	}

	done := make(chan []SessionRef, 1)
	go func() {
		store, err := NewStore("")
		if err != nil {
			t.Error(err)
			done <- nil
			return
		}
		refs, err := store.List()
		if err != nil {
			t.Error(err)
		}
		done <- refs
	}()
	select {
	case refs := <-done:
		if len(refs) != 1 || refs[0].Path != good || !refs[0].Recorded {
			t.Fatalf("listed %+v, want only the recorded transcript file", refs)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("listing hung on a recorded FIFO")
	}
}

// A recorded transcript's titles are read only from a regular file the account owns, as its
// records are: a FIFO that replaced the path after List checked it reads as no titles rather than
// blocking the listing.
func TestReadTitlesOfARecordedFIFODoesNotBlock(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "fifo.jsonl")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	done := make(chan Titles, 1)
	go func() { done <- ReadTitles(SessionRef{Path: fifo, Recorded: true}) }()
	select {
	case titles := <-done:
		if titles != (Titles{}) {
			t.Fatalf("read titles %+v from a FIFO", titles)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("reading a recorded FIFO's titles blocked")
	}
}
