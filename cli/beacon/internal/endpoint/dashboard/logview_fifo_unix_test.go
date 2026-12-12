//go:build !windows

package dashboard

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
)

// A log given as a pipe -- `--log-path <(zcat beacon.jsonl.gz)` -- has no size to read up to: it
// is read to its end, as every reader read it before reads were bounded by the size a file had
// when opened.
func TestAPipeGivenAsTheLogIsReadToItsEnd(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("no FIFO here: %v", err)
	}
	lines := `{"timestamp":"2026-06-11T10:00:00Z","event":{"id":"p1","action":"prompt.submitted","category":"prompt"},"harness":{"name":"cursor"},"session":{"id":"s1"},"prompt":{"text":"first"}}` + "\n" +
		`{"timestamp":"2026-06-11T10:00:01Z","event":{"id":"p2","action":"prompt.submitted","category":"prompt"},"harness":{"name":"cursor"},"session":{"id":"s1"},"prompt":{"text":"second"}}` + "\n"
	written := make(chan error, 1)
	go func() {
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			written <- err
			return
		}
		_, err = f.WriteString(lines)
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
		written <- err
	}()
	var ids []string
	if err := StreamReports(path, func(e schema.Event) error {
		ids = append(ids, e.Event.ID)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	if len(ids) != 2 || ids[0] != "p1" || ids[1] != "p2" {
		t.Fatalf("read %v from the pipe, want both events", ids)
	}
}

// A pipe that already holds its lines when it is opened is read the same way. macOS reports the
// bytes waiting in a pipe as its size, so a reader that took a pipe with a size for a file to read
// in place failed on it ("illegal seek") instead of reading it.
func TestAPipeHoldingItsLinesIsReadToItsEnd(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	lines := `{"timestamp":"2026-06-11T10:00:00Z","event":{"id":"p1","action":"prompt.submitted","category":"prompt"},"harness":{"name":"cursor"},"session":{"id":"s1"},"prompt":{"text":"first"}}` + "\n"
	if _, err := w.WriteString(lines); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/dev/fd/%d", r.Fd())
	if _, err := os.Stat(path); err != nil {
		t.Skipf("no /dev/fd here: %v", err)
	}
	var ids []string
	if err := StreamReports(path, func(e schema.Event) error {
		ids = append(ids, e.Event.ID)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(ids) != 1 || ids[0] != "p1" {
		t.Fatalf("read %v from the pipe, want its event", ids)
	}
}
