package dshsession

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"
)

// A compressed session is refused once it decompresses past MaxDecodedBytes.
// A plain session has the same decoded size, so reading it whole past that
// limit would hold in memory what the compressed reader already refuses.
func TestReadRefusesAPlainSessionPastTheSizeLimit(t *testing.T) {
	withDecodedLimit(t, 1<<20)
	dir := filepath.Join(t.TempDir(), "sessions", "plain")
	path := filepath.Join(dir, "session.v3.jsonl")
	writeBytes(t, path, bytes.Repeat([]byte("\n"), 2<<20))

	store := &Store{SessionsDir: filepath.Dir(dir)}
	_, _, err := store.Read(SessionRef{ID: "plain", Path: path, Dir: dir})
	if !errors.Is(err, errSessionTooLarge) {
		t.Fatalf("Read = %v, want the size limit", err)
	}

	small := filepath.Join(dir, "small", "session.v3.jsonl")
	writeBytes(t, small, []byte("{\"kind\":\"session\",\"data\":{\"id\":\"small\"}}\n"))
	if _, _, err := store.Read(SessionRef{ID: "small", Path: small, Dir: filepath.Dir(small)}); err != nil {
		t.Fatalf("a plain session under the limit: %v", err)
	}
}
