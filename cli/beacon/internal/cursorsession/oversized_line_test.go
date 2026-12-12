package cursorsession

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestParseTranscriptRecordsContinuesAfterOversizedLine(t *testing.T) {
	data := joinTranscriptLines(
		[]byte(`{"type":"user_message","id":"before","text":"before"}`),
		bytes.Repeat([]byte("x"), maxTranscriptLineSize+1),
		[]byte(`{"type":"user_message","id":"after","text":"after"}`),
	)

	if got, want := transcriptRecordIDs(parseTranscriptRecords(data)), []string{"before", "after"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("record IDs = %v, want %v", got, want)
	}
}

func TestParseTranscriptRecordsOversizedLineBoundary(t *testing.T) {
	accepted := paddedTranscriptRecord(t, maxTranscriptLineSize, "accepted")
	oversized := paddedTranscriptRecord(t, maxTranscriptLineSize+1, "oversized")
	data := joinTranscriptLines(
		accepted,
		oversized,
		[]byte(`{"type":"user_message","id":"after","text":"after"}`),
	)

	if got, want := transcriptRecordIDs(parseTranscriptRecords(data)), []string{"accepted", "after"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("record IDs = %v, want %v", got, want)
	}
}

func TestStoreReadTranscriptContinuesAfterOversizedLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.jsonl")
	data := joinTranscriptLines(
		[]byte(`{"type":"user_message","id":"before","text":"before"}`),
		bytes.Repeat([]byte("x"), maxTranscriptLineSize+1),
		[]byte(`{"type":"user_message","id":"after","text":"after"}`),
	)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	store, err := NewStore(filepath.Join(t.TempDir(), "missing.vscdb"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	records, err := store.Read(TraceRef{ID: "session", Kind: SourceTranscript, SourcePath: path})
	if err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	var contents []string
	for _, record := range records {
		contents = append(contents, record.Content)
	}
	if want := []string{"before", "after"}; !reflect.DeepEqual(contents, want) {
		t.Fatalf("record contents = %v, want %v", contents, want)
	}
}

func TestParseTranscriptRecordsContracts(t *testing.T) {
	t.Run("JSONL", func(t *testing.T) {
		data := []byte("  {\"id\":\"crlf\"}  \r\n\r\nnot-json\r\n42\r\n{\"id\":\"last\"}")
		if got, want := transcriptRecordIDs(parseTranscriptRecords(data)), []string{"crlf", "last"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("record IDs = %v, want %v", got, want)
		}
	})

	t.Run("whole file JSON array", func(t *testing.T) {
		data := []byte("[\n  {\"id\":\"first\"},\n  42,\n  {\"id\":\"second\"}\n]")
		if got, want := transcriptRecordIDs(parseTranscriptRecords(data)), []string{"first", "second"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("record IDs = %v, want %v", got, want)
		}
	})
}

func paddedTranscriptRecord(t *testing.T, size int, id string) []byte {
	t.Helper()
	prefix := []byte(`{"type":"user_message","id":"` + id + `","text":"`)
	suffix := []byte(`"}`)
	padding := size - len(prefix) - len(suffix)
	if padding < 0 {
		t.Fatalf("record size %d is too small", size)
	}
	line := make([]byte, 0, size)
	line = append(line, prefix...)
	line = append(line, bytes.Repeat([]byte("x"), padding)...)
	line = append(line, suffix...)
	if len(line) != size {
		t.Fatalf("line size = %d, want %d", len(line), size)
	}
	return line
}

func joinTranscriptLines(lines ...[]byte) []byte {
	return bytes.Join(lines, []byte("\n"))
}

func transcriptRecordIDs(records []transcriptRecord) []string {
	ids := make([]string, 0, len(records))
	for _, record := range records {
		ids = append(ids, pickString(record, "id"))
	}
	return ids
}
