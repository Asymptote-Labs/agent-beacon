package writer

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A line past the limit is skipped and the read goes on: every line after it is still read. A
// final line without its newline is given only when it is a whole JSON value.
func TestEachLineSkipsALongLineAndHoldsAnUnfinishedOne(t *testing.T) {
	var log bytes.Buffer
	log.WriteString(`{"n":1}` + "\n")
	log.WriteString(`{"big":"` + strings.Repeat("x", MaxReadLineBytes) + `"}` + "\n")
	log.WriteString(`{"n":2}` + "\n")
	log.WriteString(`{"n":3,"partial`)
	var got []string
	long := 0
	read, err := EachLine(bytes.NewReader(log.Bytes()), func(line []byte, _ int64, tooLong bool) bool {
		if tooLong {
			long++
		} else {
			got = append(got, string(line))
		}
		return true
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, "|") != `{"n":1}|{"n":2}` || long != 1 {
		t.Fatalf("lines = %q, %d too long; want both short lines and one too long", got, long)
	}
	if want := int64(log.Len() - len(`{"n":3,"partial`)); read != want {
		t.Fatalf("read %d bytes, want %d: the unfinished line is left for a later read", read, want)
	}
}

// A log's ID names its first line wherever that line ends, so a first line longer than a reader's
// buffer still identifies the file, and a file whose first line is unfinished has none yet.
func TestLogFileIDNamesTheFirstLine(t *testing.T) {
	first := `{"message":"` + strings.Repeat("x", 100<<10) + `"}` + "\n"
	a := []byte(first + `{"n":1}` + "\n")
	b := []byte(first + `{"n":2}` + "\n" + `{"n":3}` + "\n")
	idA, err := LogFileID(bytes.NewReader(a), int64(len(a)))
	if err != nil || idA == "" {
		t.Fatalf("LogFileID = %q, %v; want an ID for a 100 KiB first line", idA, err)
	}
	if idB, _ := LogFileID(bytes.NewReader(b), int64(len(b))); idB != idA {
		t.Fatalf("appends changed the ID: %q, then %q", idA, idB)
	}
	unfinished := []byte(`{"n":1`)
	if id, _ := LogFileID(bytes.NewReader(unfinished), int64(len(unfinished))); id != "" {
		t.Fatalf("unfinished first line has ID %q, want none", id)
	}
}

// LastLine gives the line EachLine would give last: an unfinished final line is passed over for
// the one before it, and a last line past Beacon's own event size is still read.
func TestLastLineFollowsTheFinalLineRule(t *testing.T) {
	long := `{"message":"` + strings.Repeat("x", 200<<10) + `"}`
	for name, tc := range map[string]struct{ content, want string }{
		"newline":              {`{"n":1}` + "\n" + `{"n":2}` + "\n", `{"n":2}`},
		"whole json":           {`{"n":1}` + "\n" + `{"n":2}`, `{"n":2}`},
		"unfinished":           {`{"n":1}` + "\n" + `{"n":2,"par`, `{"n":1}`},
		"long":                 {`{"n":1}` + "\n" + long + "\n", long},
		"long then unfinished": {long + "\n" + `{"n":2,"par`, long},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "runtime.jsonl")
			if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := LastLine(path)
			if err != nil || got != tc.want {
				t.Fatalf("LastLine = %d bytes %.40q, %v; want %d bytes %.40q", len(got), got, err, len(tc.want), tc.want)
			}
		})
	}
}
