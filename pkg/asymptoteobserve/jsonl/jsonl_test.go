package jsonl

import (
	"bufio"
	"errors"
	"strings"
	"testing"
	"testing/iotest"
)

func TestReadLineReportsAnIOError(t *testing.T) {
	someErr := errors.New("read failed")
	_, status, err := ReadLine(bufio.NewReader(iotest.ErrReader(someErr)), 16)
	if status != LineError || !errors.Is(err, someErr) {
		t.Fatalf("status = %v, err = %v; want LineError with %v", status, err, someErr)
	}
}

// A line of exactly the limit is within it, whatever its line ending; one byte more is not.
func TestReadLineLimitExcludesTheLineEnding(t *testing.T) {
	exact, over := strings.Repeat("x", 16), strings.Repeat("x", 17)
	br := bufio.NewReader(strings.NewReader(exact + "\n" + exact + "\r\n" + over + "\n" + exact))
	for i, want := range []LineStatus{LineOK, LineOK, LineOversized, LinePartial} {
		line, status, err := ReadLine(br, 16)
		if err != nil || status != want || (status != LineOversized && string(line) != exact) {
			t.Fatalf("line %d: %q, %v, %v; want %v", i+1, line, status, err, want)
		}
	}
}

// An unterminated tail may still be being written, whatever its length: a store appended to while
// the runtime runs withholds it, and one read whole decodes it as its last line.
func TestDecodeWithholdsAnUnterminatedTail(t *testing.T) {
	const input = "{\"n\":1}\n" + "x" + "\n\n{\"n\":2}\n" + "{\"n\":3}"
	decode := func(got *[]int) func([]byte, int) error {
		return func(line []byte, n int) error {
			if line[0] != '{' {
				return errors.New("not JSON")
			}
			*got = append(*got, n)
			return nil
		}
	}
	var appended []int
	stats, err := Decode(strings.NewReader(input), 64, false, decode(&appended))
	if err != nil || !stats.PartialTail || stats.Lines != 4 || stats.Malformed != 1 || len(appended) != 2 || appended[1] != 4 {
		t.Fatalf("appended store: lines %v, stats %+v, err %v", appended, stats, err)
	}
	var whole []int
	stats, err = Decode(strings.NewReader(input), 64, true, decode(&whole))
	if err != nil || stats.PartialTail || stats.Lines != 5 || len(whole) != 3 || whole[2] != 5 {
		t.Fatalf("whole file: lines %v, stats %+v, err %v", whole, stats, err)
	}

	long := strings.Repeat("y", 100)
	stats, _ = Decode(strings.NewReader("{}\n"+long+"\n{}\n"+long), 64, false, decode(&[]int{}))
	if stats.Lines != 3 || stats.Malformed != 1 || !stats.PartialTail {
		t.Fatalf("an oversized line is skipped and counted, an oversized tail withheld: %+v", stats)
	}
}
