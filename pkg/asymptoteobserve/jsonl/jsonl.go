// Package jsonl is the one bounded line reader of every newline-delimited JSON stream Beacon
// reads: the runtimes' session stores, the runtime log, the local ingest socket. Each reader keeps
// its own policy for a line over its limit or an unfinished tail; the status says which one it got.
package jsonl

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
)

// LineStatus is how ReadLine found the next line.
type LineStatus int

const (
	// LineOK is a complete line within the limit.
	LineOK LineStatus = iota
	// LineOversized is a complete line longer than the limit, consumed without being held in
	// memory so the lines after it are still read.
	LineOversized
	// LinePartial is an unterminated tail at the end of the stream, of any length: a record the
	// runtime may still be writing. Its bytes come back when it is within the limit.
	LinePartial
	// LineEOF is the clean end of the stream.
	LineEOF
	// LineError is a read error, returned beside it.
	LineError
)

// ReadLine reads one line of at most limit bytes from br, without its line ending ("\n" or
// "\r\n"), which does not count toward the limit: a line of exactly limit bytes is within it. Every
// reader treats a long line and an unfinished one alike: a line over the limit (a pasted image, a
// large tool result) is consumed without being held, so the lines after it are still read, and an
// unterminated tail is LinePartial whatever its length, since the writer may not have finished it.
func ReadLine(br *bufio.Reader, limit int) ([]byte, LineStatus, error) {
	var buf []byte
	oversized := false
	for {
		chunk, err := br.ReadSlice('\n')
		// Hold up to the line ending past the limit; the line's own length is checked once it ends.
		if oversized || len(buf)+len(chunk) > limit+len("\r\n") {
			oversized, buf = true, nil
		} else {
			buf = append(buf, chunk...)
		}
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF):
			if !oversized && len(buf) == 0 {
				return nil, LineEOF, nil
			}
			if line := bytes.TrimSuffix(buf, []byte("\r")); !oversized && len(line) <= limit {
				return line, LinePartial, nil
			}
			return nil, LinePartial, nil
		case err != nil:
			return nil, LineError, err
		}
		line := bytes.TrimSuffix(bytes.TrimSuffix(buf, []byte("\n")), []byte("\r"))
		if oversized || len(line) > limit {
			return nil, LineOversized, nil
		}
		return line, LineOK, nil
	}
}

// Stats is what reading a JSONL stream found besides its records.
type Stats struct {
	// Lines is how many physical lines were read, the oversized and blank ones included and a
	// withheld tail not: the line a cursor that has read the whole stream stands on.
	Lines int
	// Malformed counts the lines over the limit and the ones decode rejected; FirstError is the
	// first of their errors.
	Malformed  int
	FirstError error
	// PartialTail is set when the stream ended in an unterminated line that was withheld.
	PartialTail bool
}

// Decode reads r line by line through ReadLine and hands decode each line that is not blank
// with its physical line number, from 1. A line over limit, or one decode returns an error for, is
// counted malformed and skipped, so one bad record never hides the ones after it.
//
// An unterminated tail is withheld and reported as PartialTail unless keepTail is set: a store
// appended to while the runtime runs reads it on a later sweep, once the writer has finished it.
// keepTail is for a file read whole (a transcript the runtime rewrites, a file it closed), whose
// last record may simply lack its newline; the tail is then decoded as a line.
func Decode(r io.Reader, limit int, keepTail bool, decode func(line []byte, n int) error) (Stats, error) {
	br := bufio.NewReaderSize(r, 64*1024)
	var stats Stats
	malformed := func(err error) {
		stats.Malformed++
		if stats.FirstError == nil {
			stats.FirstError = err
		}
	}
	for {
		line, status, err := ReadLine(br, limit)
		switch status {
		case LineEOF:
			return stats, nil
		case LineError:
			return stats, err
		case LinePartial:
			if !keepTail {
				stats.PartialTail = true
				return stats, nil
			}
			stats.Lines++
			if line == nil {
				malformed(fmt.Errorf("line %d is longer than %d bytes", stats.Lines, limit))
			} else if len(bytes.TrimSpace(line)) > 0 {
				if err := decode(line, stats.Lines); err != nil {
					malformed(err)
				}
			}
			return stats, nil
		case LineOversized:
			stats.Lines++
			malformed(fmt.Errorf("line %d is longer than %d bytes", stats.Lines, limit))
			continue
		}
		stats.Lines++
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		if err := decode(line, stats.Lines); err != nil {
			malformed(err)
		}
	}
}
