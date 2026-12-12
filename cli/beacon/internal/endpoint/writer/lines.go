package writer

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
)

// MaxReadLineBytes is the longest runtime-log line a reader decodes. It is far past the longest
// line Beacon's writers append (MaxLineBytes), because the log also holds lines an older release or
// another tool wrote. Every reader of the log reads through EachLine with it, so a line too long
// for one is skipped by all of them rather than read by only some -- the dashboard listing an event
// the Beacon Cloud backfill aborted on, or doctor missing every event after it.
const MaxReadLineBytes = 4 * 1024 * 1024

// EachLine calls fn with each line of r, without its newline, and the line's offset, until fn
// returns false, and returns how many bytes of r the lines it gave span, their newlines included.
// A line longer than MaxReadLineBytes is given as tooLong, without its bytes, and the read goes on
// past it.
//
// A final line without a newline is, in a log Beacon's writers append whole lines to, one another
// process is still writing. It is given only when it already is a whole JSON value -- a file a
// person or another tool wrote without the trailing newline -- and otherwise left unread, for a
// later read once it is complete: neither counted as malformed nor skipped past. Every reader of
// the log follows this one rule.
func EachLine(r io.Reader, fn func(line []byte, offset int64, tooLong bool) bool) (int64, error) {
	reader := bufio.NewReaderSize(r, 64*1024)
	var line []byte
	var offset, start int64
	long := false
	for {
		chunk, err := reader.ReadSlice('\n')
		if !long {
			if len(line)+len(chunk) > MaxReadLineBytes+1 {
				long, line = true, line[:0]
			} else {
				line = append(line, chunk...)
			}
		}
		offset += int64(len(chunk))
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return start, err
		}
		if err != nil {
			// The final line, without a newline.
			if !long && json.Valid(bytes.TrimSpace(line)) {
				fn(line, start, false)
				return offset, nil
			}
			return start, nil
		}
		if !fn(bytes.TrimSuffix(line, []byte("\n")), start, long) {
			return offset, nil
		}
		line, start, long = line[:0], offset, false
	}
}

// LogFileID identifies a runtime log file of size bytes by its first complete line, which appends
// never change and a rotation carries to the archive with it: the first 16 bytes of the SHA-256 of
// the line and its newline, hex. A first line longer than MaxReadLineBytes is identified by its
// prefix alone. "" while the file is empty or its first line is still being written.
func LogFileID(r io.ReaderAt, size int64) (string, error) {
	if size == 0 {
		return "", nil
	}
	limit := min(size, MaxReadLineBytes+1)
	line, err := bufio.NewReader(io.NewSectionReader(r, 0, limit)).ReadBytes('\n')
	if errors.Is(err, io.EOF) {
		if int64(len(line)) <= MaxReadLineBytes {
			return "", nil
		}
	} else if err != nil {
		return "", err
	}
	sum := sha256.Sum256(line)
	return hex.EncodeToString(sum[:16]), nil
}

// LastLine is the log's last line, read from its end, so the status every dashboard page polls
// does not read the whole live log. It reads the line EachLine would give last: a final line
// without a newline counts only when it is a whole JSON value. A last line longer than
// MaxReadLineBytes is an error.
func LastLine(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	size := info.Size()
	// A short window first, which holds every line Beacon writes; the whole limit only when the
	// line is longer. Room for two lines, as an unfinished final line sends the read to the one
	// before it.
	for _, window := range []int64{2 * (MaxLineBytes + 1), 2 * (MaxReadLineBytes + 1)} {
		start := max(size-window, 0)
		tail := make([]byte, size-start)
		if _, err := f.ReadAt(tail, start); err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		if line, ok := lastLine(tail, start == 0); ok {
			if len(line) > MaxReadLineBytes {
				return "", bufio.ErrTooLong
			}
			return string(bytes.TrimSuffix(line, []byte("\r"))), nil
		}
		if start == 0 {
			return "", nil
		}
	}
	return "", bufio.ErrTooLong
}

// lastLine finds the last line EachLine would give in tail, the end of a file; whole says tail is
// the whole file, so its first line starts at its start. ok is false when tail does not hold the
// line's start.
func lastLine(tail []byte, whole bool) ([]byte, bool) {
	complete := bytes.HasSuffix(tail, []byte("\n"))
	tail = bytes.TrimSuffix(tail, []byte("\n"))
	i := bytes.LastIndexByte(tail, '\n')
	if !complete && !json.Valid(bytes.TrimSpace(tail[i+1:])) {
		if i < 0 {
			return nil, whole
		}
		tail = tail[:i]
		i = bytes.LastIndexByte(tail, '\n')
	}
	if i < 0 && !whole {
		return nil, false
	}
	return tail[i+1:], true
}
