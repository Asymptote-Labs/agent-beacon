package dashboard

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
)

// maxLogLineBytes is the longest line a reader of the log decodes: the dashboard's view, its
// history store and `beacon ci validate` all read through eachLine with it, so a line too long for
// one is skipped by all of them rather than read by only some.
const maxLogLineBytes = 4 * 1024 * 1024

// logView is one consistent read of a runtime log: every line of its files that parses as an
// event, normalized, with its time and Wazuh level, in append order,
// as of the moment its files were opened together (snapshotLogFiles), so a rotation cannot land
// mid-read. It holds where each line is (EventRecord.ref), not the line: the one reader that shows
// raw lines reads them by offset (rawLines). A view is never modified once built, so requests
// share it, and a reader must not write through the pointers of the events it holds.
type logView struct {
	// key names the files it was read from, each by identity, size and modification time.
	key       string
	records   []EventRecord
	malformed int
}

// lineRef is where a record's line is: its file (logFile.key) and the line's bytes within it.
type lineRef struct {
	file   string
	offset int64
	length int
}

// logRead is one consistent read of a runtime log, as of the moment its files were opened together
// (snapshotLogFiles), which a reader may go over more than once: the cached view of a log a
// long-running reader cached (cacheLogViews), or else the log's files themselves, read again on
// each pass, each up to the size it had when opened, and never held -- a CLI command reading a
// large log holds one line at a time. A file that cannot be read again (a pipe or FIFO given as a
// log path) is read to its end once, into a view.
type logRead struct {
	view  *logView
	files []logFile
}

// openLogRead opens a read of the log at path. Close it when done.
func openLogRead(path string) (*logRead, error) {
	files, err := snapshotLogFiles(path, eventSources)
	if err != nil {
		return nil, err
	}
	regular := true
	for _, lf := range files {
		regular = regular && lf.regular
	}
	key := logViewKey(files)
	entry := cachedLogView(path)
	if regular && entry == nil {
		return &logRead{files: files}, nil
	}
	defer closeLogFiles(files)
	if entry == nil {
		view, err := buildLogView(files, key)
		if err != nil {
			return nil, err
		}
		return &logRead{view: view}, nil
	}
	// One read per change: a request that arrives while another reads the same log waits for it.
	entry.mu.Lock()
	defer entry.mu.Unlock()
	if entry.view == nil || entry.view.key != key {
		view, err := buildLogView(files, key)
		if err != nil {
			return nil, err
		}
		entry.view = view
	}
	return &logRead{view: entry.view}, nil
}

// each gives fn every record of the read, oldest first, and returns how many lines did not parse.
// An error from fn stops the pass and is returned.
func (r *logRead) each(fn func(EventRecord) error) (int, error) {
	if r.view == nil {
		return eachLogRecord(r.files, fn)
	}
	for _, record := range r.view.records {
		if err := fn(record); err != nil {
			return r.view.malformed, err
		}
	}
	return r.view.malformed, nil
}

func (r *logRead) close() {
	closeLogFiles(r.files)
}

// logViewKey names files by what a view read from them: each file's identity, size and
// modification time, and its archive number, which its records' IDs carry (a rotation that only
// renames the live file changes nothing else).
func logViewKey(files []logFile) string {
	var b strings.Builder
	for _, lf := range files {
		fmt.Fprintf(&b, "%d:%s:%d:%d;", lf.archive, lf.key(), lf.size, lf.mod)
	}
	return b.String()
}

// buildLogView reads files into a view (eachLogRecord).
func buildLogView(files []logFile, key string) (*logView, error) {
	view := &logView{key: key}
	var err error
	view.malformed, err = eachLogRecord(files, func(record EventRecord) error {
		view.records = append(view.records, record)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return view, nil
}

// eachLogRecord reads files, oldest first, each up to the size it had when it was opened -- a file
// that is not a regular file to its end -- and gives fn each line that parses as an event, as a
// record, and returns how many lines did not. Lines are numbered as written, blank and malformed
// ones included, so a record's ID (line-12, archive-1-line-4) names its line. An error from fn
// stops the read and is returned.
func eachLogRecord(files []logFile, fn func(EventRecord) error) (int, error) {
	malformed := 0
	var stopped error
	for _, lf := range files {
		source := eventSource{path: lf.path, archive: lf.archive}
		file := lf.key()
		var r io.Reader = lf.f
		if lf.regular {
			r = io.NewSectionReader(lf.f, 0, lf.size)
		}
		lineNo := 0
		_, err := eachLine(r, maxLogLineBytes, func(line []byte, offset int64, tooLong bool) bool {
			lineNo++
			if tooLong {
				malformed++
				return true
			}
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) == 0 {
				return true
			}
			var event schema.Event
			if err := json.Unmarshal(trimmed, &event); err != nil {
				malformed++
				return true
			}
			normalizeDashboardEvent(&event)
			record := withTime(EventRecord{ID: source.lineID(lineNo), Line: lineNo, Event: event})
			lead := len(line) - len(bytes.TrimLeft(line, " \t\r\n"))
			record.ref = lineRef{file: file, offset: offset + int64(lead), length: len(trimmed)}
			stopped = fn(record)
			return stopped == nil
		})
		if err != nil {
			return malformed, err
		}
		if stopped != nil {
			return malformed, stopped
		}
	}
	return malformed, nil
}

// eachLine calls fn with each line of r, without its newline, and the line's offset, until fn
// returns false, and returns how many bytes of r the lines it gave span, their newlines included.
// A line longer than max is given as tooLong, without its bytes.
//
// A final line without a newline is, in a log Beacon's writers append whole lines to, one another
// process is still writing. It is given only when it already is a whole JSON value -- a file a
// person or another tool wrote without the trailing newline -- and otherwise left unread, for a
// later read once it is complete: neither counted as malformed nor skipped past. Every reader of
// the log follows this one rule.
func eachLine(r io.Reader, max int, fn func(line []byte, offset int64, tooLong bool) bool) (int64, error) {
	reader := bufio.NewReaderSize(r, 64*1024)
	var line []byte
	var offset, start int64
	long := false
	for {
		chunk, err := reader.ReadSlice('\n')
		if !long {
			if len(line)+len(chunk) > max+1 {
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

// rawLines reads the line of each record from the log's files as they are now, nil for a record
// whose file has since left the log.
func rawLines(path string, records []EventRecord) ([][]byte, error) {
	files, err := snapshotLogFiles(path, eventSources)
	if err != nil {
		return nil, err
	}
	defer closeLogFiles(files)
	byKey := make(map[string]logFile, len(files))
	for _, lf := range files {
		byKey[lf.key()] = lf
	}
	out := make([][]byte, len(records))
	for i, record := range records {
		lf, ok := byKey[record.ref.file]
		if !ok || record.ref.length == 0 {
			continue
		}
		line := make([]byte, record.ref.length)
		if _, err := lf.f.ReadAt(line, record.ref.offset); err != nil {
			continue
		}
		out[i] = line
	}
	return out, nil
}

// maxCachedLogs bounds how many logs keep a cached view.
const maxCachedLogs = 4

// logViewCache keeps the latest view of each log a long-running reader asked for it
// (cacheLogViews): the dashboard server, whose pages poll every few seconds and read the same
// log several times per poll. Every other reader reads the log afresh.
var logViewCache = struct {
	sync.Mutex
	entries map[string]*logViewEntry
	order   []string
}{entries: map[string]*logViewEntry{}}

type logViewEntry struct {
	mu   sync.Mutex
	view *logView
}

// cacheLogViews makes reads of the log at path reuse its view while its files are unchanged, for
// the most recent maxCachedLogs logs cached.
func cacheLogViews(path string) {
	path = filepath.Clean(path)
	logViewCache.Lock()
	defer logViewCache.Unlock()
	if _, ok := logViewCache.entries[path]; ok {
		return
	}
	logViewCache.entries[path] = &logViewEntry{}
	logViewCache.order = append(logViewCache.order, path)
	if len(logViewCache.order) > maxCachedLogs {
		delete(logViewCache.entries, logViewCache.order[0])
		logViewCache.order = logViewCache.order[1:]
	}
}

func cachedLogView(path string) *logViewEntry {
	logViewCache.Lock()
	defer logViewCache.Unlock()
	return logViewCache.entries[filepath.Clean(path)]
}
