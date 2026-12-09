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
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// maxLogLineBytes is the longest line a reader of the log decodes. A longer line is skipped and
// counted as malformed, as the history store skips it, rather than failing the read.
const maxLogLineBytes = 4 * 1024 * 1024

// logView is one consistent read of a runtime log: every line of its files that parses as an
// event, normalized, marked by the repeat filter, with its time and Wazuh level, in append order,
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

// readLogView reads the log at path: the cached view while the log's files are unchanged, for a
// log a long-running reader cached (cacheLogViews), and a fresh read otherwise.
func readLogView(path string) (*logView, error) {
	files, err := snapshotLogFiles(path, eventSources)
	if err != nil {
		return nil, err
	}
	defer closeLogFiles(files)
	key := logViewKey(files)
	entry := cachedLogView(path)
	if entry == nil {
		return buildLogView(files, key)
	}
	// One read per change: a request that arrives while another reads the same log waits for it.
	entry.mu.Lock()
	defer entry.mu.Unlock()
	if entry.view != nil && entry.view.key == key {
		return entry.view, nil
	}
	view, err := buildLogView(files, key)
	if err != nil {
		return nil, err
	}
	entry.view = view
	return view, nil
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

// buildLogView reads files, oldest first, each up to the size it had when it was opened. Every
// line goes through one asymptoteobserve.RepeatFilter -- the one place a reader of the log decides
// which lines are repeats. Lines are numbered as written, blank and malformed ones included, so a
// record's ID (line-12, archive-1-line-4) names its line.
func buildLogView(files []logFile, key string) (*logView, error) {
	view := &logView{key: key}
	repeats := asymptoteobserve.NewRepeatFilter()
	for _, lf := range files {
		source := eventSource{path: lf.path, archive: lf.archive}
		file := lf.key()
		lineNo := 0
		err := eachLine(io.NewSectionReader(lf.f, 0, lf.size), maxLogLineBytes, func(line []byte, offset int64, tooLong bool) {
			lineNo++
			if tooLong {
				view.malformed++
				return
			}
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) == 0 {
				return
			}
			var event schema.Event
			if err := json.Unmarshal(trimmed, &event); err != nil {
				view.malformed++
				return
			}
			normalizeDashboardEvent(&event)
			repeatKey, repeat := repeats.Check(event)
			record := withTime(EventRecord{ID: source.lineID(lineNo), Line: lineNo, Event: event, Repeat: repeat, RepeatKey: repeatKey})
			lead := len(line) - len(bytes.TrimLeft(line, " \t\r\n"))
			record.ref = lineRef{file: file, offset: offset + int64(lead), length: len(trimmed)}
			view.records = append(view.records, record)
		})
		if err != nil {
			return nil, err
		}
	}
	return view, nil
}

// eachLine calls fn with each line of r, without its newline, and the line's offset: the last line
// too when it has no newline. A line longer than max is given as tooLong, without its bytes.
func eachLine(r io.Reader, max int, fn func(line []byte, offset int64, tooLong bool)) error {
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
			return err
		}
		ended := err == nil
		if ended || long || len(line) > 0 {
			fn(bytes.TrimSuffix(line, []byte("\n")), start, long)
		}
		if !ended {
			return nil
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
