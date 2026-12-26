package asymptote

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/siempack"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/vectorcheckpoint"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// BackfillLogName is the file a new connection stages what it sends from before it starts in,
// beside the runtime log.
const BackfillLogName = siempack.BackfillLogName

// BackfillLogPath is where the forwarder's backfill source reads, derived from the runtime log so
// a hand-run pack and the managed forwarder agree on it.
func BackfillLogPath(logPath string) string { return siempack.BackfillLogPath(logPath) }

// InventoryLogPath is the inventory log beside the runtime log at logPath.
func InventoryLogPath(logPath string) string { return siempack.InventoryLogPath(logPath) }

// BackfillOptions bounds the session-store history a new connection stages.
type BackfillOptions struct {
	// Since drops events older than it.
	Since time.Time
	// MaxBytes keeps the newest events that fit; older ones are dropped.
	MaxBytes int64
}

// BackfillResult reports what a connect staged.
type BackfillResult struct {
	Path   string `json:"path"`
	Events int    `json:"events"`
	Bytes  int64  `json:"bytes"`
	// Sessions counts the distinct agent sessions (harness and session id) the staged events
	// belong to.
	Sessions int `json:"sessions"`
	// Trimmed is set when older session-store events in the window were left out to stay under
	// MaxBytes.
	Trimmed bool `json:"trimmed,omitempty"`
}

// stagePlan is what a new connection stages: the runtime log as the connection starts, the ledger
// of the same organization's earlier connection (nil for none) with the file its unconfirmed staged
// lines were kept in ("" for none), and the bounds of the session-store history to send (nil sends
// none).
type stagePlan struct {
	files       []vectorcheckpoint.File
	ledger      *forwardLedger
	ledgerLines string
	history     *BackfillOptions
}

// stageConnection writes what a new connection sends from before it starts into the file the
// forwarder's backfill source reads from the beginning, and replaces whatever was staged there.
//
// The runtime source starts where the connection starts, so the runtime log before that point is
// sent only through this file: first, everything an earlier connection to the same organization
// recorded and never had confirmed (its ledger's staged lines, and its runtime log lines past what
// was confirmed), in full; then the session-store history (harness.collection_method=poll) at or
// after Since that no connection has handled, newest kept up to MaxBytes, which is what makes the
// Beacon Cloud dashboard useful the moment an endpoint connects. Hook, OTLP and plugin events
// recorded while no connection was there stay local, and nothing an earlier connection had
// confirmed is staged again, however this connection writes event ids. The lines are copied byte
// for byte, so the forwarder's privacy transforms apply to them exactly as to live lines, except
// for a history line's event.repeat mark, which stands only when Beacon Cloud is known to get the
// report it repeats (stagedHistoryLine).
//
// What was never confirmed is streamed from the files that hold it; only the history, at most
// MaxBytes of it, is held in memory. The file is written beside its final name, 0600, and renamed
// into place, so a reader never sees half of it and the replacement is a new inode, which the
// backfill source (fingerprinted by inode) reads from the beginning. With nothing to stage the file
// is removed. It runs before the forwarder starts.
func stageConnection(logPath string, plan stagePlan) (*BackfillResult, error) {
	if logPath == "" {
		return nil, errors.New("runtime log path is required")
	}
	result := &BackfillResult{Path: BackfillLogPath(logPath)}
	if err := os.MkdirAll(filepath.Dir(result.Path), 0o755); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(result.Path), "."+BackfillLogName+".*")
	if err != nil {
		return nil, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	defer tmp.Close()
	if err := tmp.Chmod(0o600); err != nil {
		return nil, err
	}
	out := &stagedWriter{w: bufio.NewWriterSize(tmp, 1<<20), sessions: map[string]bool{}}
	// sent is what Beacon Cloud has or is sent ahead of the history -- what an earlier connection to
	// the organization had confirmed and what this file stages first -- which a history line's mark
	// may name.
	sent := asymptoteobserve.NewLogRepeats()
	confirmed := func(line []byte) error {
		sent.Read(line)
		return nil
	}
	keep := func(line []byte) error {
		sent.Read(line)
		return out.write(line, lineSession(line))
	}

	if plan.ledgerLines != "" {
		f, err := os.Open(plan.ledgerLines)
		if err != nil {
			return nil, err
		}
		err = eachLine(f, keep)
		_ = f.Close()
		if err != nil {
			return nil, err
		}
	}
	handled := map[uint64]ledgerFile{}
	if plan.ledger != nil {
		for _, file := range plan.ledger.Runtime {
			handled[file.Checksum] = file
		}
	}
	var history historyLines
	for _, file := range plan.files {
		historyFrom := int64(0)
		if earlier, ok := handled[file.Checksum]; ok {
			if confirmedEnd := min(earlier.Confirmed, file.End); earlier.Start != nil && *earlier.Start < confirmedEnd {
				if err := scanLines(logPath, file, *earlier.Start, confirmedEnd, confirmed); err != nil {
					return nil, err
				}
			}
			if unconfirmedEnd := min(earlier.End, file.End); earlier.Confirmed < unconfirmedEnd {
				if err := scanLines(logPath, file, earlier.Confirmed, unconfirmedEnd, keep); err != nil {
					return nil, err
				}
			}
			historyFrom = earlier.End
		}
		if plan.history == nil || historyFrom >= file.End {
			continue
		}
		if err := scanLines(logPath, file, historyFrom, file.End, func(line []byte) error {
			if session, ok := historyLine(line, plan.history.Since); ok {
				history.add(stagedHistoryLine(sent, line), session, plan.history.MaxBytes)
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	for _, line := range history.kept() {
		if err := out.write(line.data, line.session); err != nil {
			return nil, err
		}
	}
	result.Trimmed = history.trimmed
	if out.events == 0 {
		return result, RemoveBackfill(logPath)
	}
	if err := out.w.Flush(); err != nil {
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	if err := os.Rename(tmpName, result.Path); err != nil {
		return nil, fmt.Errorf("stage the session backfill: %w", err)
	}
	result.Events, result.Bytes, result.Sessions = out.events, out.bytes, len(out.sessions)
	return result, nil
}

// RemoveBackfill deletes the staged backfill file. Disconnect calls it so nothing is left staged
// for a forwarder that no longer exists.
func RemoveBackfill(logPath string) error {
	if logPath == "" {
		return nil
	}
	if err := os.Remove(BackfillLogPath(logPath)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// stagedWriter writes staged lines and counts them.
type stagedWriter struct {
	w        *bufio.Writer
	events   int
	bytes    int64
	sessions map[string]bool
}

func (s *stagedWriter) write(line []byte, session string) error {
	if _, err := s.w.Write(line); err != nil {
		return err
	}
	if err := s.w.WriteByte('\n'); err != nil {
		return err
	}
	s.events++
	s.bytes += int64(len(line)) + 1
	if session != "" {
		s.sessions[session] = true
	}
	return nil
}

type keptLine struct {
	data []byte
	// session is "<harness>\x00<id>", or "" when the line names none.
	session string
}

// historyLines keeps the newest session-store lines that fit in maxBytes (zero is no limit),
// dropping the oldest as newer ones come, so it never holds much more than that.
type historyLines struct {
	lines   []keptLine
	start   int
	bytes   int64
	trimmed bool
}

func (h *historyLines) add(line []byte, session string, maxBytes int64) {
	h.lines = append(h.lines, keptLine{data: line, session: session})
	h.bytes += int64(len(line)) + 1
	for maxBytes > 0 && h.bytes > maxBytes && h.start < len(h.lines) {
		h.bytes -= int64(len(h.lines[h.start].data)) + 1
		h.lines[h.start] = keptLine{}
		h.start++
		h.trimmed = true
	}
	if h.start > len(h.lines)/2 {
		h.lines = append(h.lines[:0], h.lines[h.start:]...)
		h.start = 0
	}
}

func (h *historyLines) kept() []keptLine { return h.lines[h.start:] }

type backfillLine struct {
	Timestamp string             `json:"timestamp"`
	Harness   schema.HarnessInfo `json:"harness"`
	Run       *schema.RunInfo    `json:"run"`
	Session   *struct {
		ID string `json:"id"`
	} `json:"session"`
}

func (l backfillLine) session() string {
	if l.Session == nil || l.Session.ID == "" {
		return ""
	}
	return asymptoteobserve.EventHarness(&schema.Event{Harness: l.Harness, Run: l.Run}) + "\x00" + l.Session.ID
}

// lineSession is the session a runtime log line belongs to, "" when it names none.
func lineSession(raw []byte) string {
	var line backfillLine
	if json.Unmarshal(raw, &line) != nil {
		return ""
	}
	return line.session()
}

// pollMarker is in every session-store line; a line without it is not read further.
var pollMarker = []byte(`"poll"`)

// historyLine reports whether raw is a session-store line at or after since (any time when since
// is zero), and the session it belongs to.
func historyLine(raw []byte, since time.Time) (string, bool) {
	if !bytes.Contains(raw, pollMarker) {
		return "", false
	}
	var line backfillLine
	if json.Unmarshal(raw, &line) != nil || line.Harness.CollectionMethod != schema.CollectionMethodPoll {
		return "", false
	}
	if !since.IsZero() {
		ts, err := schema.ParseTimestamp(line.Timestamp)
		if err != nil || ts.Before(since) {
			return "", false
		}
	}
	return line.session(), true
}

// stagedHistoryLine is line, a session-store line the connection stages as history, as the
// forwarder is to read it. A sweep marks a line event.repeat when another capture path reported the
// same prompt or call phase before it (writer.Repeats), and the forwarder drops a marked line
// because it sent that report. It did not here: the hook, export and plugin lines from before the
// connection stay local. So the mark stands only when the report the line repeats is among what
// Beacon Cloud has or is sent ahead of it (sent); otherwise the line is written as its writer would
// have written it unmarked (asymptoteobserve.UnmarkRepeat).
//
// The mark needs an exact match, which is what LogRepeats.RepeatsExactly answers. A reply that names
// its Stop reply only by its text, a prompt matched by its text and a nearby time, and a call of a
// reused id no uid names, have none: an earlier turn's
// "Done." in sent cannot be told from the Stop reply of this line's own turn, which may have stayed
// local. Those lines are always unmarked, so Beacon Cloud may get one twice after a reconnect;
// keeping the mark on such a match would send some of them never.
func stagedHistoryLine(sent *asymptoteobserve.LogRepeats, line []byte) []byte {
	if bytes.Contains(line, []byte(`"repeat":true`)) {
		var event asymptoteobserve.Event
		if json.Unmarshal(line, &event) == nil && event.Event.Repeat {
			event.Event.Repeat = false
			if !sent.RepeatsExactly(event) {
				if unmarked, ok := asymptoteobserve.UnmarkRepeat(line); ok {
					return unmarked
				}
			}
		}
	}
	return append([]byte(nil), line...)
}

// scanLines passes keep each line of file between the byte offsets from and to, which fall on line
// boundaries; the slice is only valid during the call. The file is found by its checksum, so a
// rotation since it was listed moves nothing; one rotated out of the log since has nothing left to
// read.
func scanLines(logPath string, file vectorcheckpoint.File, from, to int64, keep func(line []byte) error) error {
	f, err := vectorcheckpoint.Open(logPath, file)
	if err != nil || f == nil {
		return err
	}
	defer f.Close()
	return eachLine(io.NewSectionReader(f, from, to-from), keep)
}

// eachLine passes keep each non-empty line of r, as every reader of the log reads them
// (writer.EachLine): a line too long for any reader is skipped rather than aborting the staging,
// and an unfinished final line is left for the forwarder's live read. keep's error stops the read.
func eachLine(r io.Reader, keep func(line []byte) error) error {
	var keepErr error
	_, err := writer.EachLine(r, func(line []byte, _ int64, tooLong bool) bool {
		line = bytes.TrimSuffix(line, []byte("\r"))
		if tooLong || len(line) == 0 {
			return true
		}
		keepErr = keep(line)
		return keepErr == nil
	})
	if err != nil {
		return err
	}
	return keepErr
}
