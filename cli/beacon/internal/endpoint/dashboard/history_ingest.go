package dashboard

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/filelock"
)

// logFile is one file of a runtime log, opened during a snapshot.
type logFile struct {
	path    string
	archive int
	f       *os.File
	dev     uint64
	ino     uint64
	// head identifies the file's content: a hash of its first line. Together with the device and
	// inode it tells a rotated file apart from a new file that happens to reuse an inode.
	head string
	size int64
	// mod is the modification time, in nanoseconds: a log view tells a file rewritten in place to
	// the same size by it (logViewKey).
	mod int64
	// regular is false for a file that cannot be read again or measured -- a pipe or FIFO given as
	// a log path -- which is read once to its end (logRead).
	regular bool
}

func (lf logFile) key() string {
	return fmt.Sprintf("%d:%d:%s", lf.dev, lf.ino, lf.head)
}

type fileCheckpoint struct {
	// dev and ino are as the files table stores them, so the row can be addressed again.
	dev     int64
	ino     int64
	head    string
	offset  int64
	lines   int64
	size    int64
	archive int
}

// snapshotLogFiles opens the files of a runtime log that list names (eventSources, the local view
// the dashboard's readers read, or retainedSources, every file the rotation keeps, which the
// history store's catch-up reads), oldest first, while holding the writers' lock shared, so no
// rotation can land between listing the files and opening them. The files are read after the lock
// is released, each up to the size it had here, and a catch-up reads only what each gained since
// the last one.
func snapshotLogFiles(logPath string, list func(string) []eventSource) ([]logFile, error) {
	unlock := lockLogShared(logPath)
	defer unlock()
	var files []logFile
	for _, source := range oldestFirst(list(logPath)) {
		f, err := openLogFile(source.path)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			closeLogFiles(files)
			return nil, err
		}
		lf := logFile{path: source.path, archive: source.archive, f: f}
		info, err := f.Stat()
		if err == nil {
			lf.size = info.Size()
			lf.mod = info.ModTime().UnixNano()
			lf.regular = info.Mode().IsRegular()
			lf.dev, lf.ino, err = logFileIdentity(f)
		}
		// A pipe has no first line to read in place; it is read once, to its end (logRead).
		if err == nil && lf.regular {
			lf.head, err = readLogHead(f, lf.size)
		}
		if err != nil {
			_ = f.Close()
			closeLogFiles(files)
			return nil, err
		}
		files = append(files, lf)
	}
	return files, nil
}

func closeLogFiles(files []logFile) {
	for _, lf := range files {
		_ = lf.f.Close()
	}
}

// lockLogShared takes the lock Beacon's log writers hold while they append and rotate. A log
// without a lock file, or one this user cannot open, is read without it: a rotation racing the
// snapshot then costs at most a missed file, which the next catch-up picks up.
func lockLogShared(logPath string) func() {
	f, err := os.Open(logPath + ".lock")
	if err != nil {
		return func() {}
	}
	held, err := filelock.Shared(f)
	if err != nil {
		_ = f.Close()
		return func() {}
	}
	return func() {
		_ = held.Release()
		_ = f.Close()
	}
}

// readLogHead hashes the file's first complete line. An empty file, or one whose first line is
// still being written, has no head yet and is skipped until it does.
func readLogHead(f *os.File, size int64) (string, error) {
	if size == 0 {
		return "", nil
	}
	limit := size
	if limit > maxLogLineBytes+1 {
		limit = maxLogLineBytes + 1
	}
	reader := bufio.NewReader(io.NewSectionReader(f, 0, limit))
	line, err := reader.ReadBytes('\n')
	if err == io.EOF {
		if int64(len(line)) > maxLogLineBytes {
			// A first line longer than any event is identified by its prefix alone.
			sum := sha256.Sum256(line)
			return hex.EncodeToString(sum[:16]), nil
		}
		return "", nil
	}
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(line)
	return hex.EncodeToString(sum[:16]), nil
}

func (s *historyStore) loadCheckpoints(q queryer, sourceID int64) (map[string]fileCheckpoint, error) {
	rows, err := q.Query(`SELECT dev, ino, head, offset, lines, size, archive FROM files WHERE source_id = ?`, sourceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]fileCheckpoint{}
	for rows.Next() {
		var cp fileCheckpoint
		if err := rows.Scan(&cp.dev, &cp.ino, &cp.head, &cp.offset, &cp.lines, &cp.size, &cp.archive); err != nil {
			return nil, err
		}
		out[fmt.Sprintf("%d:%d:%s", uint64(cp.dev), uint64(cp.ino), cp.head)] = cp
	}
	return out, rows.Err()
}

// needsCatchUp reports whether the log holds anything the store has not read, or whether a file the
// store was reading has gone.
func needsCatchUp(files []logFile, checkpoints map[string]fileCheckpoint) bool {
	seen := map[string]bool{}
	for _, lf := range files {
		if lf.head == "" {
			continue
		}
		cp, ok := checkpoints[lf.key()]
		if !ok || cp.offset != lf.size {
			return true
		}
		seen[lf.key()] = true
	}
	for key := range checkpoints {
		if !seen[key] {
			return true
		}
	}
	return false
}

// catchUp appends whatever the log gained since the last catch-up, prunes what is past retention or
// over the size cap, and returns the log's source ID. With nothing to do it is a stat of each log
// file and two small queries. force runs a full pass regardless, for a settings change.
func (s *historyStore) catchUp(logPath string, progress func(done, total int64), force bool) (int64, error) {
	files, err := snapshotLogFiles(logPath, retainedSources)
	if err != nil {
		return 0, err
	}
	defer closeLogFiles(files)

	derivationCurrent, err := s.derivationCurrent()
	if err != nil {
		return 0, err
	}
	sourceID, err := s.sourceID(s.db, logPath, false)
	if err != nil && err != sql.ErrNoRows {
		return 0, err
	}
	if sourceID != 0 && derivationCurrent && !force {
		checkpoints, err := s.loadCheckpoints(s.db, sourceID)
		if err != nil {
			return 0, err
		}
		expired, err := s.hasExpiredTraces(time.Now())
		if err != nil {
			return 0, err
		}
		if !needsCatchUp(files, checkpoints) && !expired {
			return sourceID, nil
		}
	}

	unlock, err := s.lockExclusive()
	if err != nil {
		return 0, err
	}
	defer unlock()
	retentionDays := s.metaInt("retention_days", defaultHistoryRetentionDays)
	maxBytes := s.metaInt("max_bytes", defaultHistoryMaxBytes)
	// Re-read under the lock: another process may have caught up, or rebuilt, while this one
	// waited for it.
	if derivationCurrent, err = s.derivationCurrent(); err != nil {
		return 0, err
	}

	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if !derivationCurrent {
		if err := rebuildHistoryDerived(tx); err != nil {
			return 0, fmt.Errorf("rebuild local history: %w", err)
		}
	}
	sourceID, err = s.sourceID(tx, logPath, true)
	if err != nil {
		return 0, err
	}
	checkpoints, err := s.loadCheckpoints(tx, sourceID)
	if err != nil {
		return 0, err
	}

	pass, err := newHistoryPass(tx, sourceID)
	if err != nil {
		return 0, err
	}
	defer pass.close()
	phases, err := newHistoryPhases(tx, sourceID)
	if err != nil {
		return 0, err
	}
	defer phases.close()
	pass.phases = phases

	var total, done int64
	for _, lf := range files {
		if cp, ok := checkpoints[lf.key()]; ok && cp.offset <= lf.size {
			total += lf.size - cp.offset
		} else {
			total += lf.size
		}
	}
	seen := map[string]bool{}
	for _, lf := range files {
		if lf.head == "" {
			continue
		}
		key := lf.key()
		seen[key] = true
		cp := checkpoints[key]
		if cp.archive != lf.archive && cp.offset > 0 && cp.offset <= lf.size {
			if err := relabelIDlessEvents(tx, sourceID, lf); err != nil {
				return 0, err
			}
		}
		if cp.offset > lf.size {
			// Shorter than what was read from it: not the file the checkpoint describes.
			cp = fileCheckpoint{}
		}
		start := cp.offset
		offset, lines, err := pass.ingestFile(lf, cp.offset, cp.lines, func(n int64) {
			if progress != nil {
				progress(done+n, total)
			}
		})
		if err != nil {
			return 0, err
		}
		done += offset - start
		if _, err := tx.Exec(`INSERT INTO files (source_id, dev, ino, head, offset, lines, size, archive) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (source_id, dev, ino, head) DO UPDATE SET offset = excluded.offset, lines = excluded.lines, size = excluded.size, archive = excluded.archive`,
			sourceID, int64(lf.dev), int64(lf.ino), lf.head, offset, lines, lf.size, lf.archive); err != nil {
			return 0, err
		}
	}
	// A file leaves the log when rotation deletes the oldest archive. An archive read to its end
	// leaving is normal. A file that was the live log at the last catch-up and is gone now went
	// through every archive slot in between, so the log rotated past the store and whatever was
	// written to that file after it was read, and to any file created and deleted since, is lost.
	// Its size is unknown, so it is counted as a gap; unread bytes known at the last catch-up are
	// added to gap_bytes as a lower bound.
	var gaps, gap int64
	for key, cp := range checkpoints {
		if seen[key] {
			continue
		}
		if cp.size > cp.offset {
			gap += cp.size - cp.offset
		}
		if cp.archive == 0 || cp.size > cp.offset {
			gaps++
		}
		if _, err := tx.Exec(`DELETE FROM files WHERE source_id = ? AND dev = ? AND ino = ? AND head = ?`, sourceID, cp.dev, cp.ino, cp.head); err != nil {
			return 0, err
		}
	}
	if gaps > 0 {
		if _, err := tx.Exec(`UPDATE sources SET gaps = gaps + ?, gap_bytes = gap_bytes + ? WHERE id = ?`, gaps, gap, sourceID); err != nil {
			return 0, err
		}
	}
	if err := pass.flush(); err != nil {
		return 0, err
	}
	pruned, err := pruneHistory(tx, time.Now(), retentionDays, maxBytes)
	if err != nil {
		return 0, err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := tx.Exec(`INSERT INTO meta (key, value) VALUES ('indexed_at', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, now); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	// A prune or a rebuild leaves free pages: hand them back to the file system, so the cap bounds
	// the file on disk.
	if pruned || !derivationCurrent {
		_, _ = s.db.Exec(`PRAGMA incremental_vacuum`)
	}
	if pruned || !derivationCurrent || done > 4<<20 {
		// A large catch-up leaves a write-ahead log as large as what it wrote, and the database
		// file only shrinks after a vacuum once the log is folded into it.
		_, _ = s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	}
	return sourceID, nil
}

// historyCheckpointEvery is how often, in events, a trace's running aggregate is saved. An event
// that arrives after later ones -- an OpenTelemetry batch lands seconds after the hook events it
// precedes -- belongs earlier in its trace, and the summary is refolded from the last checkpoint
// before it rather than from the start of a trace that may hold tens of thousands of events.
// A var only so tests can reach the checkpoint paths with a short trace.
var historyCheckpointEvery = 256

// historyPass is one catch-up's worth of appends. New events are stored as they are read, and
// each trace's summary is brought up to date when the pass flushes.
type historyPass struct {
	tx       *sql.Tx
	sourceID int64
	pending  map[string][]*historyEvent
	pendingN int
	// dirty is the phases a report joined since the last flush, which settle merges again; refold
	// is, per trace, the earliest place a phase left or changed, which its fold starts from.
	dirty       map[int64]bool
	refold      map[string]int
	insertEvent *sql.Stmt
	insertFTS   *sql.Stmt
	updateSeq   *sql.Stmt
	// phases places the lines read into phases and stores them as reports. A rebuild's passes read
	// no lines and have none.
	phases *historyPhases
}

// historyFlushEvery bounds how many new events a pass holds in memory before folding them in.
const historyFlushEvery = 4096

func newHistoryPass(tx *sql.Tx, sourceID int64) (*historyPass, error) {
	insertEvent, err := tx.Prepare(`INSERT INTO events (id, source_id, record_id, idless, trace_key, seq, event_type, event_id, ts_ns,
			ord_ts, ord_seq, span_id, parent_span_id, otel_trace_id, span_name, hay)
		VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return nil, err
	}
	insertFTS, err := tx.Prepare(`INSERT INTO event_fts (rowid, hay) VALUES (?, ?)`)
	if err != nil {
		_ = insertEvent.Close()
		return nil, err
	}
	updateSeq, err := tx.Prepare(`UPDATE events SET seq = ? WHERE id = ?`)
	if err != nil {
		_ = insertEvent.Close()
		_ = insertFTS.Close()
		return nil, err
	}
	return &historyPass{
		tx:          tx,
		sourceID:    sourceID,
		pending:     map[string][]*historyEvent{},
		dirty:       map[int64]bool{},
		refold:      map[string]int{},
		insertEvent: insertEvent,
		insertFTS:   insertFTS,
		updateSeq:   updateSeq,
	}, nil
}

func (p *historyPass) close() {
	_ = p.insertEvent.Close()
	_ = p.insertFTS.Close()
	_ = p.updateSeq.Close()
}

// ingestFile reads the lines from offset to the file's snapshot size, as every reader of the log
// reads them (eachLine): a final line without a newline is one another process is still writing,
// and is left for the next catch-up, unless it is a whole event.
func (p *historyPass) ingestFile(lf logFile, offset, lines int64, progress func(int64)) (int64, int64, error) {
	source := eventSource{path: lf.path, archive: lf.archive}
	key := lf.key()
	var addErr error
	read, err := eachLine(io.NewSectionReader(lf.f, offset, lf.size-offset), maxLogLineBytes, func(line []byte, at int64, tooLong bool) bool {
		lines++
		if progress != nil && lines%2000 == 0 {
			progress(at)
		}
		trimmed := bytes.TrimSpace(line)
		if tooLong || len(trimmed) == 0 {
			return true
		}
		var event schema.Event
		if json.Unmarshal(trimmed, &event) != nil {
			return true
		}
		normalizeDashboardEvent(&event)
		record := EventRecord{ID: source.lineID(int(lines)), Line: int(lines), Event: event, Raw: trimmed}
		addErr = p.add(key, offset+at, record)
		return addErr == nil
	})
	if err == nil {
		err = addErr
	}
	if err != nil {
		return 0, 0, err
	}
	if progress != nil {
		progress(read)
	}
	return offset + read, lines, nil
}

// historyRow is what the store derives from one phase, apart from its place in the trace.
type historyRow struct {
	traceKey     string
	eventType    string
	eventID      string
	tsNS         int64
	order        asymptoteobserve.OrderKey
	spanID       string
	parentSpanID string
	otelTraceID  string
	spanName     string
	hay          string
}

// deriveRow computes a phase's trace and every derived column the way the JSONL path would, from
// the phase as ReadEvents lists it and its reports. The event number is not among them: it is the
// phase's place in its trace, set when the trace folds.
func deriveRow(record EventRecord, reports []schema.Event) historyRow {
	event := record.Event
	te := traceEventFromRecord(record, 0)
	row := historyRow{
		traceKey:  asymptoteobserve.TraceProjectionID(event),
		eventType: te.Type,
		eventID:   te.ID,
		tsNS:      timeKey(event.Timestamp),
		order:     asymptoteobserve.NewOrderKey(event.Timestamp, event.Sequence, 0),
		hay:       strings.ToLower(tracePhaseHaystack(te, reports)),
	}
	if te.Trace != nil && te.Trace.SpanID != "" {
		row.spanID = te.Trace.SpanID
		row.parentSpanID = te.Trace.ParentSpanID
		row.otelTraceID = te.Trace.ID
		row.spanName = asymptoteobserve.FirstNonEmpty(te.Summary, te.Title, te.Action)
	}
	return row
}

// add stores a line read from the log: as a report of the phase it starts or joins. A line that
// starts a phase is that phase's events row, queued for its trace's fold; one that joins a phase
// leaves the phase to be merged again (settle).
func (p *historyPass) add(fileKey string, offset int64, record EventRecord) error {
	if held, err := p.phases.holds(fileKey, offset); err != nil || held {
		// Already stored: a checkpoint lost after a crash re-reads lines the store has.
		return err
	}
	stored, err := storedLine(record.Raw)
	if err != nil {
		return err
	}
	report, err := p.phases.add(fileKey, offset, record.Line, record.Event, compressLine(stored))
	if err != nil {
		return err
	}
	if !report.starts {
		p.dirty[report.phase] = true
	} else {
		reports := []schema.Event{record.Event}
		phase := newHistoryEvent(report.phase, 0, record.ID, report.place, reports)
		row := deriveRow(phase.record, reports)
		idless := 0
		if record.Event.Event.ID == "" {
			idless = 1
		}
		if _, err := p.insertEvent.Exec(report.phase, p.sourceID, record.ID, idless, row.traceKey, row.eventType, row.eventID, row.tsNS,
			row.order.Time, int64(row.order.Sequence), row.spanID, row.parentSpanID, row.otelTraceID, row.spanName, row.hay); err != nil {
			return err
		}
		if _, err := p.insertFTS.Exec(report.phase, row.hay); err != nil {
			return err
		}
		p.pending[row.traceKey] = append(p.pending[row.traceKey], phase)
	}
	p.pendingN++
	if p.pendingN >= historyFlushEvery {
		return p.flush()
	}
	return nil
}

// flush merges again the phases a report joined, folds every pending phase into its trace and
// refolds every trace a phase left or changed in, and writes back what placing the pass's lines
// changed.
func (p *historyPass) flush() error {
	if err := p.settle(); err != nil {
		return err
	}
	keys := make([]string, 0, len(p.pending)+len(p.refold))
	for key := range p.pending {
		keys = append(keys, key)
	}
	for key := range p.refold {
		if _, ok := p.pending[key]; !ok {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		if err := p.foldTrace(key, p.pending[key], p.refold[key]); err != nil {
			return err
		}
	}
	p.pending = map[string][]*historyEvent{}
	p.refold = map[string]int{}
	p.pendingN = 0
	if p.phases != nil {
		return p.phases.state.flush()
	}
	return nil
}

// settle merges again every phase a report joined since the last flush, from every report the
// store now holds of it, and rewrites its events row and search text. A merged phase can take an
// earlier timestamp, other text, or another trace (the session's, once a report of it names one),
// so it is folded again: taken out of the trace it was folded into, which refolds from where it
// was, and queued for the trace it now projects to.
func (p *historyPass) settle() error {
	ids := make([]int64, 0, len(p.dirty))
	for id := range p.dirty {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for _, id := range ids {
		var oldKey, oldHay string
		var oldSeq int
		if err := p.tx.QueryRow(`SELECT trace_key, seq, hay FROM events WHERE id = ?`, id).Scan(&oldKey, &oldSeq, &oldHay); err != nil {
			return err
		}
		loaded, err := loadHistoryPhases(p.tx, `e.id = ?`, id)
		if err != nil {
			return err
		}
		phase := loaded[0]
		row := deriveRow(phase.record, phase.reports)
		if _, err := p.tx.Exec(`UPDATE events SET trace_key = ?, seq = 0, event_type = ?, event_id = ?, ts_ns = ?, ord_ts = ?, ord_seq = ?,
			span_id = ?, parent_span_id = ?, otel_trace_id = ?, span_name = ?, hay = ? WHERE id = ?`,
			row.traceKey, row.eventType, row.eventID, row.tsNS, row.order.Time, int64(row.order.Sequence),
			row.spanID, row.parentSpanID, row.otelTraceID, row.spanName, row.hay, id); err != nil {
			return err
		}
		if _, err := p.tx.Exec(`INSERT INTO event_fts (event_fts, rowid, hay) VALUES ('delete', ?, ?)`, id, oldHay); err != nil {
			return err
		}
		if _, err := p.insertFTS.Exec(id, row.hay); err != nil {
			return err
		}
		if oldSeq > 0 {
			if from, ok := p.refold[oldKey]; !ok || oldSeq < from {
				p.refold[oldKey] = oldSeq
			}
		} else {
			// Not folded yet: it was read this pass, and waits in its old trace's queue.
			queued := p.pending[oldKey][:0]
			for _, ev := range p.pending[oldKey] {
				if ev.id != id {
					queued = append(queued, ev)
				}
			}
			if len(queued) == 0 {
				delete(p.pending, oldKey)
			} else {
				p.pending[oldKey] = queued
			}
		}
		phase.seq = 0
		p.pending[row.traceKey] = append(p.pending[row.traceKey], phase)
	}
	p.dirty = map[int64]bool{}
	return nil
}

type historyTraceState struct {
	id        int64
	exists    bool
	count     int
	aggregate string
	hay       string
}

func (p *historyPass) traceState(traceKey string) (historyTraceState, error) {
	var state historyTraceState
	err := p.tx.QueryRow(`SELECT id, event_count, aggregate, hay FROM traces WHERE source_id = ? AND trace_key = ?`, p.sourceID, traceKey).
		Scan(&state.id, &state.count, &state.aggregate, &state.hay)
	if err == sql.ErrNoRows {
		return historyTraceState{}, nil
	}
	state.exists = err == nil
	return state, err
}

// foldTrace places new events in their trace and brings the trace's summary up to date. from is
// the earliest place a phase left the trace or changed in it, 0 when none did. New events that all
// sort after the trace's last event are folded onto its stored aggregate. Otherwise the trace is
// refolded from the last checkpoint before the earliest of them and from, renumbering the events
// after it; a trace no event is left in is deleted.
func (p *historyPass) foldTrace(traceKey string, added []*historyEvent, from int) error {
	sort.Slice(added, func(i, j int) bool { return added[i].order.Compare(added[j].order) < 0 })
	state, err := p.traceState(traceKey)
	if err != nil {
		return err
	}
	if !state.exists && len(added) == 0 {
		return nil
	}
	var agg *traceFold
	base := 0
	var existing []*historyEvent
	// carried is the stored fold when its token total still holds: the total is recounted from
	// the reports of the trace a token total counts only when a report that could move it arrived
	// (tokenTotalMoves) or a phase left or changed in the trace (from).
	var carried *traceFold
	if state.exists {
		stored, err := decodeTraceAggregate(state.aggregate)
		if err != nil {
			return err
		}
		if from == 0 {
			var reports []schema.Event
			for _, ev := range added {
				reports = append(reports, ev.reports...)
			}
			if !tokenTotalMoves(reports, stored.liveStarts) {
				carried = stored
			}
		}
		position := state.count + 1
		if len(added) > 0 {
			if position, err = p.insertionPoint(traceKey, added[0].order); err != nil {
				return err
			}
		}
		if from > 0 && from < position {
			position = from
		}
		if position > state.count {
			// Folding moves only the builder and the staleness, so the carried token total, read
			// before the fold, is the stored one.
			agg = stored
			base = state.count
		} else {
			var checkpoint string
			err := p.tx.QueryRow(`SELECT seq, state FROM trace_checkpoints WHERE source_id = ? AND trace_key = ? AND seq < ? ORDER BY seq DESC LIMIT 1`,
				p.sourceID, traceKey, position).Scan(&base, &checkpoint)
			switch {
			case err == sql.ErrNoRows:
				base = 0
			case err != nil:
				return err
			default:
				if agg, err = decodeTraceAggregate(checkpoint); err != nil {
					return err
				}
			}
			if _, err := p.tx.Exec(`DELETE FROM trace_checkpoints WHERE source_id = ? AND trace_key = ? AND seq > ?`, p.sourceID, traceKey, base); err != nil {
				return err
			}
			if existing, err = p.storedEvents(traceKey, base); err != nil {
				return err
			}
		}
	}
	folder := &traceFolder{pass: p, traceKey: traceKey, agg: agg, seq: base}
	i, j := 0, 0
	for i < len(existing) || j < len(added) {
		var next *historyEvent
		if j >= len(added) || (i < len(existing) && existing[i].order.Compare(added[j].order) < 0) {
			next = existing[i]
			i++
		} else {
			next = added[j]
			j++
		}
		if err := folder.fold(next); err != nil {
			return err
		}
	}
	if folder.agg == nil {
		// Every event the trace had moved to another.
		for _, stmt := range []struct {
			query string
			args  []any
		}{
			{`INSERT INTO trace_fts (trace_fts, rowid, hay) VALUES ('delete', ?, ?)`, []any{state.id, state.hay}},
			{`DELETE FROM traces WHERE id = ?`, []any{state.id}},
			{`DELETE FROM trace_checkpoints WHERE source_id = ? AND trace_key = ?`, []any{p.sourceID, traceKey}},
		} {
			if _, err := p.tx.Exec(stmt.query, stmt.args...); err != nil {
				return err
			}
		}
		return nil
	}
	return folder.finish(state, carried)
}

// insertionPoint is where an event with the given order lands among the trace's stored events:
// one past the last stored event that sorts before it. Late events land near the end, so the scan
// runs backwards from there.
func (p *historyPass) insertionPoint(traceKey string, order asymptoteobserve.OrderKey) (int, error) {
	rows, err := p.tx.Query(`SELECT seq, ord_ts, ord_seq, id FROM events WHERE source_id = ? AND trace_key = ? AND seq > 0 ORDER BY seq DESC`, p.sourceID, traceKey)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var seq int
		var stored asymptoteobserve.OrderKey
		var ordSeq int64
		if err := rows.Scan(&seq, &stored.Time, &ordSeq, &stored.Position); err != nil {
			return 0, err
		}
		stored.Sequence = uint64(ordSeq)
		if stored.Compare(order) < 0 {
			return seq + 1, rows.Err()
		}
	}
	return 1, rows.Err()
}

// storedEvents loads the trace's events after position base, in order, to be refolded. A phase
// taken out of the trace to be folded again (settle) is numbered 0, and is not among them.
func (p *historyPass) storedEvents(traceKey string, base int) ([]*historyEvent, error) {
	return loadHistoryPhases(p.tx, `e.source_id = ? AND e.trace_key = ? AND e.seq > ?`, p.sourceID, traceKey, base)
}

func decodeStoredEvent(compressed []byte) (schema.Event, error) {
	raw, err := decompressLine(compressed)
	if err != nil {
		return schema.Event{}, err
	}
	var event schema.Event
	if err := json.Unmarshal(raw, &event); err != nil {
		return schema.Event{}, err
	}
	normalizeDashboardEvent(&event)
	return event, nil
}

// traceFolder runs readTraceAggregates' fold over one trace's events in order, numbering them,
// saving a checkpoint every historyCheckpointEvery events, and writing the summary at the end.
type traceFolder struct {
	pass     *historyPass
	traceKey string
	agg      *traceFold
	seq      int
}

func (f *traceFolder) fold(ev *historyEvent) error {
	f.seq++
	if f.agg == nil {
		f.agg = newTraceFold(f.traceKey, ev.record.Event)
	}
	te := traceEventFromRecord(ev.record, f.seq)
	f.agg.fold(ev.record.Event, te)
	if ev.seq != f.seq {
		if _, err := f.pass.updateSeq.Exec(f.seq, ev.id); err != nil {
			return err
		}
		ev.seq = f.seq
	}
	if f.seq%historyCheckpointEvery == 0 {
		state, err := json.Marshal(f.agg.state())
		if err != nil {
			return err
		}
		if _, err := f.pass.tx.Exec(`INSERT INTO trace_checkpoints (source_id, trace_key, seq, state) VALUES (?, ?, ?, ?)
			ON CONFLICT (source_id, trace_key, seq) DO UPDATE SET state = excluded.state`, f.pass.sourceID, f.traceKey, f.seq, string(state)); err != nil {
			return err
		}
	}
	return nil
}

// finish writes the trace's summary. carried is the stored fold whose token total still holds, or
// nil when the total is to be counted again from the reports of the trace it counts.
func (f *traceFolder) finish(previous historyTraceState, carried *traceFold) error {
	p := f.pass
	if carried != nil {
		f.agg.tokens, f.agg.liveStarts = carried.tokens, carried.liveStarts
	} else {
		reports, err := p.traceTokenReports(f.traceKey)
		if err != nil {
			return err
		}
		f.agg.tokens, f.agg.liveStarts = TraceTokenUsage(reports), liveCaptureStarts(reports)
	}
	summary := f.agg.summary()
	hay := strings.ToLower(traceSummaryHaystack(summary))
	state, err := json.Marshal(f.agg.state())
	if err != nil {
		return err
	}
	updated := timeKey(summary.UpdatedAt)
	retain := updated
	if retain <= math.MinInt64+1 {
		retain = time.Now().UnixNano()
	}
	if previous.exists {
		if _, err := p.tx.Exec(`INSERT INTO trace_fts (trace_fts, rowid, hay) VALUES ('delete', ?, ?)`, previous.id, previous.hay); err != nil {
			return err
		}
		if _, err := p.tx.Exec(`UPDATE traces SET started_ns = ?, updated_ns = ?, retain_ns = ?, state = ?, visibility = ?, event_count = ?, aggregate = ?, hay = ? WHERE id = ?`,
			timeKey(summary.StartedAt), updated, retain, summary.Sharing.State, summary.Sharing.Visibility, f.seq, string(state), hay, previous.id); err != nil {
			return err
		}
		_, err := p.tx.Exec(`INSERT INTO trace_fts (rowid, hay) VALUES (?, ?)`, previous.id, hay)
		return err
	}
	result, err := p.tx.Exec(`INSERT INTO traces (source_id, trace_key, started_ns, updated_ns, retain_ns, state, visibility, event_count, aggregate, hay) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.sourceID, f.traceKey, timeKey(summary.StartedAt), updated, retain, summary.Sharing.State, summary.Sharing.Visibility, f.seq, string(state), hay)
	if err != nil {
		return err
	}
	id, err := result.LastInsertId()
	if err != nil {
		return err
	}
	_, err = p.tx.Exec(`INSERT INTO trace_fts (rowid, hay) VALUES (?, ?)`, id, hay)
	return err
}

// traceTokenReports is every report the store holds of the trace's phases that a token total
// counts (reports.counts_tokens), in the order they were written: report rows are stored in log
// order, so row order is that order. The total counted from these is the total counted from every
// report (countsTowardTokens), and a live session's catch-up, which recounts on nearly every poll,
// decodes only these rather than every report of the trace.
func (p *historyPass) traceTokenReports(traceKey string) ([]schema.Event, error) {
	rows, err := p.tx.Query(`SELECT r.line FROM events e JOIN reports r ON r.event_row = e.id AND r.counts_tokens = 1
		WHERE e.source_id = ? AND e.trace_key = ? AND e.seq > 0 ORDER BY r.id`, p.sourceID, traceKey)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var reports []schema.Event
	for rows.Next() {
		var line []byte
		if err := rows.Scan(&line); err != nil {
			return nil, err
		}
		event, err := decodeStoredEvent(line)
		if err != nil {
			return nil, err
		}
		reports = append(reports, event)
	}
	return reports, rows.Err()
}

// The aggregate column and trace checkpoints hold traceAggregateState: a trace's running state
// between catch-ups (asymptoteobserve.TraceBuilderState, the summary before Summary() finishes it
// and what finishing and the next fold read), its sharing staleness and its token total.
// Finishing works on a copy, so reading a summary never feeds back into the running state.
func decodeTraceAggregate(raw string) (*traceFold, error) {
	var state traceAggregateState
	if err := json.Unmarshal([]byte(raw), &state); err != nil {
		return nil, err
	}
	return &traceFold{builder: asymptoteobserve.RestoreTraceBuilder(state.TraceBuilderState), stale: state.traceStaleness, tokens: state.TokenUsage, liveStarts: state.LiveStarts}, nil
}

func finishedSummaryFromState(raw string) (TraceSummaryV1, error) {
	agg, err := decodeTraceAggregate(raw)
	if err != nil {
		return TraceSummaryV1{}, err
	}
	return agg.summary(), nil
}

// rebuildHistoryDerived places every stored report into its phase again and recomputes every
// derived column, the search index and the summaries, for a store written under older rules. It
// reads the store alone: nothing is read again from the log, and nothing the store holds is lost.
func rebuildHistoryDerived(tx *sql.Tx) error {
	for _, stmt := range []string{
		`INSERT INTO trace_fts (trace_fts) VALUES ('delete-all')`,
		`DELETE FROM traces`,
		`DELETE FROM trace_checkpoints`,
	} {
		if _, err := tx.Exec(stmt); err != nil {
			return err
		}
	}
	rows, err := tx.Query(`SELECT DISTINCT source_id FROM reports ORDER BY source_id`)
	if err != nil {
		return err
	}
	var sources []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		sources = append(sources, id)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, sourceID := range sources {
		if err := replayHistoryReports(tx, sourceID); err != nil {
			return err
		}
	}
	// The search index is the phases' new haystacks.
	if _, err := tx.Exec(`INSERT INTO event_fts (event_fts) VALUES ('rebuild')`); err != nil {
		return err
	}
	// Then every trace folded from its first event.
	rows, err = tx.Query(`SELECT DISTINCT source_id, trace_key FROM events ORDER BY source_id, trace_key`)
	if err != nil {
		return err
	}
	type traceRef struct {
		sourceID int64
		traceKey string
	}
	var traces []traceRef
	for rows.Next() {
		var ref traceRef
		if err := rows.Scan(&ref.sourceID, &ref.traceKey); err != nil {
			rows.Close()
			return err
		}
		traces = append(traces, ref)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, ref := range traces {
		pass, err := newHistoryPass(tx, ref.sourceID)
		if err != nil {
			return err
		}
		events, err := pass.storedEventsInOrder(ref.traceKey)
		if err == nil && len(events) > 0 {
			folder := &traceFolder{pass: pass, traceKey: ref.traceKey}
			for _, ev := range events {
				if err = folder.fold(ev); err != nil {
					break
				}
			}
			if err == nil {
				err = folder.finish(historyTraceState{}, nil)
			}
		}
		pass.close()
		if err != nil {
			return err
		}
	}
	for key, version := range historyDerivationVersions {
		if _, err := tx.Exec(`INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
			key, strconv.FormatInt(version, 10)); err != nil {
			return err
		}
	}
	return nil
}

// replayHistoryReports places a source's stored reports into phases again, in log order, with a
// new projector, as a catch-up reading the whole log under the current rules would. A phase whose
// first report is still first keeps its events row and that row's record ID; a report that now
// starts a phase gets a row; a row whose report now joins another phase is deleted. Every report
// is kept.
func replayHistoryReports(tx *sql.Tx, sourceID int64) error {
	for _, table := range []string{"phase_keys", "phase_calls", "phase_deliveries"} {
		if _, err := tx.Exec(`DELETE FROM `+table+` WHERE source_id = ?`, sourceID); err != nil {
			return err
		}
	}
	archives, err := historyFileArchives(tx, sourceID)
	if err != nil {
		return err
	}
	phases, err := newHistoryPhases(tx, sourceID)
	if err != nil {
		return err
	}
	defer phases.close()
	// A report that starts a phase gets an events row; what is derived from the phase is written
	// once every report is placed (rederiveHistoryEvents).
	start, err := tx.Prepare(`INSERT INTO events (id, source_id, record_id, idless, trace_key, seq, event_type, event_id, ts_ns, ord_ts, ord_seq, hay)
		VALUES (?, ?, ?, ?, '', 0, '', '', 0, 0, 0, '') ON CONFLICT (id) DO NOTHING`)
	if err != nil {
		return err
	}
	defer start.Close()
	type stored struct {
		id       int64
		fileKey  string
		lineNo   sql.NullInt64
		line     []byte
		recordID sql.NullString
	}
	var last int64
	for {
		rows, err := tx.Query(`SELECT r.id, r.file_key, r.line_no, r.line, e.record_id FROM reports r LEFT JOIN events e ON e.id = r.id
			WHERE r.source_id = ? AND r.id > ? ORDER BY r.id LIMIT 2000`, sourceID, last)
		if err != nil {
			return err
		}
		var batch []stored
		for rows.Next() {
			var row stored
			if err := rows.Scan(&row.id, &row.fileKey, &row.lineNo, &row.line, &row.recordID); err != nil {
				rows.Close()
				return err
			}
			batch = append(batch, row)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if len(batch) == 0 {
			break
		}
		for _, row := range batch {
			last = row.id
			event, err := decodeStoredEvent(row.line)
			if err != nil {
				return err
			}
			r := placed{report: row.id, place: phases.projector.Place(event), tokens: countsTowardTokens(event)}
			if r.place.Repeat {
				r.phase = phases.state.phaseRow(r.place.Key)
			}
			if r.phase == 0 {
				r.phase, r.starts = row.id, true
				if !row.recordID.Valid {
					// A report that starts a phase for the first time: named by its place in the log
					// where its file and line are known.
					recordID := ""
					if archive, ok := archives[row.fileKey]; ok && row.lineNo.Valid {
						recordID = eventSource{archive: archive}.lineID(int(row.lineNo.Int64))
					}
					idless := 0
					if event.Event.ID == "" {
						idless = 1
					}
					if _, err := start.Exec(row.id, sourceID, recordID, idless); err != nil {
						return err
					}
				}
			}
			if err := phases.place(r); err != nil {
				return err
			}
		}
		if err := phases.state.flush(); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM events WHERE source_id = ? AND NOT EXISTS (SELECT 1 FROM reports r WHERE r.id = events.id AND r.event_row = r.id)`, sourceID); err != nil {
		return err
	}
	return rederiveHistoryEvents(tx, sourceID)
}

// rederiveHistoryEvents writes every derived column of a source's phases from their reports as
// placed now, unnumbered until their traces are folded again.
func rederiveHistoryEvents(tx *sql.Tx, sourceID int64) error {
	update, err := tx.Prepare(`UPDATE events SET trace_key = ?, seq = 0, event_type = ?, event_id = ?, ts_ns = ?, ord_ts = ?, ord_seq = ?,
		span_id = ?, parent_span_id = ?, otel_trace_id = ?, span_name = ?, hay = ? WHERE id = ?`)
	if err != nil {
		return err
	}
	defer update.Close()
	var last int64
	for {
		loaded, err := loadHistoryPhases(tx, `e.id IN (SELECT id FROM events WHERE source_id = ? AND id > ? ORDER BY id LIMIT 1000)`, sourceID, last)
		if err != nil {
			return err
		}
		if len(loaded) == 0 {
			return nil
		}
		for _, phase := range loaded {
			last = max(last, phase.id)
			row := deriveRow(phase.record, phase.reports)
			if _, err := update.Exec(row.traceKey, row.eventType, row.eventID, row.tsNS, row.order.Time, int64(row.order.Sequence),
				row.spanID, row.parentSpanID, row.otelTraceID, row.spanName, row.hay, phase.id); err != nil {
				return err
			}
		}
	}
}

// historyFileArchives is the archive number of each of a source's files still in its log, by file
// key.
func historyFileArchives(tx *sql.Tx, sourceID int64) (map[string]int, error) {
	rows, err := tx.Query(`SELECT dev, ino, head, archive FROM files WHERE source_id = ?`, sourceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var dev, ino int64
		var head string
		var archive int
		if err := rows.Scan(&dev, &ino, &head, &archive); err != nil {
			return nil, err
		}
		out[fmt.Sprintf("%d:%d:%s", uint64(dev), uint64(ino), head)] = archive
	}
	return out, rows.Err()
}

// storedEventsInOrder loads every event of a trace in trace order, for a rebuild.
func (p *historyPass) storedEventsInOrder(traceKey string) ([]*historyEvent, error) {
	out, err := loadHistoryPhases(p.tx, `e.source_id = ? AND e.trace_key = ?`, p.sourceID, traceKey)
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].order.Compare(out[j].order) < 0 })
	return out, nil
}

// pruneHistory drops whole traces: first those whose last event is older than the retention
// period, then the oldest until the store fits its size cap. A trace is never cut in part, so the
// event numbers of what remains do not move.
func pruneHistory(tx *sql.Tx, now time.Time, retentionDays, maxBytes int64) (bool, error) {
	pruned := false
	cutoff := retentionCutoff(now, retentionDays)
	expired, err := historyTraceRows(tx, `SELECT id, source_id, trace_key FROM traces WHERE retain_ns < ? ORDER BY retain_ns`, cutoff)
	if err != nil {
		return false, err
	}
	for _, row := range expired {
		if err := deleteHistoryTrace(tx, row); err != nil {
			return false, err
		}
		pruned = true
	}
	// Over the cap, drop the oldest traces until the store is back to four fifths of it, so pruning
	// runs once per fifth of the cap rather than on every catch-up. Deleted rows leave markers in
	// the search index until its segments merge, so the index is merged once after the deletes;
	// the freed pages go back to the file system when the caller vacuums after commit.
	for attempt := 0; attempt < 4; attempt++ {
		used, err := historyUsedBytes(tx)
		if err != nil {
			return false, err
		}
		if used <= maxBytes {
			return pruned, nil
		}
		var totalEvents int64
		if err := tx.QueryRow(`SELECT COALESCE(SUM(event_count), 0) FROM traces`).Scan(&totalEvents); err != nil {
			return false, err
		}
		if totalEvents == 0 {
			return pruned, nil
		}
		// Events are most of the store, so a trace's share of the events estimates its share of the
		// bytes.
		excess := used - maxBytes/5*4
		eventsToFree := int64(math.Ceil(float64(excess) / float64(used) * float64(totalEvents)))
		oldest, err := historyOldestTraces(tx, eventsToFree)
		if err != nil {
			return false, err
		}
		if len(oldest) == 0 {
			return pruned, nil
		}
		for _, row := range oldest {
			if err := deleteHistoryTrace(tx, row); err != nil {
				return false, err
			}
		}
		pruned = true
		for _, stmt := range []string{
			`INSERT INTO event_fts (event_fts) VALUES ('optimize')`,
			`INSERT INTO trace_fts (trace_fts) VALUES ('optimize')`,
		} {
			if _, err := tx.Exec(stmt); err != nil {
				return false, err
			}
		}
	}
	return pruned, nil
}

// historyOldestTraces returns the oldest traces holding at least events events between them.
func historyOldestTraces(tx *sql.Tx, events int64) ([]historyTraceRow, error) {
	rows, err := tx.Query(`SELECT id, source_id, trace_key, event_count FROM traces ORDER BY retain_ns, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []historyTraceRow
	var total int64
	for total < events && rows.Next() {
		var row historyTraceRow
		var count int64
		if err := rows.Scan(&row.id, &row.sourceID, &row.traceKey, &count); err != nil {
			return nil, err
		}
		out = append(out, row)
		total += count
	}
	return out, rows.Err()
}

type historyTraceRow struct {
	id       int64
	sourceID int64
	traceKey string
}

func historyTraceRows(tx *sql.Tx, query string, args ...any) ([]historyTraceRow, error) {
	rows, err := tx.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []historyTraceRow
	for rows.Next() {
		var row historyTraceRow
		if err := rows.Scan(&row.id, &row.sourceID, &row.traceKey); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func deleteHistoryTrace(tx *sql.Tx, trace historyTraceRow) error {
	rows, err := tx.Query(`SELECT id, hay FROM events WHERE source_id = ? AND trace_key = ?`, trace.sourceID, trace.traceKey)
	if err != nil {
		return err
	}
	type ftsRow struct {
		id  int64
		hay string
	}
	var events []ftsRow
	for rows.Next() {
		var row ftsRow
		if err := rows.Scan(&row.id, &row.hay); err != nil {
			rows.Close()
			return err
		}
		events = append(events, row)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, row := range events {
		if _, err := tx.Exec(`INSERT INTO event_fts (event_fts, rowid, hay) VALUES ('delete', ?, ?)`, row.id, row.hay); err != nil {
			return err
		}
	}
	// The trace's phases go with every report of them, and the placing state that points at them:
	// a later report of a pruned phase's key starts a phase of its own. A call's counts stay, so
	// the calls after a pruned one keep their numbers.
	inTrace := `SELECT id FROM events WHERE source_id = ? AND trace_key = ?`
	// A report that names no action was counted under its event.id -- for a line written without
	// one, the id its content derives -- and the first report counted under it carries that key as
	// the name it was placed under (action_id). The counts go with that report: a later report of
	// the key starts counting again.
	for _, stmt := range []struct {
		query string
		args  []any
	}{
		{`DELETE FROM phase_deliveries WHERE source_id = ? AND event_key IN (SELECT action_id FROM reports WHERE kind = '' AND event_row IN (` + inTrace + `))`,
			[]any{trace.sourceID, trace.sourceID, trace.traceKey}},
		{`DELETE FROM reports WHERE event_row IN (` + inTrace + `)`, []any{trace.sourceID, trace.traceKey}},
		{`DELETE FROM phase_keys WHERE event_row IN (` + inTrace + `)`, []any{trace.sourceID, trace.traceKey}},
	} {
		if _, err := tx.Exec(stmt.query, stmt.args...); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM events WHERE source_id = ? AND trace_key = ?`, trace.sourceID, trace.traceKey); err != nil {
		return err
	}
	var hay string
	if err := tx.QueryRow(`SELECT hay FROM traces WHERE id = ?`, trace.id).Scan(&hay); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO trace_fts (trace_fts, rowid, hay) VALUES ('delete', ?, ?)`, trace.id, hay); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM trace_checkpoints WHERE source_id = ? AND trace_key = ?`, trace.sourceID, trace.traceKey); err != nil {
		return err
	}
	_, err = tx.Exec(`DELETE FROM traces WHERE id = ?`, trace.id)
	return err
}

// historyUsedBytes is the space the store's live pages take, which pruning can reduce inside the
// transaction; the file shrinks to match once the freed pages are vacuumed after commit.
func historyUsedBytes(tx *sql.Tx) (int64, error) {
	var pages, free, size int64
	if err := tx.QueryRow(`PRAGMA page_count`).Scan(&pages); err != nil {
		return 0, err
	}
	if err := tx.QueryRow(`PRAGMA freelist_count`).Scan(&free); err != nil {
		return 0, err
	}
	if err := tx.QueryRow(`PRAGMA page_size`).Scan(&size); err != nil {
		return 0, err
	}
	return (pages - free) * size, nil
}

// hasExpiredTraces reports whether any trace is past retention, so an idle log still has its old
// history pruned on schedule.
func (s *historyStore) hasExpiredTraces(now time.Time) (bool, error) {
	cutoff := retentionCutoff(now, s.metaInt("retention_days", defaultHistoryRetentionDays))
	var oldest sql.NullInt64
	if err := s.db.QueryRow(`SELECT MIN(retain_ns) FROM traces`).Scan(&oldest); err != nil {
		return false, err
	}
	return oldest.Valid && oldest.Int64 < cutoff, nil
}

// retentionCutoff is the time before which a trace's last event is past retention. Retention is
// capped at maxHistoryRetentionDays, beyond which nothing expires: a longer period would overflow
// time.Duration, put the cutoff in the future, and prune everything.
func retentionCutoff(now time.Time, days int64) int64 {
	if days <= 0 || days >= maxHistoryRetentionDays {
		return math.MinInt64
	}
	return now.Add(-time.Duration(days) * 24 * time.Hour).UnixNano()
}

// relabelIDlessEvents renames the events of a file that rotated since it was read. An event the
// writer left without an ID is named by its place in the log -- line-N in the live file,
// archive-K-line-N once rotation has moved the file to .K -- and the JSONL path names it by where
// the file is now, so the store follows.
func relabelIDlessEvents(tx *sql.Tx, sourceID int64, lf logFile) error {
	rows, err := tx.Query(`SELECT e.id, r.line_no, e.hay FROM events e JOIN reports r ON r.id = e.id
		WHERE e.source_id = ? AND e.idless = 1 AND r.file_key = ? AND r.line_no IS NOT NULL`, sourceID, lf.key())
	if err != nil {
		return err
	}
	type stored struct {
		id     int64
		lineNo int
		hay    string
	}
	var events []stored
	for rows.Next() {
		var row stored
		if err := rows.Scan(&row.id, &row.lineNo, &row.hay); err != nil {
			rows.Close()
			return err
		}
		events = append(events, row)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	source := eventSource{path: lf.path, archive: lf.archive}
	for _, row := range events {
		loaded, err := loadHistoryPhases(tx, `e.id = ?`, row.id)
		if err != nil {
			return err
		}
		phase := loaded[0]
		recordID := source.lineID(row.lineNo)
		phase.rename(recordID)
		derived := deriveRow(phase.record, phase.reports)
		if _, err := tx.Exec(`INSERT INTO event_fts (event_fts, rowid, hay) VALUES ('delete', ?, ?)`, row.id, row.hay); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE events SET record_id = ?, event_id = ?, hay = ? WHERE id = ?`, recordID, derived.eventID, derived.hay, row.id); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO event_fts (rowid, hay) VALUES (?, ?)`, row.id, derived.hay); err != nil {
			return err
		}
	}
	return nil
}
