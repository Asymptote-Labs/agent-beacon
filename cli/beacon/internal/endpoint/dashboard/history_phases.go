package dashboard

import (
	"database/sql"
	"encoding/json"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// historyPhases places the lines a catch-up reads into phases, as a read of the whole log would
// (asymptoteobserve.PhaseProjector), and stores each as a report of its phase. What placing
// remembers between catch-ups is in the store (historyPhaseState), so a catch-up resumes where the
// last one stopped rather than reading the log, or the store, again from the start.
type historyPhases struct {
	sourceID  int64
	state     *historyPhaseState
	projector *asymptoteobserve.PhaseProjector
	held      *sql.Stmt
	insert    *sql.Stmt
	setPhase  *sql.Stmt
}

func newHistoryPhases(tx *sql.Tx, sourceID int64) (*historyPhases, error) {
	state, err := newHistoryPhaseState(tx, sourceID)
	if err != nil {
		return nil, err
	}
	p := &historyPhases{sourceID: sourceID, state: state, projector: asymptoteobserve.NewPhaseProjector(state)}
	for _, stmt := range []struct {
		dest  **sql.Stmt
		query string
	}{
		{&p.held, `SELECT EXISTS (SELECT 1 FROM reports WHERE source_id = ? AND file_key = ? AND offset = ?)`},
		{&p.insert, `INSERT INTO reports (source_id, file_key, offset, line_no, event_row, repeat_key, action_id, kind, call, line, raw_keys_version, counts_tokens, session_id)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`},
		{&p.setPhase, `UPDATE reports SET event_row = ?, repeat_key = ?, action_id = ?, kind = ?, call = ?, counts_tokens = ? WHERE id = ?`},
	} {
		prepared, err := tx.Prepare(stmt.query)
		if err != nil {
			p.close()
			return nil, err
		}
		*stmt.dest = prepared
	}
	return p, nil
}

func (p *historyPhases) close() {
	p.state.close()
	for _, stmt := range []*sql.Stmt{p.held, p.insert, p.setPhase} {
		if stmt != nil {
			_ = stmt.Close()
		}
	}
}

// holds reports whether the store already holds the line at offset of a file: a file read again
// from its start holds lines already placed.
func (p *historyPhases) holds(fileKey string, offset int64) (bool, error) {
	var held bool
	err := p.held.QueryRow(p.sourceID, fileKey, offset).Scan(&held)
	return held, err
}

// placed is where a stored report went: its id, and the events row of its phase -- its own id
// when it starts the phase -- and whether a token total counts it (countsTowardTokens).
type placed struct {
	report int64
	phase  int64
	starts bool
	place  asymptoteobserve.PhasePlace
	tokens bool
}

// add places event and stores its line as a report. A report that starts a phase is its phase's
// events row's id; the caller writes that row.
func (p *historyPhases) add(fileKey string, offset int64, lineNo int, event schema.Event, line []byte) (placed, error) {
	place := p.projector.Place(event)
	phase := int64(0)
	if place.Repeat {
		phase = p.state.phaseRow(place.Key)
	}
	tokens := countsTowardTokens(event)
	result, err := p.insert.Exec(p.sourceID, fileKey, offset, lineNo, phase, place.Key, place.ActionID, place.Kind, place.Call, line, historyRawKeysVersion, tokens, reportSession(event))
	if err != nil {
		return placed{}, err
	}
	id, err := result.LastInsertId()
	if err != nil {
		return placed{}, err
	}
	out := placed{report: id, phase: phase, place: place, tokens: tokens}
	if phase == 0 {
		out.phase, out.starts = id, true
		if err := p.place(out); err != nil {
			return placed{}, err
		}
	}
	return out, nil
}

// place records that report r belongs to its phase, and, for a report that starts the first phase
// under a repeat key or its second key (PhasePlace.Also), that later repeats of the key join it. A
// later phase under the key -- the same path's next report of it -- does not take its repeats: they
// join the first, as ProjectPhases joins them.
func (p *historyPhases) place(r placed) error {
	for _, key := range []string{r.place.Key, r.place.Also} {
		if r.starts && key != "" && p.state.phaseRow(key) == 0 {
			p.state.setPhaseRow(key, r.phase)
		}
	}
	_, err := p.setPhase.Exec(r.phase, r.place.Key, r.place.ActionID, r.place.Kind, r.place.Call, r.tokens, r.report)
	return err
}

// historyPhaseState is a log's asymptoteobserve.PhaseState in the store: phase_keys holds, per
// repeat key, the capture path that reported it first and the events row of the phase it started;
// phase_calls the call counts of each action of a runtime whose call ids repeat; phase_deliveries
// the reports seen under each event.id of reports that name no action. A pass reads each value
// once and writes back what it changed when it flushes.
type historyPhaseState struct {
	tx         *sql.Tx
	sourceID   int64
	keys       map[string]historyPhaseKey
	calls      map[string]*historyPhaseValue[asymptoteobserve.CallCounts]
	deliveries map[string]*historyPhaseValue[asymptoteobserve.Deliveries]
	stmts      map[string]*sql.Stmt
}

type historyPhaseKey struct {
	method string
	row    int64
	known  bool
	dirty  bool
}

type historyPhaseValue[T any] struct {
	value T
	known bool
	dirty bool
}

var historyPhaseStatements = map[string]string{
	"key":           `SELECT method, event_row FROM phase_keys WHERE source_id = ? AND key = ?`,
	"setKey":        `INSERT INTO phase_keys (source_id, key, method, event_row) VALUES (?, ?, ?, ?) ON CONFLICT (source_id, key) DO UPDATE SET method = excluded.method, event_row = excluded.event_row`,
	"calls":         `SELECT counts FROM phase_calls WHERE source_id = ? AND action_id = ?`,
	"setCalls":      `INSERT INTO phase_calls (source_id, action_id, counts) VALUES (?, ?, ?) ON CONFLICT (source_id, action_id) DO UPDATE SET counts = excluded.counts`,
	"deliveries":    `SELECT deliveries FROM phase_deliveries WHERE source_id = ? AND event_key = ?`,
	"setDeliveries": `INSERT INTO phase_deliveries (source_id, event_key, deliveries) VALUES (?, ?, ?) ON CONFLICT (source_id, event_key) DO UPDATE SET deliveries = excluded.deliveries`,
}

func newHistoryPhaseState(tx *sql.Tx, sourceID int64) (*historyPhaseState, error) {
	s := &historyPhaseState{tx: tx, sourceID: sourceID, stmts: map[string]*sql.Stmt{}}
	s.reset()
	for name, query := range historyPhaseStatements {
		stmt, err := tx.Prepare(query)
		if err != nil {
			s.close()
			return nil, err
		}
		s.stmts[name] = stmt
	}
	return s, nil
}

func (s *historyPhaseState) reset() {
	s.keys = map[string]historyPhaseKey{}
	s.calls = map[string]*historyPhaseValue[asymptoteobserve.CallCounts]{}
	s.deliveries = map[string]*historyPhaseValue[asymptoteobserve.Deliveries]{}
}

func (s *historyPhaseState) close() {
	for _, stmt := range s.stmts {
		_ = stmt.Close()
	}
}

func (s *historyPhaseState) key(key string) historyPhaseKey {
	if k, ok := s.keys[key]; ok {
		return k
	}
	var k historyPhaseKey
	if err := s.stmts["key"].QueryRow(s.sourceID, key).Scan(&k.method, &k.row); err == nil {
		k.known = true
	}
	s.keys[key] = k
	return k
}

func (s *historyPhaseState) RepeatFirst(key string) (string, bool) {
	k := s.key(key)
	return k.method, k.known
}

func (s *historyPhaseState) SetRepeatFirst(key, method string) {
	k := s.key(key)
	k.method, k.known, k.dirty = method, true, true
	s.keys[key] = k
}

// phaseRow is the events row of the phase the first report of key started.
func (s *historyPhaseState) phaseRow(key string) int64 {
	return s.key(key).row
}

func (s *historyPhaseState) setPhaseRow(key string, row int64) {
	k := s.key(key)
	k.row, k.dirty = row, true
	s.keys[key] = k
}

func loadPhaseValue[T any](cache map[string]*historyPhaseValue[T], stmt *sql.Stmt, sourceID int64, key string) *historyPhaseValue[T] {
	if v, ok := cache[key]; ok {
		return v
	}
	v := &historyPhaseValue[T]{}
	var data string
	if err := stmt.QueryRow(sourceID, key).Scan(&data); err == nil && json.Unmarshal([]byte(data), &v.value) == nil {
		v.known = true
	}
	cache[key] = v
	return v
}

func (s *historyPhaseState) Calls(actionID string) (asymptoteobserve.CallCounts, bool) {
	v := loadPhaseValue(s.calls, s.stmts["calls"], s.sourceID, actionID)
	return v.value, v.known
}

func (s *historyPhaseState) SetCalls(actionID string, counts asymptoteobserve.CallCounts) {
	s.calls[actionID] = &historyPhaseValue[asymptoteobserve.CallCounts]{value: counts, known: true, dirty: true}
}

func (s *historyPhaseState) Deliveries(eventKey string) (asymptoteobserve.Deliveries, bool) {
	v := loadPhaseValue(s.deliveries, s.stmts["deliveries"], s.sourceID, eventKey)
	return v.value, v.known
}

func (s *historyPhaseState) SetDeliveries(eventKey string, d asymptoteobserve.Deliveries) {
	s.deliveries[eventKey] = &historyPhaseValue[asymptoteobserve.Deliveries]{value: d, known: true, dirty: true}
}

// flush writes back every value the pass changed, and forgets what it read, so a pass holds no more
// than it read since its last flush.
func (s *historyPhaseState) flush() error {
	for key, k := range s.keys {
		if !k.dirty {
			continue
		}
		if _, err := s.stmts["setKey"].Exec(s.sourceID, key, k.method, k.row); err != nil {
			return err
		}
	}
	if err := flushPhaseValues(s.calls, s.stmts["setCalls"], s.sourceID); err != nil {
		return err
	}
	if err := flushPhaseValues(s.deliveries, s.stmts["setDeliveries"], s.sourceID); err != nil {
		return err
	}
	s.reset()
	return nil
}

func flushPhaseValues[T any](cache map[string]*historyPhaseValue[T], stmt *sql.Stmt, sourceID int64) error {
	for key, v := range cache {
		if !v.dirty {
			continue
		}
		data, err := json.Marshal(v.value)
		if err != nil {
			return err
		}
		if _, err := stmt.Exec(sourceID, key, string(data)); err != nil {
			return err
		}
	}
	return nil
}

// loadHistoryPhases loads the phases of the events rows where selects (a condition on events e),
// in event-number order, each merged from every report the store holds of it as ReadEvents merges
// a phase (newHistoryEvent).
func loadHistoryPhases(q queryer, where string, args ...any) ([]*historyEvent, error) {
	rows, err := q.Query(`SELECT e.id, e.seq, e.record_id, r.repeat_key, r.action_id, r.kind, r.call, r.line
		FROM events e JOIN reports r ON r.event_row = e.id WHERE `+where+` ORDER BY e.seq, e.id, r.id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*historyEvent
	var id, last int64
	var seq int
	var recordID string
	var place asymptoteobserve.PhasePlace
	var reports []schema.Event
	finish := func() {
		if reports != nil {
			out = append(out, newHistoryEvent(last, seq, recordID, place, reports))
		}
	}
	for rows.Next() {
		var next asymptoteobserve.PhasePlace
		var nextSeq int
		var nextRecordID string
		var line []byte
		if err := rows.Scan(&id, &nextSeq, &nextRecordID, &next.Key, &next.ActionID, &next.Kind, &next.Call, &line); err != nil {
			return nil, err
		}
		if id != last || reports == nil {
			// A phase's first report is its first row: its place names the phase.
			finish()
			last, seq, recordID, place, reports = id, nextSeq, nextRecordID, next, nil
		}
		event, err := decodeStoredEvent(line)
		if err != nil {
			return nil, err
		}
		reports = append(reports, event)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	finish()
	return out, nil
}

// historyEvent is a phase on its way into a trace's fold: its events row, its place in the trace,
// the phase as ReadEvents lists it, and its reports in the order they were read.
type historyEvent struct {
	id      int64
	seq     int
	order   asymptoteobserve.OrderKey
	record  EventRecord
	reports []schema.Event
}

// newHistoryEvent merges a phase's reports (asymptoteobserve.MergePhase) under its first report's
// record ID and place, so the store projects the phase exactly as the JSONL path does.
func newHistoryEvent(id int64, seq int, recordID string, place asymptoteobserve.PhasePlace, reports []schema.Event) *historyEvent {
	view := asymptoteobserve.MergePhase(place, reports)
	record := phaseRecord(EventRecord{ID: recordID}, view, []string{recordID})
	return &historyEvent{
		id:      id,
		seq:     seq,
		order:   asymptoteobserve.NewOrderKey(view.Event.Timestamp, view.Event.Sequence, id),
		record:  record,
		reports: reports,
	}
}

// rename gives the phase its first report's new record ID, after its file rotated.
func (ev *historyEvent) rename(recordID string) {
	ev.record.ID = recordID
	ev.record.Phase.Reports[0].ID = recordID
}
