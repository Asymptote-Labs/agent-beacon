package dashboard

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/detect"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/threatrules"
)

// The history scan (`beacon scan --history`) runs the rules over every session the local history
// holds, which can be more than the log's rotation window, and judges again only the sessions that
// changed since the last one.
//
// A scan can be split by session because everything the rules judge stays inside one: a phase is
// one session's (its repeat key names the session), a correlation rule matches within a session,
// and a single-event rule's finding is its event's. Each session's reports are judged on their own,
// in log order, as detect.Scan judges a log's (detect.ScanRules.Judge), and what the rules found is
// kept in scan_cache under the session's newest report and report count. A catch-up that adds a
// report to a session raises its newest report; pruning lowers its count or removes it. Either
// way the kept result no longer matches, and the session is judged again. So is every session when
// the rules (their digest), the action layer that merges reports into phases
// (asymptoteobserve.ActionReducerVersion), or the store's own derivation (historyDerivationVersion)
// differ from those it was judged under.

// HistoryScanReport is a scan of the sessions the local history holds (ScanHistory).
type HistoryScanReport struct {
	detect.ScanReport
	// Sessions is how many sessions the scan covers, and Judged how many of them the rules
	// judged in this scan: the others had not changed since an earlier scan judged them.
	Sessions int
	Judged   int
}

// ScanHistory runs rules over every session the local history holds of the log at logPath, after
// catching the history up with the log, and returns what they found as one report: findings
// highest severity first, then by rule id, and totals summed over the sessions. When session is
// set, only the sessions whose ID contains it (case-insensitive) are scanned, as ReadScanEvents
// filters a log. A session whose reports and rules have not changed since an earlier history scan
// is not judged again: what that scan found is reused.
//
// It returns an error wrapping errHistoryNotEnabled when the user has not set up the history.
func ScanHistory(logPath string, rules *detect.ScanRules, session string) (HistoryScanReport, error) {
	digest, err := rules.Digest()
	if err != nil {
		return HistoryScanReport{}, err
	}
	store, sourceID, err := openCaughtUpHistory(logPath)
	if errors.Is(err, errHistoryNotEnabled) {
		return HistoryScanReport{}, fmt.Errorf("%w: run `beacon endpoint traces reindex` to set it up", err)
	}
	if err != nil {
		return HistoryScanReport{}, err
	}
	defer store.close()
	return store.scan(sourceID, rules, digest, session)
}

// reportSession is the session a report is of: its session.id, as the rules group events by it,
// "" for a report of no session.
func reportSession(event schema.Event) string {
	if event.Session == nil {
		return ""
	}
	return event.Session.ID
}

// historyScanSession is one session of a log in the store: its newest report and how many reports
// it has.
type historyScanSession struct {
	id    string
	last  int64
	count int64
}

// historyScanKept is a scan_cache row: what the rules found in a session, and what it was judged
// under.
type historyScanKept struct {
	last, count       int64
	digest            string
	reducer, deriving int64
	result            []byte
}

// historyScanResult is what the rules found in one session: a detect.ScanReport without what is
// the same for every session (the rules) and with each failure's error as its text.
type historyScanResult struct {
	Findings         []threatrules.Finding `json:"findings,omitempty"`
	Scanned          int                   `json:"scanned"`
	Reports          int                   `json:"reports"`
	ExcerptPlan      string                `json:"excerpt_plan,omitempty"`
	OtherPlans       int                   `json:"other_plans,omitempty"`
	ExcerptPlanError string                `json:"excerpt_plan_error,omitempty"`
	Failed           []historyScanFailures `json:"failed,omitempty"`
}

// historyScanFailures is a threatrules.RuleFailures kept in the store.
type historyScanFailures struct {
	RuleID    string `json:"rule_id"`
	Events    int    `json:"events"`
	EventID   string `json:"event_id,omitempty"`
	SessionID string `json:"session_id,omitempty"`
	Err       string `json:"error"`
}

func newHistoryScanResult(report detect.ScanReport) historyScanResult {
	result := historyScanResult{
		Findings:    report.Findings,
		Scanned:     report.Scanned,
		Reports:     report.Reports,
		ExcerptPlan: report.ExcerptPlan,
		OtherPlans:  report.OtherPlans,
	}
	if report.ExcerptPlanError != nil {
		result.ExcerptPlanError = report.ExcerptPlanError.Error()
	}
	for _, f := range report.Failed {
		result.Failed = append(result.Failed, historyScanFailures{RuleID: f.RuleID, Events: f.Events, EventID: f.First.EventID, SessionID: f.First.SessionID, Err: f.First.Err.Error()})
	}
	return result
}

// scan is ScanHistory over the store's reports of one log.
func (s *historyStore) scan(sourceID int64, rules *detect.ScanRules, digest, session string) (HistoryScanReport, error) {
	query := strings.ToLower(strings.TrimSpace(session))
	reducer, deriving := int64(asymptoteobserve.ActionReducerVersion), int64(historyDerivationVersion)

	// The sessions, what was kept of them and the reports judged are read in one transaction: one
	// snapshot of the store, whatever a catch-up appends meanwhile, so a kept result names exactly
	// the reports it was judged from.
	tx, err := s.db.Begin()
	if err != nil {
		return HistoryScanReport{}, err
	}
	defer tx.Rollback()
	sessions, err := historyScanSessions(tx, sourceID)
	if err != nil {
		return HistoryScanReport{}, err
	}
	kept, err := historyScanKeptRows(tx, sourceID)
	if err != nil {
		return HistoryScanReport{}, err
	}
	load, err := tx.Prepare(`SELECT line FROM reports WHERE source_id = ? AND session_id = ? ORDER BY id`)
	if err != nil {
		return HistoryScanReport{}, err
	}
	defer load.Close()

	type judged struct {
		session historyScanSession
		result  []byte
	}
	var fresh []judged
	var results []historyScanResult
	present := make(map[string]bool, len(sessions))
	for _, sess := range sessions {
		present[sess.id] = true
		if query != "" && !strings.Contains(strings.ToLower(sess.id), query) {
			continue
		}
		var result historyScanResult
		if k, ok := kept[sess.id]; ok && k.last == sess.last && k.count == sess.count && k.digest == digest && k.reducer == reducer && k.deriving == deriving {
			if err := decodeHistoryScanResult(k.result, &result); err != nil {
				return HistoryScanReport{}, err
			}
		} else {
			reports, err := historyScanReports(load, sourceID, sess.id)
			if err != nil {
				return HistoryScanReport{}, err
			}
			result = newHistoryScanResult(rules.Judge(reports))
			encoded, err := json.Marshal(result)
			if err != nil {
				return HistoryScanReport{}, err
			}
			fresh = append(fresh, judged{session: sess, result: compressLine(encoded)})
		}
		results = append(results, result)
	}
	var gone []string
	for id := range kept {
		if !present[id] {
			gone = append(gone, id)
		}
	}
	if err := tx.Rollback(); err != nil {
		return HistoryScanReport{}, err
	}

	if len(fresh) > 0 || len(gone) > 0 {
		write, err := s.db.Begin()
		if err != nil {
			return HistoryScanReport{}, err
		}
		defer write.Rollback()
		for _, j := range fresh {
			if _, err := write.Exec(`INSERT INTO scan_cache (source_id, session_id, max_report, report_count, rules_digest, reducer_version, derivation_version, result)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT (source_id, session_id) DO UPDATE SET max_report = excluded.max_report, report_count = excluded.report_count,
					rules_digest = excluded.rules_digest, reducer_version = excluded.reducer_version,
					derivation_version = excluded.derivation_version, result = excluded.result`,
				sourceID, j.session.id, j.session.last, j.session.count, digest, reducer, deriving, j.result); err != nil {
				return HistoryScanReport{}, err
			}
		}
		for _, id := range gone {
			if _, err := write.Exec(`DELETE FROM scan_cache WHERE source_id = ? AND session_id = ?`, sourceID, id); err != nil {
				return HistoryScanReport{}, err
			}
		}
		if err := write.Commit(); err != nil {
			return HistoryScanReport{}, err
		}
	}

	report := mergeHistoryScan(rules, results)
	report.Judged = len(fresh)
	return report, nil
}

// mergeHistoryScan is one report of the sessions' results, in the order the sessions were first
// reported: totals summed, findings sorted as detect.Scan sorts them, and failures by rule in the
// order each rule first failed.
func mergeHistoryScan(rules *detect.ScanRules, results []historyScanResult) HistoryScanReport {
	report := HistoryScanReport{
		ScanReport: detect.ScanReport{Rules: rules.Rules, Skipped: rules.Skipped, Invalid: rules.Invalid},
		Sessions:   len(results),
	}
	failed := map[string]int{}
	for _, r := range results {
		report.Findings = append(report.Findings, r.Findings...)
		report.Scanned += r.Scanned
		report.Reports += r.Reports
		report.OtherPlans += r.OtherPlans
		// The plan is the rules': every session that holds a searched event names the same one.
		if report.ExcerptPlan == "" && report.ExcerptPlanError == nil {
			if r.ExcerptPlanError != "" {
				report.ExcerptPlanError = errors.New(r.ExcerptPlanError)
			} else {
				report.ExcerptPlan = r.ExcerptPlan
			}
		}
		for _, f := range r.Failed {
			k, ok := failed[f.RuleID]
			if !ok {
				k = len(report.Failed)
				failed[f.RuleID] = k
				report.Failed = append(report.Failed, threatrules.RuleFailures{RuleID: f.RuleID, First: threatrules.ScanFailure{RuleID: f.RuleID, EventID: f.EventID, SessionID: f.SessionID, Err: errors.New(f.Err)}})
			}
			report.Failed[k].Events += f.Events
		}
	}
	threatrules.SortFindings(report.Findings)
	return report
}

// historyScanSessions is every session of the log's reports, in the order each was first
// reported.
func historyScanSessions(tx *sql.Tx, sourceID int64) ([]historyScanSession, error) {
	rows, err := tx.Query(`SELECT session_id, MAX(id), COUNT(*) FROM reports WHERE source_id = ? GROUP BY session_id ORDER BY MIN(id)`, sourceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var sessions []historyScanSession
	for rows.Next() {
		var sess historyScanSession
		if err := rows.Scan(&sess.id, &sess.last, &sess.count); err != nil {
			return nil, err
		}
		sessions = append(sessions, sess)
	}
	return sessions, rows.Err()
}

// historyScanKeptRows is what earlier history scans kept of the log's sessions, by session.
func historyScanKeptRows(tx *sql.Tx, sourceID int64) (map[string]historyScanKept, error) {
	rows, err := tx.Query(`SELECT session_id, max_report, report_count, rules_digest, reducer_version, derivation_version, result
		FROM scan_cache WHERE source_id = ?`, sourceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	kept := map[string]historyScanKept{}
	for rows.Next() {
		var id string
		var k historyScanKept
		if err := rows.Scan(&id, &k.last, &k.count, &k.digest, &k.reducer, &k.deriving, &k.result); err != nil {
			return nil, err
		}
		kept[id] = k
	}
	return kept, rows.Err()
}

// historyScanReports is every report of one session, in the order the lines were written.
func historyScanReports(load *sql.Stmt, sourceID int64, session string) ([]asymptoteobserve.Event, error) {
	rows, err := load.Query(sourceID, session)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var reports []asymptoteobserve.Event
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

func decodeHistoryScanResult(compressed []byte, result *historyScanResult) error {
	raw, err := decompressLine(compressed)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, result)
}
