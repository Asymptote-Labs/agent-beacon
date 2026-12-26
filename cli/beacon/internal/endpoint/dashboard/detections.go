package dashboard

import (
	"fmt"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/detect"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/threatrules"
)

// DetectionView is the JSON shape of one active threat rule for the dashboard.
// Rule fields carry only yaml tags, so the active rule set is mapped into this
// view rather than serialized directly.
type DetectionView struct {
	ID          string                    `json:"id"`
	Title       string                    `json:"title"`
	Description string                    `json:"description,omitempty"`
	Severity    asymptoteobserve.Severity `json:"severity"`
	Status      threatrules.Status        `json:"status"`
	Posture     threatrules.Posture       `json:"posture"`
	Kind        string                    `json:"kind"` // "match" or "correlation"
	Reason      string                    `json:"reason"`
	Source      detect.Source             `json:"source"` // baseline | store
	TestCount   int                       `json:"test_count"`
	Taxonomy    map[string]string         `json:"taxonomy,omitempty"`
}

// DetectionsResponse is the /api/detections payload.
type DetectionsResponse struct {
	Rules []DetectionView `json:"rules"`
	Count int             `json:"count"`
	// Skipped lists rule files left out because they need a newer Beacon.
	Skipped []string `json:"skipped,omitempty"`
	// Invalid lists the store's rule files left out because they do not load: a newer Beacon
	// would not load them either; they need fixing or removing.
	Invalid []string `json:"invalid,omitempty"`
}

// BuildDetections lists the active rule set (the store plus every embedded baseline
// rule it does not replace by id — the same set `beacon scan` would run) as detection
// views.
func BuildDetections(userMode bool, rulesDir string) (DetectionsResponse, error) {
	trimmedDir := strings.TrimSpace(rulesDir)
	loaded, skipped, invalid, err := detect.LoadActiveSkipping(userMode, trimmedDir)
	if err != nil {
		return DetectionsResponse{}, err
	}
	frameworks, err := detect.LoadActiveFrameworks(userMode, trimmedDir)
	if err != nil {
		return DetectionsResponse{}, err
	}
	rules := make([]DetectionView, 0, len(loaded))
	for _, lr := range loaded {
		r := lr.Rule
		kind := "match"
		if r.Correlation != nil {
			kind = "correlation"
		}
		rules = append(rules, DetectionView{
			ID:          r.ID,
			Title:       r.Title,
			Description: r.Description,
			Severity:    r.Severity,
			Status:      r.Status,
			Posture:     r.Posture,
			Kind:        kind,
			Reason:      r.Emit.Reason,
			Source:      lr.Source,
			TestCount:   len(r.Tests),
			Taxonomy:    threatrules.MergeTaxonomy(r.Taxonomy, frameworks, r.ID),
		})
	}
	return DetectionsResponse{Rules: rules, Count: len(rules), Skipped: detect.SkippedStrings(skipped), Invalid: detect.InvalidStrings(invalid)}, nil
}

// FindingsResponse is the /api/findings payload: the hits from running the
// active rules over the runtime log, plus how many events were scanned.
type FindingsResponse struct {
	Findings []threatrules.Finding `json:"findings"`
	// Scanned is how many events the rules judged, each every capture path's report of one phase
	// merged (detect.ScanReport.Scanned), and Reports how many reports those were.
	Scanned int `json:"scanned"`
	Reports int `json:"reports"`
	Count   int `json:"count"`
	// Skipped lists rule files left out because they need a newer Beacon.
	Skipped []string `json:"skipped,omitempty"`
	// Invalid lists the store's rule files left out because they do not load.
	Invalid []string `json:"invalid,omitempty"`
	// Failed lists the rules the scan could not evaluate on some events (most often a command
	// line that took a rule past its cost limit). Their verdict on those events is unknown;
	// everything else was scanned.
	Failed []FailedRuleView `json:"failed,omitempty"`
}

// FailedRuleView is one rule the scan could not evaluate: on how many events, the first of them,
// and why.
type FailedRuleView struct {
	RuleID         string `json:"rule_id"`
	Events         int    `json:"events"`
	FirstEventID   string `json:"first_event_id,omitempty"`
	FirstSessionID string `json:"first_session_id,omitempty"`
	Error          string `json:"error"`
}

// RunScan runs the scan `beacon scan` runs (detect.Scan) over the runtime log, optionally
// filtered to sessions whose ID contains session, and returns findings sorted highest severity
// first. It is read-only and offline. minSeverity, when set, drops lower-severity findings from
// the result (display filter only).
func RunScan(userMode bool, logPath, rulesDir, session, minSeverity string) (FindingsResponse, error) {
	minRank := 0
	if s := strings.TrimSpace(minSeverity); s != "" {
		rank, ok := detect.ParseSeverity(s)
		if !ok {
			return FindingsResponse{}, fmt.Errorf("invalid min_severity %q (info|low|medium|high|critical)", s)
		}
		minRank = rank
	}

	report, err := detect.Scan(userMode, rulesDir, func() ([]asymptoteobserve.Event, error) {
		return ReadScanEvents(logPath, session)
	})
	if err != nil {
		return FindingsResponse{}, err
	}
	findings := report.Findings
	if minRank > 0 {
		findings = threatrules.FilterBySeverity(findings, minRank)
	}
	if findings == nil {
		findings = []threatrules.Finding{}
	}
	var failed []FailedRuleView
	for _, f := range report.Failed {
		failed = append(failed, FailedRuleView{RuleID: f.RuleID, Events: f.Events, FirstEventID: f.First.EventID, FirstSessionID: f.First.SessionID, Error: f.First.Err.Error()})
	}
	return FindingsResponse{Findings: findings, Scanned: report.Scanned, Reports: report.Reports, Count: len(findings), Skipped: detect.SkippedStrings(report.Skipped), Invalid: detect.InvalidStrings(report.Invalid), Failed: failed}, nil
}

// ReadScanEvents reads the reports a scan of the runtime log judges (detect.Scan): every line in
// the log and its rotated archives, every capture path's, in append order, or, when session is
// set, those of the sessions whose ID contains it (case-insensitive).
func ReadScanEvents(logPath, session string) ([]asymptoteobserve.Event, error) {
	events, _, err := readScanEvents(logPath, session, false)
	return events, err
}

// ReadScanEventsWithFallbackIDs is ReadScanEvents with the same line-record fallback IDs that
// lensFindings uses. It is for consumers whose evidence must cite an event even when an older
// writer left event.id empty; the runtime log itself is not changed.
func ReadScanEventsWithFallbackIDs(logPath, session string) ([]asymptoteobserve.Event, error) {
	events, _, err := readScanEvents(logPath, session, true)
	return events, err
}

// ReadScanEventsWithDiagnostics reads reports with fallback evidence IDs and
// returns the number of malformed or oversized lines skipped across the log and archives.
func ReadScanEventsWithDiagnostics(logPath string) (events []asymptoteobserve.Event, skipped int, err error) {
	return readScanEvents(logPath, "", true)
}

func readScanEvents(logPath, session string, fallbackIDs bool) ([]asymptoteobserve.Event, int, error) {
	query := strings.ToLower(strings.TrimSpace(session))
	var events []asymptoteobserve.Event
	malformed, err := scanRecords(logPath, func(record EventRecord) error {
		e := record.Event
		if query != "" && (e.Session == nil || !strings.Contains(strings.ToLower(e.Session.ID), query)) {
			return nil
		}
		if fallbackIDs && e.Event.ID == "" {
			e.Event.ID = record.ID
		}
		events = append(events, e)
		return nil
	})
	if err != nil {
		return nil, malformed, fmt.Errorf("read telemetry %s: %w", logPath, err)
	}
	return events, malformed, nil
}
