package selfhost

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/version"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// Shared traces: what `beacon share` uploads (a beacon.trace.v1 summary, then its events in
// batches, upserted by event id), and what auto-share and the MCP share tool publish from the
// sessions the server already holds. Either way a trace is opened at /t/<id>, an unguessable link.

const (
	maxTraceBody = 16 << 20
	// maxTraceEvents bounds one uploaded trace.
	maxTraceEvents = 200000
)

func (s *Server) traceURL(trace SharedTrace) string { return s.PublicURL() + "/t/" + trace.ID }

func (s *Server) traceEventsPath(trace SharedTrace) string {
	return filepath.Join(s.opts.DataDir, "traces", trace.ID+".json")
}

func (s *Server) handleTraceAPI(w http.ResponseWriter, r *http.Request) {
	externalID, suffix, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/v1/traces/"), "/")
	if !asymptoteobserve.ValidShareExternalID(externalID) {
		writeError(w, http.StatusNotFound, "no such trace")
		return
	}
	if _, ok := s.cliCredential(w, r, scopeTracesWrite, true); !ok {
		return
	}
	switch {
	case suffix == "" && r.Method == http.MethodPut:
		s.putTrace(w, r, externalID)
	case suffix == "" && r.Method == http.MethodGet:
		trace, ok := s.store.trace(externalID)
		if !ok {
			writeError(w, http.StatusNotFound, "no such trace")
			return
		}
		writeJSON(w, http.StatusOK, s.traceState(trace))
	case suffix == "events/batch" && r.Method == http.MethodPost:
		s.postTraceEvents(w, r, externalID)
	default:
		writeError(w, http.StatusNotFound, "no such route")
	}
}

func (s *Server) traceState(trace SharedTrace) asymptoteobserve.ShareTraceStateV1 {
	return asymptoteobserve.ShareTraceStateV1{
		ID:          trace.ID,
		ExternalID:  trace.ExternalID,
		URL:         s.traceURL(trace),
		Title:       trace.Title,
		Visibility:  trace.Visibility,
		EventCount:  trace.EventCount,
		LastEventID: trace.LastEventID,
		MaxNumber:   trace.MaxNumber,
		CreatedAt:   asymptoteobserve.FormatTimestamp(trace.CreatedAt),
		UpdatedAt:   asymptoteobserve.FormatTimestamp(trace.UpdatedAt),
	}
}

// readBody reads a JSON body, undoing gzip, within the trace bound.
func readBody(w http.ResponseWriter, r *http.Request, into any) (status int, err error) {
	var reader io.Reader = http.MaxBytesReader(w, r.Body, maxTraceBody)
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Content-Encoding")), "gzip") {
		zr, err := gzip.NewReader(reader)
		if err != nil {
			return http.StatusBadRequest, errors.New("the body is not gzip")
		}
		defer zr.Close()
		reader = zr
	}
	body, err := io.ReadAll(io.LimitReader(reader, maxTraceBody+1))
	if err != nil {
		return http.StatusBadRequest, errors.New("the body could not be read")
	}
	if len(body) > maxTraceBody {
		return http.StatusRequestEntityTooLarge, errors.New("the body is too large")
	}
	if err := json.Unmarshal(body, into); err != nil {
		return http.StatusBadRequest, errors.New("the body is not valid JSON")
	}
	return 0, nil
}

func (s *Server) putTrace(w http.ResponseWriter, r *http.Request, externalID string) {
	var body struct {
		SchemaVersion    string          `json:"schema_version"`
		Summary          json.RawMessage `json:"summary"`
		Visibility       string          `json:"visibility"`
		Title            string          `json:"title"`
		Provenance       json.RawMessage `json:"provenance"`
		RelatedTo        string          `json:"related_to"`
		RelationshipType string          `json:"relationship_type"`
	}
	if status, err := readBody(w, r, &body); err != nil {
		writeError(w, status, err.Error())
		return
	}
	var summary asymptoteobserve.TraceSummaryV1
	if body.SchemaVersion != asymptoteobserve.TraceSchemaVersion || json.Unmarshal(body.Summary, &summary) != nil {
		writeError(w, http.StatusBadRequest, "the body is not a "+asymptoteobserve.TraceSchemaVersion+" trace")
		return
	}
	if body.Visibility != "" && !asymptoteobserve.ValidShareVisibility(body.Visibility) {
		writeError(w, http.StatusBadRequest, "visibility must be public, direct or private")
		return
	}
	trace, created, err := s.store.upsertTrace(externalID, s.now(), func(trace *SharedTrace, created bool) {
		if trace.Source != traceSourceUpload {
			// A session trace the CLI now uploads itself: from here on it is what the CLI sent.
			trace.Source = traceSourceUpload
			trace.EventCount, trace.LastEventID, trace.MaxNumber = 0, "", 0
		}
		switch {
		case body.Visibility != "":
			trace.Visibility = body.Visibility
		case trace.Visibility == "":
			trace.Visibility = asymptoteobserve.ShareVisibilityDirect
		}
		trace.Title = clip(firstNonEmpty(body.Title, summary.Title), 300)
		trace.Summary, trace.Provenance = body.Summary, body.Provenance
		trace.Harness = summary.Harness.Name
		if summary.Session != nil {
			trace.SessionID = summary.Session.ID
		}
		trace.RelatedTo, trace.RelationshipType = clip(body.RelatedTo, 200), clip(body.RelationshipType, 64)
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not store the trace")
		return
	}
	writeJSON(w, http.StatusOK, asymptoteobserve.ShareTraceResultV1{
		ID:         trace.ID,
		ExternalID: trace.ExternalID,
		URL:        s.traceURL(trace),
		Visibility: trace.Visibility,
		EventCount: trace.EventCount,
		Created:    created,
	})
}

func (s *Server) postTraceEvents(w http.ResponseWriter, r *http.Request, externalID string) {
	trace, ok := s.store.trace(externalID)
	if !ok || trace.Source != traceSourceUpload {
		writeError(w, http.StatusNotFound, "no such trace")
		return
	}
	var batch asymptoteobserve.ShareEventsBatchV1
	if status, err := readBody(w, r, &batch); err != nil {
		writeError(w, status, err.Error())
		return
	}
	if len(batch.Events) > asymptoteobserve.ShareMaxEventsPerBatch {
		writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("a batch holds at most %d events", asymptoteobserve.ShareMaxEventsPerBatch))
		return
	}
	for _, event := range batch.Events {
		if strings.TrimSpace(event.ID) == "" {
			writeError(w, http.StatusBadRequest, "every event needs an id")
			return
		}
	}
	s.traceMu.Lock()
	defer s.traceMu.Unlock()
	events, err := s.uploadedEvents(trace)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not read the trace")
		return
	}
	index := make(map[string]int, len(events))
	for i, event := range events {
		index[event.ID] = i
	}
	for _, event := range batch.Events {
		if i, known := index[event.ID]; known {
			events[i] = event
			continue
		}
		index[event.ID] = len(events)
		events = append(events, event)
	}
	if len(events) > maxTraceEvents {
		writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("a trace holds at most %d events", maxTraceEvents))
		return
	}
	sort.SliceStable(events, func(i, j int) bool { return events[i].Number < events[j].Number })
	encoded, err := json.Marshal(events)
	if err == nil {
		err = writeFileAtomic(s.traceEventsPath(trace), encoded)
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not store the events")
		return
	}
	updated, _, err := s.store.upsertTrace(externalID, s.now(), func(trace *SharedTrace, _ bool) {
		trace.EventCount = len(events)
		trace.LastEventID, trace.MaxNumber = "", 0
		if len(events) > 0 {
			last := events[len(events)-1]
			trace.LastEventID, trace.MaxNumber = last.ID, last.Number
		}
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not store the trace")
		return
	}
	writeJSON(w, http.StatusOK, asymptoteobserve.ShareBatchResultV1{Upserted: len(batch.Events), EventCount: updated.EventCount})
}

func (s *Server) uploadedEvents(trace SharedTrace) ([]asymptoteobserve.TraceEventV1, error) {
	raw, err := os.ReadFile(s.traceEventsPath(trace))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var events []asymptoteobserve.TraceEventV1
	return events, json.Unmarshal(raw, &events)
}

// autoShare publishes a session a device asked to share (`beacon share auto`): the hook wrote one
// session.share_requested event and the forwarder shipped it. It never changes a trace that exists.
func (s *Server) autoShare(request lineHead) {
	if request.Harness.Name == "" || request.Session.ID == "" {
		return
	}
	visibility := request.Share.Visibility
	if !asymptoteobserve.ValidShareVisibility(visibility) {
		visibility = asymptoteobserve.ShareVisibilityDirect
	}
	_, _ = s.shareSession(request.Harness.Name, request.Session.ID, visibility, "", false)
}

// shareSession publishes one ingested session as a trace that follows the session. With update it
// also applies visibility and title to a trace that already exists.
func (s *Server) shareSession(harness, sessionID, visibility, title string, update bool) (SharedTrace, error) {
	externalID := asymptoteobserve.ShareExternalID(harness, sessionID)
	trace, _, err := s.store.upsertTrace(externalID, s.now(), func(trace *SharedTrace, created bool) {
		if created {
			trace.Source, trace.Harness, trace.SessionID = traceSourceSession, harness, sessionID
			trace.Visibility = asymptoteobserve.ShareVisibilityDirect
		}
		if created || update {
			if visibility != "" {
				trace.Visibility = visibility
			}
			if title != "" {
				trace.Title = clip(title, 300)
			}
		}
	})
	return trace, err
}

// traceBundle is the trace as it is shown: the uploaded summary and events, or the session's
// events projected the way `beacon share` projects them.
func (s *Server) traceBundle(trace SharedTrace) (asymptoteobserve.TraceBundleV1, error) {
	bundle := asymptoteobserve.TraceBundleV1{SchemaVersion: asymptoteobserve.TraceSchemaVersion, ID: trace.ExternalID}
	if trace.Source == traceSourceUpload {
		if err := json.Unmarshal(trace.Summary, &bundle.Summary); err != nil {
			return bundle, err
		}
		s.traceMu.Lock()
		events, err := s.uploadedEvents(trace)
		s.traceMu.Unlock()
		bundle.Events = events
		_ = json.Unmarshal(trace.Provenance, &bundle.Provenance)
		return bundle, err
	}
	result, err := dashboard.ReadEvents(s.logPath, dashboard.EventQuery{Session: trace.SessionID, NoLimit: true})
	if err != nil {
		return bundle, err
	}
	dashboard.SortRecordsAppendOrder(result.Events)
	all := make([]asymptoteobserve.Event, 0, len(result.Events))
	for _, record := range result.Events {
		all = append(all, record.Event)
	}
	var events []asymptoteobserve.Event
	workingDirectory := ""
	for _, event := range all {
		if event.Session == nil || asymptoteobserve.ShareExternalID(event.Harness.Name, event.Session.ID) != trace.ExternalID {
			continue
		}
		if workingDirectory == "" {
			workingDirectory = event.Session.WorkingDirectory
		}
		events = append(events, event)
	}
	bundle = asymptoteobserve.BuildShareBundle(events, asymptoteobserve.ShareOptions{
		WorkingDirectory: workingDirectory,
		NoHomeLookup:     true,
		BeaconVersion:    version.GetVersion(),
		GeneratedAt:      s.now(),
	})
	bundle.ID = trace.ExternalID
	return bundle, nil
}

// handleTraceView serves a shared trace at /t/<id>, and the trace itself at /t/<id>.json. A
// private trace is shown only to the signed-in admin; to anyone else it does not exist.
func (s *Server) handleTraceView(w http.ResponseWriter, r *http.Request) {
	slug := strings.TrimPrefix(r.URL.Path, "/t/")
	asJSON := strings.HasSuffix(slug, ".json")
	slug = strings.TrimSuffix(slug, ".json")
	trace, ok := s.store.traceBySlug(slug)
	_, admin := s.adminSession(r)
	if !ok || slug == "" || (trace.Visibility == asymptoteobserve.ShareVisibilityPrivate && !admin) {
		s.renderStatus(w, r, http.StatusNotFound, "Trace not found", "This trace does not exist, or it is private.")
		return
	}
	bundle, err := s.traceBundle(trace)
	if err != nil {
		s.renderStatus(w, r, http.StatusInternalServerError, "Trace unavailable", "The server could not read this trace.")
		return
	}
	if !admin {
		s.store.countView(trace.ExternalID)
	}
	if asJSON {
		writeJSON(w, http.StatusOK, bundle)
		return
	}
	s.renderTrace(w, r, trace, bundle, admin)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

// --- feedback

// maxFeedbackReports and maxFeedbackBytes bound the feedback directory for reports sent without a
// credential that carries feedback:write.
const (
	maxFeedbackReports = 1000
	maxFeedbackBytes   = 64 << 20
)

// feedbackFull reports whether the feedback directory has reached either bound.
func feedbackFull(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	if len(entries) >= maxFeedbackReports {
		return true
	}
	var total int64
	for _, entry := range entries {
		if info, err := entry.Info(); err == nil {
			total += info.Size()
		}
	}
	return total >= maxFeedbackBytes
}

var feedbackIDPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// handleFeedback keeps a report `beacon feedback send` posts. On a self-hosted server it goes to
// whoever runs the server, not to the Beacon team.
func (s *Server) handleFeedback(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxJSONBody))
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, "the report is too large")
		return
	}
	var report struct {
		SchemaVersion string `json:"schema_version"`
		ReportID      string `json:"report_id"`
		SharedTraceID string `json:"shared_trace_id"`
	}
	if json.Unmarshal(body, &report) != nil || !strings.HasPrefix(report.SchemaVersion, "beacon.feedback.") {
		writeError(w, http.StatusBadRequest, "the body is not a beacon.feedback report")
		return
	}
	attributed := false
	if token := bearer(r); token != "" {
		cred, ok := s.store.credential(token, s.now(), kindCLI)
		if !ok {
			writeError(w, http.StatusUnauthorized, "the credential is missing, expired or revoked")
			return
		}
		attributed = cred.has(scopeFeedbackWrite)
	}
	id := report.ReportID
	if !feedbackIDPattern.MatchString(id) {
		id = "fb_" + hashSecret(string(body))[:24]
	}
	dir := filepath.Join(s.opts.DataDir, "feedback")
	path := filepath.Join(dir, hashSecret(id)[:32]+".json")
	duplicate := false
	if _, err := os.Stat(path); err == nil {
		duplicate = true
	} else {
		// Anyone who can reach the server may send a report without a credential, so what such
		// reports can take of the data directory, which the runtime log and state share, is capped.
		// A report from an enrolled CLI credential is always kept.
		if !attributed && feedbackFull(dir) {
			writeError(w, http.StatusInsufficientStorage, "the server holds as many feedback reports as it keeps; send it signed in")
			return
		}
		stored, _ := json.Marshal(map[string]any{
			"id":          id,
			"received_at": s.now().Format(time.RFC3339),
			"attributed":  attributed,
			"report":      json.RawMessage(body),
		})
		if err := writeFileAtomic(path, stored); err != nil {
			writeError(w, http.StatusInternalServerError, "could not store the report")
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":              id,
		"attributed":      attributed,
		"shared_trace_id": report.SharedTraceID,
		"duplicate":       duplicate,
	})
}
