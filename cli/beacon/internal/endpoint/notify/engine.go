package notify

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/threatrules"
)

const (
	// DefaultApprovalWait is how long an approval.requested event must remain unresolved before
	// Beacon notifies the user.
	DefaultApprovalWait = 30 * time.Second
	// DefaultLongTaskThreshold is the minimum turn duration before a turn-end event
	// (agent.response.completed or payloadless tool.completed) fires a "long task finished"
	// notification.
	DefaultLongTaskThreshold = 2 * time.Minute
	// DefaultRateLimit is the minimum interval between notifications for the same session and
	// trigger; bursts within the window collapse into one summary notification.
	DefaultRateLimit = time.Minute

	maxCommandRunes           = 80
	maxSessionEvents          = 256
	maxReportsPerPhase        = 16
	defaultSessionStateTTL    = 24 * time.Hour
	defaultMaxTrackedSessions = 512
	defaultEmittedFindingTTL  = 24 * time.Hour
	defaultMaxEmittedFindings = 4096
	defaultPruneInterval      = 5 * time.Minute
)

// Options configures a notification Engine.
type Options struct {
	Events            endpointconfig.NotifyEventSettings
	ApprovalWait      time.Duration
	LongTaskThreshold time.Duration
	RateLimit         time.Duration
	DashboardURL      string
	// Rules are compiled threat-detection rules. Only rules with severity high or critical are
	// retained and evaluated incrementally on incoming events.
	Rules    []*threatrules.CompiledRule
	Notifier Notifier
	WarnOut  io.Writer
}

type pendingApproval struct {
	id          string
	callKey     string
	actionID    string
	sessionKey  string
	sessionID   string
	harness     string
	project     string
	tool        string
	command     string
	requestedAt time.Time
	dueAt       time.Time
}

type sessionPhaseState struct {
	assigner *asymptoteobserve.PhaseAssigner
	phases   []asymptoteobserve.PhaseView
	offset   int
}

type rateKey struct {
	session string
	trigger TriggerKind
}

type queuedApproval struct {
	callKey      string
	actionID     string
	requestedAt  time.Time
	notification Notification
}

type rateBucket struct {
	lastSent         time.Time
	pendingCount     int
	lastPending      Notification
	pendingApprovals []queuedApproval
}

// Engine evaluates incoming runtime events against the four local notification triggers, applies
// per-session/per-trigger rate limiting with burst collapsing, and dispatches alerts through a
// Notifier.
type Engine struct {
	events            endpointconfig.NotifyEventSettings
	approvalWait      time.Duration
	longTaskThreshold time.Duration
	rateLimit         time.Duration
	dashboardURL      string
	notifier          Notifier
	warnOut           io.Writer

	sessionStateTTL    time.Duration
	maxTrackedSessions int
	emittedFindingTTL  time.Duration
	maxEmittedFindings int
	pruneInterval      time.Duration
	lastPrune          time.Time

	singleScanner   *threatrules.EventScanner
	corrRules       []*threatrules.CompiledRule
	emittedFindings map[string]time.Time
	sessionPhases   map[string]*sessionPhaseState
	sessionLastSeen map[string]time.Time

	pendingApprovals []*pendingApproval
	turnStarts       map[string]time.Time
	buckets          map[rateKey]*rateBucket
}

// NewEngine constructs an Engine from opts. Non-positive durations fall back to their defaults.
func NewEngine(opts Options) (*Engine, error) {
	if opts.ApprovalWait <= 0 {
		opts.ApprovalWait = DefaultApprovalWait
	}
	if opts.LongTaskThreshold <= 0 {
		opts.LongTaskThreshold = DefaultLongTaskThreshold
	}
	if opts.RateLimit <= 0 {
		opts.RateLimit = DefaultRateLimit
	}
	if opts.Notifier == nil {
		opts.Notifier = &PlatformNotifier{WarnOut: opts.WarnOut}
	}

	e := &Engine{
		events:             opts.Events,
		approvalWait:       opts.ApprovalWait,
		longTaskThreshold:  opts.LongTaskThreshold,
		rateLimit:          opts.RateLimit,
		dashboardURL:       strings.TrimSpace(opts.DashboardURL),
		notifier:           opts.Notifier,
		warnOut:            opts.WarnOut,
		sessionStateTTL:    defaultSessionStateTTL,
		maxTrackedSessions: defaultMaxTrackedSessions,
		emittedFindingTTL:  defaultEmittedFindingTTL,
		maxEmittedFindings: defaultMaxEmittedFindings,
		pruneInterval:      defaultPruneInterval,
		emittedFindings:    map[string]time.Time{},
		sessionPhases:      map[string]*sessionPhaseState{},
		sessionLastSeen:    map[string]time.Time{},
		turnStarts:         map[string]time.Time{},
		buckets:            map[rateKey]*rateBucket{},
	}

	if opts.Events.Finding && len(opts.Rules) > 0 {
		minRank := threatrules.SeverityRank(asymptoteobserve.SeverityHigh)
		var single []*threatrules.CompiledRule
		for _, r := range opts.Rules {
			if r == nil || r.Rule() == nil {
				continue
			}
			if threatrules.SeverityRank(r.Rule().Severity) < minRank {
				continue
			}
			if r.Rule().Correlation != nil {
				e.corrRules = append(e.corrRules, r)
			} else {
				single = append(single, r)
			}
		}
		if len(single) > 0 {
			scanner, err := threatrules.NewEventScanner(single)
			if err != nil {
				return nil, fmt.Errorf("init finding scanner: %w", err)
			}
			e.singleScanner = scanner
		}
	}

	return e, nil
}

// ProcessEvent ingests one runtime event at clock time now and delivers any notifications that are
// ready. Prompt text is never placed in any notification. Delivery failures never skip state
// transitions for the incoming event; all errors are collected and returned together.
func (e *Engine) ProcessEvent(ctx context.Context, event asymptoteobserve.Event, now time.Time) error {
	var errs []error
	if err := e.Tick(ctx, now); err != nil {
		errs = append(errs, err)
	}

	evTime := eventTime(event, now)
	sessionID := sessionIDOf(event)
	sessionKey := sessionKeyOf(event)
	action := strings.TrimSpace(event.Event.Action)

	if action != "session.ended" {
		e.sessionLastSeen[sessionKey] = now
	}

	if e.events.Approval {
		e.handleApprovalEvent(event, action, sessionKey, sessionID, evTime, now)
	}

	if e.events.LongTask {
		if err := e.handleLongTaskEvent(ctx, event, action, sessionKey, sessionID, evTime, now); err != nil {
			errs = append(errs, err)
		}
	}

	if e.events.SessionIdle && isSessionIdleEvent(event, action) {
		if err := e.emit(ctx, now, sessionKey, e.buildSessionIdleNotification(event, sessionID)); err != nil {
			errs = append(errs, err)
		}
	}

	if e.events.Finding {
		if err := e.handleFindingEvent(ctx, event, sessionKey, sessionID, now); err != nil {
			errs = append(errs, err)
		}
	}

	if action == "session.ended" {
		e.clearSessionState(sessionKey)
	}

	if err := e.Tick(ctx, now); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// Tick advances time-based triggers (pending approvals past the wait threshold and rate-limited
// burst summaries whose cooldown has elapsed) and prunes expired state.
func (e *Engine) Tick(ctx context.Context, now time.Time) error {
	var errs []error

	if e.events.Approval && len(e.pendingApprovals) > 0 {
		remaining := e.pendingApprovals[:0]
		var expired []*pendingApproval
		for _, p := range e.pendingApprovals {
			if !now.Before(p.dueAt) {
				expired = append(expired, p)
			} else {
				remaining = append(remaining, p)
			}
		}
		e.pendingApprovals = remaining
		for _, p := range expired {
			if err := e.emitApproval(ctx, now, p); err != nil {
				errs = append(errs, err)
			}
		}
	}

	for _, bucket := range e.buckets {
		if bucket.pendingCount == 0 {
			continue
		}
		if now.Sub(bucket.lastSent) < e.rateLimit {
			continue
		}
		n := bucket.lastPending
		if bucket.pendingCount > 1 {
			n = collapseBurstNotification(n, bucket.pendingCount)
		}
		bucket.pendingCount = 0
		bucket.lastPending = Notification{}
		bucket.pendingApprovals = nil
		bucket.lastSent = now
		if err := e.notifier.Notify(ctx, n); err != nil {
			errs = append(errs, err)
		}
	}

	e.maybePruneState(now)
	return errors.Join(errs...)
}

func (e *Engine) handleApprovalEvent(event asymptoteobserve.Event, action, sessionKey, sessionID string, evTime, now time.Time) {
	switch {
	case action == "approval.requested":
		p := &pendingApproval{
			id:          strings.TrimSpace(event.Event.ID),
			callKey:     actionCallKey(event),
			actionID:    actionIDOf(event),
			sessionKey:  sessionKey,
			sessionID:   sessionID,
			harness:     harnessLabel(event.Harness.Name),
			project:     projectLabel(event),
			tool:        approvalTool(event),
			command:     approvalCommand(event),
			requestedAt: evTime,
			dueAt:       now.Add(e.approvalWait),
		}
		e.pendingApprovals = append(e.pendingApprovals, p)

	case isApprovalDecision(event, action):
		e.resolveApproval(sessionKey, actionCallKey(event), actionIDOf(event))

	case action == "session.ended":
		e.clearSessionApprovals(sessionKey)

	case action == "prompt.submitted":
		// Runtimes with OTLP telemetry (Claude Code, Codex) export a second copy of the current
		// turn's prompt.submitted a few seconds after the hook wrote it. Only clear approvals that
		// were requested strictly before this prompt's own event timestamp so a late duplicate of
		// the turn's opening prompt never drops an active permission prompt.
		e.clearSessionApprovalsBefore(sessionKey, evTime, false)

	case isTurnEndEvent(event, action):
		e.clearSessionApprovalsBefore(sessionKey, evTime, true)

	case isToolCallPhase(action):
		// Runtimes whose PermissionRequest hook only records approval.requested (such as Claude
		// Code and Devin) never emit an approval decision event; subsequent tool-call activity
		// for the same call means the operator already answered.
		e.resolveApproval(sessionKey, actionCallKey(event), actionIDOf(event))
	}
}

func isApprovalDecision(event asymptoteobserve.Event, action string) bool {
	if strings.HasPrefix(action, "approval.") && action != "approval.requested" {
		return true
	}
	if event.Approval != nil {
		decision := strings.TrimSpace(event.Approval.Decision)
		if decision != "" && !strings.EqualFold(decision, asymptoteobserve.ApprovalDecisionRequested) {
			return true
		}
	}
	return false
}

func isTurnEndEvent(event asymptoteobserve.Event, action string) bool {
	return action == "agent.response.completed" || asymptoteobserve.IsPayloadlessTurnEnd(event)
}

func isToolCallPhase(action string) bool {
	call, _ := asymptoteobserve.ToolCallAction(action)
	return call
}

// isSessionIdleEvent matches explicit session.idle actions as well as the session.status form
// written by the OpenCode and Kilo adapters (opencode_event.go writes action "session.status"
// with message "<platform> session idle" and raw payload carrying type="session.idle" or
// status.type="idle").
func isSessionIdleEvent(event asymptoteobserve.Event, action string) bool {
	if action == "session.idle" {
		return true
	}
	if action != "session.status" {
		return false
	}
	if status, ok := rawSessionStatus(event.Raw); ok {
		return status == "idle"
	}
	msg := strings.ToLower(strings.TrimSpace(event.Message))
	return msg == "session idle" || strings.HasSuffix(msg, " session idle")
}

// rawSessionStatus inspects event.Raw for an OpenCode/Kilo-style session status or session.idle
// envelope. It returns (status, true) when a structured status or idle event type is present.
func rawSessionStatus(raw map[string]interface{}) (string, bool) {
	if len(raw) == 0 {
		return "", false
	}
	checkPayload := func(m map[string]interface{}) (string, bool) {
		if len(m) == 0 {
			return "", false
		}
		for _, k := range []string{"type", "event_type", "hook"} {
			if s, ok := m[k].(string); ok && strings.EqualFold(strings.TrimSpace(s), "session.idle") {
				return "idle", true
			}
		}
		for _, container := range []map[string]interface{}{
			m,
			nestedMap(m, "properties"),
			nestedMap(m, "data"),
			nestedMap(nestedMap(m, "event"), "properties"),
			nestedMap(nestedMap(m, "event"), "data"),
		} {
			if status := nestedMap(container, "status"); len(status) > 0 {
				if s, ok := status["type"].(string); ok && strings.TrimSpace(s) != "" {
					return strings.ToLower(strings.TrimSpace(s)), true
				}
			}
		}
		return "", false
	}
	if status, ok := checkPayload(raw); ok {
		return status, true
	}
	for _, v := range raw {
		if sub, ok := v.(map[string]interface{}); ok {
			if status, found := checkPayload(sub); found {
				return status, true
			}
		}
	}
	return "", false
}

func nestedMap(m map[string]interface{}, key string) map[string]interface{} {
	if m == nil {
		return nil
	}
	sub, _ := m[key].(map[string]interface{})
	return sub
}

func (e *Engine) approvalBucket(sessionKey string) *rateBucket {
	return e.buckets[rateKey{session: sessionKey, trigger: TriggerApproval}]
}

func syncApprovalBucket(bucket *rateBucket) {
	if bucket == nil {
		return
	}
	bucket.pendingCount = len(bucket.pendingApprovals)
	if bucket.pendingCount == 0 {
		bucket.lastPending = Notification{}
		return
	}
	bucket.lastPending = bucket.pendingApprovals[bucket.pendingCount-1].notification
}

func (e *Engine) resolveApproval(sessionKey, callKey, actionID string) {
	bucket := e.approvalBucket(sessionKey)
	hasQueued := bucket != nil && len(bucket.pendingApprovals) > 0
	if len(e.pendingApprovals) == 0 && !hasQueued {
		return
	}
	removePending := func(match func(*pendingApproval) bool) bool {
		for i, p := range e.pendingApprovals {
			if p.sessionKey == sessionKey && match(p) {
				e.pendingApprovals = append(e.pendingApprovals[:i], e.pendingApprovals[i+1:]...)
				return true
			}
		}
		return false
	}
	removeQueued := func(match func(queuedApproval) bool) bool {
		if !hasQueued {
			return false
		}
		for i, q := range bucket.pendingApprovals {
			if match(q) {
				bucket.pendingApprovals = append(bucket.pendingApprovals[:i], bucket.pendingApprovals[i+1:]...)
				syncApprovalBucket(bucket)
				return true
			}
		}
		return false
	}

	if callKey != "" {
		if removePending(func(p *pendingApproval) bool { return p.callKey == callKey }) {
			return
		}
		if removeQueued(func(q queuedApproval) bool { return q.callKey == callKey }) {
			return
		}
	}
	if actionID != "" {
		if removePending(func(p *pendingApproval) bool { return p.actionID == actionID }) {
			return
		}
		if removeQueued(func(q queuedApproval) bool { return q.actionID == actionID }) {
			return
		}
	}
	if callKey != "" || actionID != "" {
		// When the resolving event names a specific call, only fall back to an untagged pending
		// entry in the same session so a late decision for one call never cancels a different
		// named call.
		if removeQueued(func(q queuedApproval) bool { return q.callKey == "" && q.actionID == "" }) {
			return
		}
		removePending(func(p *pendingApproval) bool { return p.callKey == "" && p.actionID == "" })
		return
	}
	// Decision carries no call identifier: fall back to the oldest unresolved approval in the
	// session (already-expired rate-limited entries first, then still-waiting entries).
	if removeQueued(func(queuedApproval) bool { return true }) {
		return
	}
	removePending(func(*pendingApproval) bool { return true })
}

func (e *Engine) clearSessionApprovals(sessionKey string) {
	if len(e.pendingApprovals) > 0 {
		kept := e.pendingApprovals[:0]
		for _, p := range e.pendingApprovals {
			if p.sessionKey != sessionKey {
				kept = append(kept, p)
			}
		}
		e.pendingApprovals = kept
	}
	if bucket := e.approvalBucket(sessionKey); bucket != nil && len(bucket.pendingApprovals) > 0 {
		bucket.pendingApprovals = nil
		syncApprovalBucket(bucket)
	}
}

func (e *Engine) clearSessionApprovalsBefore(sessionKey string, cutoff time.Time, inclusive bool) {
	shouldClear := func(requestedAt time.Time) bool {
		if inclusive {
			return !requestedAt.After(cutoff)
		}
		return requestedAt.Before(cutoff)
	}
	if len(e.pendingApprovals) > 0 {
		kept := e.pendingApprovals[:0]
		for _, p := range e.pendingApprovals {
			if p.sessionKey == sessionKey && shouldClear(p.requestedAt) {
				continue
			}
			kept = append(kept, p)
		}
		e.pendingApprovals = kept
	}
	if bucket := e.approvalBucket(sessionKey); bucket != nil && len(bucket.pendingApprovals) > 0 {
		kept := bucket.pendingApprovals[:0]
		for _, q := range bucket.pendingApprovals {
			if shouldClear(q.requestedAt) {
				continue
			}
			kept = append(kept, q)
		}
		bucket.pendingApprovals = kept
		syncApprovalBucket(bucket)
	}
}

func (e *Engine) clearSessionState(sessionKey string) {
	e.clearSessionApprovals(sessionKey)
	delete(e.turnStarts, sessionKey)
	delete(e.sessionPhases, sessionKey)
	delete(e.sessionLastSeen, sessionKey)
	for key, bucket := range e.buckets {
		if key.session == sessionKey && bucket.pendingCount == 0 {
			delete(e.buckets, key)
		}
	}
}

func (e *Engine) maybePruneState(now time.Time) {
	needsCapPrune := len(e.sessionLastSeen) > e.maxTrackedSessions || len(e.emittedFindings) > e.maxEmittedFindings
	if !needsCapPrune && !e.lastPrune.IsZero() && now.Sub(e.lastPrune) < e.pruneInterval {
		return
	}
	e.pruneState(now)
}

func (e *Engine) pruneState(now time.Time) {
	e.lastPrune = now

	activePending := map[string]bool{}
	for _, p := range e.pendingApprovals {
		activePending[p.sessionKey] = true
	}

	// Evict idle sessions past TTL so sessions that never emit session.ended cannot leak memory.
	if e.sessionStateTTL > 0 {
		for sk, lastSeen := range e.sessionLastSeen {
			if now.Sub(lastSeen) >= e.sessionStateTTL && !activePending[sk] {
				e.clearSessionState(sk)
			}
		}
	}

	// Enforce hard cap on tracked sessions, evicting least-recently-seen inactive sessions first.
	if e.maxTrackedSessions > 0 && len(e.sessionLastSeen) > e.maxTrackedSessions {
		type sessionAge struct {
			key      string
			lastSeen time.Time
		}
		candidates := make([]sessionAge, 0, len(e.sessionLastSeen))
		for sk, ts := range e.sessionLastSeen {
			if activePending[sk] {
				continue
			}
			candidates = append(candidates, sessionAge{key: sk, lastSeen: ts})
		}
		sort.Slice(candidates, func(i, j int) bool {
			return candidates[i].lastSeen.Before(candidates[j].lastSeen)
		})
		excess := len(e.sessionLastSeen) - e.maxTrackedSessions
		for i := 0; i < len(candidates) && excess > 0; i++ {
			e.clearSessionState(candidates[i].key)
			excess--
		}
	}

	// Evict expired rate buckets once their cooldown elapsed and no burst is pending.
	for key, bucket := range e.buckets {
		if bucket.pendingCount > 0 {
			continue
		}
		if now.Sub(bucket.lastSent) < e.rateLimit {
			continue
		}
		if _, alive := e.sessionLastSeen[key.session]; !alive || (e.sessionStateTTL > 0 && now.Sub(bucket.lastSent) >= e.sessionStateTTL) {
			delete(e.buckets, key)
		}
	}

	// Evict expired finding dedupe keys by age, then by LRU cap.
	if e.emittedFindingTTL > 0 {
		for k, ts := range e.emittedFindings {
			if now.Sub(ts) >= e.emittedFindingTTL {
				delete(e.emittedFindings, k)
			}
		}
	}
	if e.maxEmittedFindings > 0 && len(e.emittedFindings) > e.maxEmittedFindings {
		type findingAge struct {
			key string
			at  time.Time
		}
		entries := make([]findingAge, 0, len(e.emittedFindings))
		for k, ts := range e.emittedFindings {
			entries = append(entries, findingAge{key: k, at: ts})
		}
		sort.Slice(entries, func(i, j int) bool {
			return entries[i].at.Before(entries[j].at)
		})
		excess := len(e.emittedFindings) - e.maxEmittedFindings
		for i := 0; i < excess && i < len(entries); i++ {
			delete(e.emittedFindings, entries[i].key)
		}
	}
}

func (e *Engine) handleLongTaskEvent(ctx context.Context, event asymptoteobserve.Event, action, sessionKey, sessionID string, evTime, now time.Time) error {
	switch {
	case action == "prompt.submitted":
		if prev, ok := e.turnStarts[sessionKey]; !ok || !evTime.Before(prev) {
			e.turnStarts[sessionKey] = evTime
		}
	case isTurnEndEvent(event, action):
		start, ok := e.turnStarts[sessionKey]
		if !ok {
			return nil
		}
		delete(e.turnStarts, sessionKey)
		elapsed := evTime.Sub(start)
		if elapsed >= e.longTaskThreshold {
			return e.emit(ctx, now, sessionKey, e.buildLongTaskNotification(event, sessionID, elapsed))
		}
	case action == "session.ended":
		delete(e.turnStarts, sessionKey)
	}
	return nil
}

func (e *Engine) ingestPhase(sessionKey string, event asymptoteobserve.Event) (*sessionPhaseState, *asymptoteobserve.PhaseView) {
	state, ok := e.sessionPhases[sessionKey]
	if !ok {
		state = &sessionPhaseState{assigner: asymptoteobserve.NewPhaseAssigner()}
		e.sessionPhases[sessionKey] = state
	}
	idx, first := state.assigner.Add(event)
	if first != nil {
		first.Merge()
		state.phases = append(state.phases, *first)
		if len(state.phases) > maxSessionEvents {
			drop := len(state.phases) - maxSessionEvents
			state.phases = append([]asymptoteobserve.PhaseView(nil), state.phases[drop:]...)
			state.offset += drop
		}
		return state, &state.phases[len(state.phases)-1]
	}
	local := idx - state.offset
	if local < 0 || local >= len(state.phases) {
		return state, nil
	}
	phase := &state.phases[local]
	if len(phase.Reports) < maxReportsPerPhase {
		phase.Reports = append(phase.Reports, event)
		phase.Merge()
	}
	return state, phase
}

func (e *Engine) handleFindingEvent(ctx context.Context, event asymptoteobserve.Event, sessionKey, sessionID string, now time.Time) error {
	if e.singleScanner == nil && len(e.corrRules) == 0 {
		return nil
	}
	minRank := threatrules.SeverityRank(asymptoteobserve.SeverityHigh)
	state, updatedPhase := e.ingestPhase(sessionKey, event)
	var errs []error

	if e.singleScanner != nil && updatedPhase != nil {
		findings, err := e.singleScanner.ScanEvent(updatedPhase.Event)
		if err != nil {
			if e.warnOut != nil {
				fmt.Fprintf(e.warnOut, "warning: notify threatrules evaluation: %v\n", err)
			}
		} else {
			evKey := phaseEvidenceKey(*updatedPhase)
			for _, f := range findings {
				if threatrules.SeverityRank(f.Severity) < minRank {
					continue
				}
				if !e.markFindingEmitted(f.RuleID, sessionKey, []string{evKey}, now) {
					continue
				}
				if err := e.emit(ctx, now, sessionKey, e.buildFindingNotification(updatedPhase.Event, sessionID, f)); err != nil {
					errs = append(errs, err)
				}
			}
		}
	}

	if len(e.corrRules) > 0 && len(state.phases) > 0 {
		events := make([]asymptoteobserve.Event, len(state.phases))
		for i := range state.phases {
			events[i] = state.phases[i].Event
		}
		at := threatrules.SortOrder(events)
		if at != nil {
			sorted := make([]asymptoteobserve.Event, len(events))
			for i, k := range at {
				sorted[i] = events[k]
			}
			events = sorted
		}
		res := threatrules.Scan(e.corrRules, events)
		for _, f := range res.Findings {
			if threatrules.SeverityRank(f.Severity) < minRank {
				continue
			}
			evKeys := make([]string, 0, len(f.Indexes))
			for _, idx := range f.Indexes {
				orig := idx
				if at != nil && idx >= 0 && idx < len(at) {
					orig = at[idx]
				}
				if orig >= 0 && orig < len(state.phases) {
					evKeys = append(evKeys, phaseEvidenceKey(state.phases[orig]))
				}
			}
			if len(evKeys) == 0 && updatedPhase != nil {
				evKeys = []string{phaseEvidenceKey(*updatedPhase)}
			}
			if !e.markFindingEmitted(f.RuleID, sessionKey, evKeys, now) {
				continue
			}
			notifEvent := event
			if updatedPhase != nil {
				notifEvent = updatedPhase.Event
			}
			if err := e.emit(ctx, now, sessionKey, e.buildFindingNotification(notifEvent, sessionID, f)); err != nil {
				errs = append(errs, err)
			}
		}
	}

	return errors.Join(errs...)
}

func phaseEvidenceKey(phase asymptoteobserve.PhaseView) string {
	if phase.ID != "" {
		return phase.ID
	}
	if phase.ActionID != "" {
		return phase.Kind + ":" + phase.ActionID
	}
	if phase.Event.Event.ID != "" {
		return phase.Event.Event.ID
	}
	return phase.Event.Timestamp + ":" + phase.Event.Event.Action
}

func (e *Engine) markFindingEmitted(ruleID, sessionKey string, evidenceKeys []string, now time.Time) bool {
	var b strings.Builder
	b.WriteString(ruleID)
	b.WriteByte('\x00')
	b.WriteString(sessionKey)
	for _, evKey := range evidenceKeys {
		b.WriteByte('\x00')
		b.WriteString(evKey)
	}
	key := b.String()
	if _, seen := e.emittedFindings[key]; seen {
		return false
	}
	e.emittedFindings[key] = now
	return true
}

func (e *Engine) emitApproval(ctx context.Context, now time.Time, p *pendingApproval) error {
	n := e.buildApprovalNotification(p)
	sessionKey := p.sessionKey
	if sessionKey == "" {
		sessionKey = n.SessionID
	}
	if sessionKey == "" {
		sessionKey = n.Harness + "\x00" + n.Project
	}
	key := rateKey{session: sessionKey, trigger: TriggerApproval}
	bucket, ok := e.buckets[key]
	if !ok {
		bucket = &rateBucket{}
		e.buckets[key] = bucket
	}
	if bucket.lastSent.IsZero() || now.Sub(bucket.lastSent) >= e.rateLimit {
		bucket.lastSent = now
		bucket.pendingCount = 0
		bucket.lastPending = Notification{}
		bucket.pendingApprovals = nil
		return e.notifier.Notify(ctx, n)
	}
	bucket.pendingApprovals = append(bucket.pendingApprovals, queuedApproval{
		callKey:      p.callKey,
		actionID:     p.actionID,
		requestedAt:  p.requestedAt,
		notification: n,
	})
	syncApprovalBucket(bucket)
	return nil
}

func (e *Engine) emit(ctx context.Context, now time.Time, sessionKey string, n Notification) error {
	if sessionKey == "" {
		sessionKey = n.SessionID
	}
	if sessionKey == "" {
		sessionKey = n.Harness + "\x00" + n.Project
	}
	key := rateKey{session: sessionKey, trigger: n.Trigger}
	bucket, ok := e.buckets[key]
	if !ok {
		bucket = &rateBucket{}
		e.buckets[key] = bucket
	}
	if bucket.lastSent.IsZero() || now.Sub(bucket.lastSent) >= e.rateLimit {
		bucket.lastSent = now
		bucket.pendingCount = 0
		return e.notifier.Notify(ctx, n)
	}
	bucket.pendingCount++
	bucket.lastPending = n
	return nil
}

func (e *Engine) buildApprovalNotification(p *pendingApproval) Notification {
	detail := "Approval waiting"
	switch {
	case p.tool != "" && p.command != "":
		detail = fmt.Sprintf("Approval waiting: %s (%s)", p.tool, p.command)
	case p.command != "":
		detail = fmt.Sprintf("Approval waiting: %s", p.command)
	case p.tool != "":
		detail = fmt.Sprintf("Approval waiting: %s", p.tool)
	}
	return Notification{
		Trigger:   TriggerApproval,
		Urgency:   UrgencyNormal,
		SessionID: p.sessionID,
		Harness:   p.harness,
		Project:   p.project,
		Title:     formatTitle(p.harness, p.project),
		Subtitle:  "Approval waiting",
		Body:      detail,
		OpenURL:   SessionDashboardURL(e.dashboardURL, p.sessionID),
	}
}

func (e *Engine) buildLongTaskNotification(event asymptoteobserve.Event, sessionID string, elapsed time.Duration) Notification {
	harness := harnessLabel(event.Harness.Name)
	project := projectLabel(event)
	return Notification{
		Trigger:   TriggerLongTask,
		Urgency:   UrgencyNormal,
		SessionID: sessionID,
		Harness:   harness,
		Project:   project,
		Title:     formatTitle(harness, project),
		Subtitle:  "Task finished",
		Body:      fmt.Sprintf("Agent finished after %s", formatShortDuration(elapsed)),
		OpenURL:   SessionDashboardURL(e.dashboardURL, sessionID),
	}
}

func (e *Engine) buildSessionIdleNotification(event asymptoteobserve.Event, sessionID string) Notification {
	harness := harnessLabel(event.Harness.Name)
	project := projectLabel(event)
	return Notification{
		Trigger:   TriggerSessionIdle,
		Urgency:   UrgencyNormal,
		SessionID: sessionID,
		Harness:   harness,
		Project:   project,
		Title:     formatTitle(harness, project),
		Subtitle:  "Session idle",
		Body:      "Agent session is idle and waiting for input",
		OpenURL:   SessionDashboardURL(e.dashboardURL, sessionID),
	}
}

func (e *Engine) buildFindingNotification(event asymptoteobserve.Event, sessionID string, f threatrules.Finding) Notification {
	harness := harnessLabel(event.Harness.Name)
	project := projectLabel(event)
	label := strings.TrimSpace(f.Title)
	if label == "" {
		label = f.RuleID
	}
	sev := strings.ToUpper(string(f.Severity))
	body := fmt.Sprintf("[%s] %s", sev, label)
	if reason := sanitizeOneLine(f.Reason, 120); reason != "" {
		body += ": " + reason
	}
	return Notification{
		Trigger:   TriggerFinding,
		Urgency:   UrgencyCritical,
		SessionID: sessionID,
		Harness:   harness,
		Project:   project,
		Title:     formatTitle(harness, project),
		Subtitle:  fmt.Sprintf("%s security finding", sev),
		Body:      body,
		OpenURL:   SessionDashboardURL(e.dashboardURL, sessionID),
	}
}

func collapseBurstNotification(last Notification, count int) Notification {
	collapsed := last
	switch last.Trigger {
	case TriggerApproval:
		collapsed.Subtitle = "Approvals waiting"
		collapsed.Body = fmt.Sprintf("%d approvals waiting", count)
	case TriggerLongTask:
		collapsed.Subtitle = "Tasks finished"
		collapsed.Body = fmt.Sprintf("%d tasks finished", count)
	case TriggerSessionIdle:
		collapsed.Subtitle = "Session idle"
		collapsed.Body = fmt.Sprintf("%d idle updates", count)
	case TriggerFinding:
		collapsed.Subtitle = "Security findings"
		collapsed.Body = fmt.Sprintf("%d high-severity findings", count)
	default:
		collapsed.Body = fmt.Sprintf("%d notifications", count)
	}
	return collapsed
}

func formatTitle(harness, project string) string {
	switch {
	case harness != "" && project != "":
		return fmt.Sprintf("Beacon · %s (%s)", harness, project)
	case harness != "":
		return fmt.Sprintf("Beacon · %s", harness)
	case project != "":
		return fmt.Sprintf("Beacon (%s)", project)
	default:
		return "Beacon"
	}
}

func harnessLabel(name string) string {
	canonical := asymptoteobserve.NormalizeHarnessName(name)
	for _, h := range asymptoteobserve.Harnesses() {
		if h.Name == canonical {
			return h.DisplayName
		}
	}
	if canonical != "" {
		return canonical
	}
	return strings.TrimSpace(name)
}

func projectLabel(event asymptoteobserve.Event) string {
	var candidates []string
	if event.Session != nil {
		candidates = append(candidates, event.Session.WorkingDirectory)
	}
	candidates = append(candidates, event.Repository)
	if event.Run != nil {
		candidates = append(candidates, event.Run.Repository)
	}
	for _, candidate := range candidates {
		cleaned := strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(candidate), "\\", "/"), "/")
		if cleaned == "" {
			continue
		}
		if base := path.Base(cleaned); base != "" && base != "." && base != "/" {
			return base
		}
	}
	return ""
}

func sessionIDOf(event asymptoteobserve.Event) string {
	if event.Session != nil {
		return strings.TrimSpace(event.Session.ID)
	}
	return ""
}

func sessionKeyOf(event asymptoteobserve.Event) string {
	if id := sessionIDOf(event); id != "" {
		return id
	}
	return harnessLabel(event.Harness.Name) + "\x00" + projectLabel(event)
}

func actionCallKey(event asymptoteobserve.Event) string {
	if id := asymptoteobserve.ToolCallID(&event); id != "" {
		return id
	}
	return actionIDOf(event)
}

func actionIDOf(event asymptoteobserve.Event) string {
	if event.Action != nil {
		if id := strings.TrimSpace(event.Action.ID); id != "" {
			return id
		}
	}
	return ""
}

func approvalTool(event asymptoteobserve.Event) string {
	if event.Tool != nil && strings.TrimSpace(event.Tool.Name) != "" {
		return sanitizeOneLine(event.Tool.Name, 40)
	}
	if event.MCP != nil {
		name := strings.Trim(strings.TrimSpace(event.MCP.Server)+"."+strings.TrimSpace(event.MCP.Tool), ".")
		if name != "" {
			return sanitizeOneLine(name, 40)
		}
	}
	return ""
}

func approvalCommand(event asymptoteobserve.Event) string {
	if event.Command != nil && strings.TrimSpace(event.Command.Command) != "" {
		return sanitizeOneLine(event.Command.Command, maxCommandRunes)
	}
	if event.Tool != nil && strings.TrimSpace(event.Tool.Command) != "" {
		return sanitizeOneLine(event.Tool.Command, maxCommandRunes)
	}
	if event.Tool != nil && strings.TrimSpace(event.Tool.Path) != "" {
		return sanitizeOneLine(event.Tool.Path, maxCommandRunes)
	}
	if event.File != nil && strings.TrimSpace(event.File.Path) != "" {
		return sanitizeOneLine(event.File.Path, maxCommandRunes)
	}
	return ""
}

func eventTime(event asymptoteobserve.Event, fallback time.Time) time.Time {
	if parsed, err := asymptoteobserve.ParseTimestamp(event.Timestamp); err == nil {
		return parsed
	}
	return fallback
}

func formatShortDuration(d time.Duration) string {
	d = d.Round(time.Second)
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	hours := d / time.Hour
	d -= hours * time.Hour
	mins := d / time.Minute
	d -= mins * time.Minute
	secs := d / time.Second
	if hours > 0 {
		return fmt.Sprintf("%dh%dm", hours, mins)
	}
	if secs == 0 {
		return fmt.Sprintf("%dm", mins)
	}
	return fmt.Sprintf("%dm%ds", mins, secs)
}

func sanitizeOneLine(s string, maxRunes int) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	runes := []rune(s)
	if maxRunes <= 1 {
		return string(runes[:maxRunes])
	}
	return string(runes[:maxRunes-1]) + "…"
}
