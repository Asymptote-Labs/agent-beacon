package notify

import (
	"context"
	"fmt"
	"io"
	"path"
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
	// DefaultLongTaskThreshold is the minimum turn duration before agent.response.completed fires
	// a "long task finished" notification.
	DefaultLongTaskThreshold = 2 * time.Minute
	// DefaultRateLimit is the minimum interval between notifications for the same session and
	// trigger; bursts within the window collapse into one summary notification.
	DefaultRateLimit = time.Minute

	maxCommandRunes  = 80
	maxSessionEvents = 256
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
	sessionKey  string
	sessionID   string
	harness     string
	project     string
	tool        string
	command     string
	requestedAt time.Time
	dueAt       time.Time
}

type rateKey struct {
	session string
	trigger TriggerKind
}

type rateBucket struct {
	lastSent     time.Time
	pendingCount int
	lastPending  Notification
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

	singleScanner   *threatrules.EventScanner
	corrRules       []*threatrules.CompiledRule
	emittedFindings map[string]struct{}
	sessionBuf      map[string][]asymptoteobserve.Event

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
		events:            opts.Events,
		approvalWait:      opts.ApprovalWait,
		longTaskThreshold: opts.LongTaskThreshold,
		rateLimit:         opts.RateLimit,
		dashboardURL:      strings.TrimSpace(opts.DashboardURL),
		notifier:          opts.Notifier,
		warnOut:           opts.WarnOut,
		emittedFindings:   map[string]struct{}{},
		sessionBuf:        map[string][]asymptoteobserve.Event{},
		turnStarts:        map[string]time.Time{},
		buckets:           map[rateKey]*rateBucket{},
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
// ready. Prompt text is never placed in any notification.
func (e *Engine) ProcessEvent(ctx context.Context, event asymptoteobserve.Event, now time.Time) error {
	if err := e.Tick(ctx, now); err != nil {
		return err
	}

	evTime := eventTime(event, now)
	sessionID := sessionIDOf(event)
	sessionKey := sessionKeyOf(event)
	action := strings.TrimSpace(event.Event.Action)

	if e.events.Approval {
		e.handleApprovalEvent(event, action, sessionKey, sessionID, now)
	}

	if e.events.LongTask {
		if err := e.handleLongTaskEvent(ctx, event, action, sessionKey, sessionID, evTime, now); err != nil {
			return err
		}
	}

	if e.events.SessionIdle && action == "session.idle" {
		if err := e.emit(ctx, now, e.buildSessionIdleNotification(event, sessionID)); err != nil {
			return err
		}
	}

	if e.events.Finding {
		if err := e.handleFindingEvent(ctx, event, sessionKey, sessionID, now); err != nil {
			return err
		}
	}

	return e.Tick(ctx, now)
}

// Tick advances time-based triggers (pending approvals past the wait threshold and rate-limited
// burst summaries whose cooldown has elapsed).
func (e *Engine) Tick(ctx context.Context, now time.Time) error {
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
			if err := e.emit(ctx, now, e.buildApprovalNotification(p)); err != nil {
				return err
			}
		}
	}

	for key, bucket := range e.buckets {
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
		bucket.lastSent = now
		if err := e.notifier.Notify(ctx, n); err != nil {
			return err
		}
		_ = key
	}

	return nil
}

func (e *Engine) handleApprovalEvent(event asymptoteobserve.Event, action, sessionKey, sessionID string, now time.Time) {
	switch {
	case action == "approval.requested":
		p := &pendingApproval{
			id:          strings.TrimSpace(event.Event.ID),
			callKey:     actionCallKey(event),
			sessionKey:  sessionKey,
			sessionID:   sessionID,
			harness:     harnessLabel(event.Harness.Name),
			project:     projectLabel(event),
			tool:        approvalTool(event),
			command:     approvalCommand(event),
			requestedAt: now,
			dueAt:       now.Add(e.approvalWait),
		}
		e.pendingApprovals = append(e.pendingApprovals, p)

	case isApprovalDecision(event, action):
		e.resolveApproval(sessionKey, actionCallKey(event))

	case action == "session.ended":
		e.clearSessionApprovals(sessionKey)
	}
}

func isApprovalDecision(event asymptoteobserve.Event, action string) bool {
	if strings.HasPrefix(action, "approval.") && action != "approval.requested" {
		return true
	}
	if event.Approval != nil && strings.TrimSpace(event.Approval.Decision) != "" {
		return true
	}
	return false
}

func (e *Engine) resolveApproval(sessionKey, callKey string) {
	if len(e.pendingApprovals) == 0 {
		return
	}
	if callKey != "" {
		for i, p := range e.pendingApprovals {
			if p.sessionKey == sessionKey && p.callKey == callKey {
				e.pendingApprovals = append(e.pendingApprovals[:i], e.pendingApprovals[i+1:]...)
				return
			}
		}
	}
	// Fall back to resolving the oldest pending approval in the same session.
	for i, p := range e.pendingApprovals {
		if p.sessionKey == sessionKey {
			e.pendingApprovals = append(e.pendingApprovals[:i], e.pendingApprovals[i+1:]...)
			return
		}
	}
}

func (e *Engine) clearSessionApprovals(sessionKey string) {
	if len(e.pendingApprovals) == 0 {
		return
	}
	kept := e.pendingApprovals[:0]
	for _, p := range e.pendingApprovals {
		if p.sessionKey != sessionKey {
			kept = append(kept, p)
		}
	}
	e.pendingApprovals = kept
}

func (e *Engine) handleLongTaskEvent(ctx context.Context, event asymptoteobserve.Event, action, sessionKey, sessionID string, evTime, now time.Time) error {
	switch action {
	case "prompt.submitted":
		e.turnStarts[sessionKey] = evTime
	case "agent.response.completed":
		start, ok := e.turnStarts[sessionKey]
		if !ok {
			return nil
		}
		delete(e.turnStarts, sessionKey)
		elapsed := evTime.Sub(start)
		if elapsed >= e.longTaskThreshold {
			return e.emit(ctx, now, e.buildLongTaskNotification(event, sessionID, elapsed))
		}
	case "session.ended":
		delete(e.turnStarts, sessionKey)
	}
	return nil
}

func (e *Engine) handleFindingEvent(ctx context.Context, event asymptoteobserve.Event, sessionKey, sessionID string, now time.Time) error {
	if e.singleScanner == nil && len(e.corrRules) == 0 {
		return nil
	}
	minRank := threatrules.SeverityRank(asymptoteobserve.SeverityHigh)

	if e.singleScanner != nil {
		findings, err := e.singleScanner.ScanEvent(event)
		if err != nil {
			if e.warnOut != nil {
				fmt.Fprintf(e.warnOut, "warning: notify threatrules evaluation: %v\n", err)
			}
		} else {
			for _, f := range findings {
				if threatrules.SeverityRank(f.Severity) < minRank {
					continue
				}
				if !e.markFindingEmitted(f, event) {
					continue
				}
				if err := e.emit(ctx, now, e.buildFindingNotification(event, sessionID, f)); err != nil {
					return err
				}
			}
		}
	}

	if len(e.corrRules) > 0 {
		buf := append(e.sessionBuf[sessionKey], event)
		if len(buf) > maxSessionEvents {
			buf = append([]asymptoteobserve.Event(nil), buf[len(buf)-maxSessionEvents:]...)
		}
		e.sessionBuf[sessionKey] = buf
		res := threatrules.Scan(e.corrRules, buf)
		for _, f := range res.Findings {
			if threatrules.SeverityRank(f.Severity) < minRank {
				continue
			}
			if !e.markFindingEmitted(f, event) {
				continue
			}
			if err := e.emit(ctx, now, e.buildFindingNotification(event, sessionID, f)); err != nil {
				return err
			}
		}
	}

	return nil
}

func (e *Engine) markFindingEmitted(f threatrules.Finding, fallback asymptoteobserve.Event) bool {
	var b strings.Builder
	b.WriteString(f.RuleID)
	b.WriteByte('\x00')
	b.WriteString(f.SessionID)
	if len(f.Events) > 0 {
		for _, ev := range f.Events {
			b.WriteByte('\x00')
			if ev.Event.ID != "" {
				b.WriteString(ev.Event.ID)
			} else {
				b.WriteString(ev.Timestamp)
				b.WriteByte(':')
				b.WriteString(ev.Event.Action)
			}
		}
	} else {
		b.WriteByte('\x00')
		b.WriteString(fallback.Event.ID)
	}
	key := b.String()
	if _, seen := e.emittedFindings[key]; seen {
		return false
	}
	e.emittedFindings[key] = struct{}{}
	return true
}

func (e *Engine) emit(ctx context.Context, now time.Time, n Notification) error {
	sessionKey := n.SessionID
	if sessionKey == "" {
		sessionKey = n.Harness + "/" + n.Project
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
