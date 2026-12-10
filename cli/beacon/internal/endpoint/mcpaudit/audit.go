// Package mcpaudit compares current MCP configuration with observed local activity.
package mcpaudit

import (
	"cmp"
	"math"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/inventory"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

const (
	Used          = "used"
	PossiblyUsed  = "possibly used"
	NoTelemetry   = "no telemetry"
	NoCalls       = "no observed calls"
	NotConfigured = "observed, not in current config scan"
)

type Location struct {
	File string `json:"file"`
	Key  string `json:"key"`
}

type Stats struct {
	Calls               int        `json:"calls"`
	KnownOutcomes       int        `json:"known_outcomes"`
	Failures            int        `json:"failures"`
	FailureRate         *float64   `json:"failure_rate"`
	ConflictingOutcomes int        `json:"conflicting_outcomes"`
	UnmatchedEvents     int        `json:"unmatched_events"`
	DurationSamples     int        `json:"duration_samples"`
	P50MS               *int64     `json:"p50_ms"`
	P95MS               *int64     `json:"p95_ms"`
	LastUsed            *time.Time `json:"last_used"`
	durations           []int64
}

type Tool struct {
	Name string `json:"name"`
	Stats
}

type Server struct {
	Agent     string     `json:"agent"`
	Name      string     `json:"server"`
	Status    string     `json:"status"`
	Locations []Location `json:"locations,omitempty"`
	Tools     []Tool     `json:"tools,omitempty"`
	Stats
	tools map[string]*Stats
}

type Report struct {
	Since                time.Time `json:"since"`
	Until                time.Time `json:"until"`
	UsageScope           string    `json:"usage_scope"`
	Servers              []Server  `json:"servers"`
	OutsideConfig        []Server  `json:"outside_config"`
	UnattributedActivity int       `json:"unattributed_activity"`
}

type serverKey struct{ agent, name string }
type target struct{ server, tool string }
type callKey struct{ agent, host, profile, session, id string }

type observation struct {
	targets                  map[target]struct{}
	possible                 map[string]struct{}
	start, invoked, terminal time.Time
	completed, failed        bool
	duration                 *int64
	conflictingDuration      bool
}

// Scan consumes the retained stream before cutting it into a time window, so a terminal
// event cannot turn a call with a known pre-window start into a new in-window call.
func Scan(config []inventory.MCPServer, cwd string, since, until time.Time, stream func(func(schema.Event) error) error, unused bool) (Report, error) {
	report := Report{Since: since, Until: until, UsageScope: "local log across projects", Servers: []Server{}, OutsideConfig: []Server{}}
	rows := map[serverKey]*Server{}
	configured := map[string][]string{}
	for _, entry := range config {
		key := serverKey{agentName(entry.Runtime), normalize(entry.ServerName)}
		if key.agent == "" || key.name == "" {
			continue
		}
		var locations []Location
		for _, source := range entry.SourceKeys {
			if sourceInProject(source, cwd) {
				locations = append(locations, Location{entry.SourcePath, source})
			}
		}
		if len(entry.SourceKeys) > 0 && len(locations) == 0 {
			continue
		}
		if len(locations) == 0 {
			locations = append(locations, Location{File: entry.SourcePath})
		}
		if rows[key] == nil {
			rows[key] = &Server{Agent: key.agent, Name: key.name, tools: map[string]*Stats{}}
			configured[key.agent] = append(configured[key.agent], key.name)
		}
		rows[key].Locations = append(rows[key].Locations, locations...)
	}

	telemetry := map[string]bool{}
	uncertain := map[serverKey]bool{}
	calls := map[callKey]*observation{}
	inWindow := func(at time.Time) bool { return !at.IsZero() && !at.Before(since) && !at.After(until) }
	apply := func(agent string, obs *observation, count bool) {
		at := obs.start
		if at.IsZero() {
			at = obs.invoked
		}
		if at.IsZero() {
			at = obs.terminal
		}
		if !inWindow(at) {
			return
		}
		// A server-only record and a server+tool record can identify the same call.
		var found target
		conflict := false
		for t := range obs.targets {
			if found.server != "" && (found.server != t.server || (found.tool != "" && t.tool != "" && found.tool != t.tool)) {
				conflict = true
			}
			if found.server == "" || found.tool == "" {
				found = t
			}
		}
		if found.server == "" || conflict {
			report.UnattributedActivity++
			for name := range obs.possible {
				uncertain[serverKey{agent, name}] = true
			}
			for t := range obs.targets {
				uncertain[serverKey{agent, t.server}] = true
			}
			return
		}
		key := serverKey{agent, found.server}
		row := rows[key]
		if row == nil {
			row = &Server{Agent: agent, Name: found.server, tools: map[string]*Stats{}}
			rows[key] = row
		}
		row.Stats.add(obs, at, count)
		if found.tool != "" {
			if row.tools[found.tool] == nil {
				row.tools[found.tool] = &Stats{}
			}
			row.tools[found.tool].add(obs, at, count)
		}
	}

	err := stream(func(event schema.Event) error {
		agent := agentName(event.Harness.Name)
		at, err := asymptoteobserve.ParseTimestamp(event.Timestamp)
		if agent == "" || err != nil || at.After(until) {
			return nil
		}
		if inWindow(at) {
			telemetry[agent] = true
		}
		action := event.Event.Action
		if event.MCP == nil || (event.MCP.Method != nil && event.MCP.Method.Name != "" && event.MCP.Method.Name != "tools/call") {
			return nil
		}
		switch action {
		case "tool.invoked", "mcp.tool_invoked", "tool.completed", "tool.failed":
		default:
			return nil
		}
		key := identity(agent, event)
		obs := calls[key]
		if obs == nil {
			obs = &observation{targets: map[target]struct{}{}, possible: map[string]struct{}{}}
		}
		t, candidates := resolve(event, configured[agent])
		if t.server != "" {
			obs.targets[t] = struct{}{}
		}
		for _, candidate := range candidates {
			obs.possible[candidate] = struct{}{}
		}
		switch action {
		case "tool.invoked":
			obs.start = earlier(obs.start, at)
		case "mcp.tool_invoked":
			obs.invoked = earlier(obs.invoked, at)
		case "tool.completed", "tool.failed":
			obs.terminal = earlier(obs.terminal, at)
			obs.completed = obs.completed || action == "tool.completed"
			obs.failed = obs.failed || action == "tool.failed"
		}
		if event.Error != nil && event.Error.Type == asymptoteobserve.ToolFailedErrorType {
			obs.failed = true
		}
		if d := event.MCP.DurationMS; d != nil && *d >= 0 {
			obs.conflictingDuration = obs.conflictingDuration || (obs.duration != nil && *obs.duration != *d)
			obs.duration = d
		}
		if key.id == "" {
			apply(agent, obs, action == "tool.invoked" || action == "mcp.tool_invoked")
		} else {
			calls[key] = obs
		}
		return nil
	})
	if err != nil {
		return Report{}, err
	}
	for key, obs := range calls {
		apply(key.agent, obs, true)
	}
	for key, row := range rows {
		row.finish()
		switch {
		case len(row.Locations) == 0:
			row.Status = NotConfigured
			if !unused {
				report.OutsideConfig = append(report.OutsideConfig, *row)
			}
			continue
		case row.LastUsed != nil:
			row.Status = Used
		case uncertain[key]:
			row.Status = PossiblyUsed
		case !telemetry[key.agent]:
			row.Status = NoTelemetry
		default:
			row.Status = NoCalls
		}
		if !unused || row.Status == NoCalls {
			report.Servers = append(report.Servers, *row)
		}
	}
	order := func(a, b Server) int { return cmp.Or(cmp.Compare(a.Agent, b.Agent), cmp.Compare(a.Name, b.Name)) }
	slices.SortFunc(report.Servers, order)
	slices.SortFunc(report.OutsideConfig, order)
	return report, nil
}

func normalize(value string) string { return strings.ToLower(strings.TrimSpace(value)) }
func agentName(value string) string { return asymptoteobserve.NormalizeHarnessName(normalize(value)) }

func identity(agent string, e schema.Event) callKey {
	if e.Session != nil && e.Session.ID != "" && e.GenAI != nil && e.GenAI.Tool != nil && e.GenAI.Tool.Call != nil {
		if id := strings.TrimSpace(e.GenAI.Tool.Call.ID); id != "" {
			return callKey{agent, e.Endpoint.Hostname, e.Harness.Profile, e.Session.ID, id}
		}
	}
	return callKey{}
}

func resolve(e schema.Event, configured []string) (target, []string) {
	server, tool := normalize(e.MCP.Server), normalize(e.MCP.Tool)
	raw := tool
	if e.Tool != nil && strings.HasPrefix(normalize(e.Tool.Name), "mcp_") {
		raw = normalize(e.Tool.Name)
	}
	if server != "" {
		if strings.HasPrefix(tool, "mcp__"+server+"__") {
			tool = strings.TrimPrefix(tool, "mcp__"+server+"__")
		}
		if strings.HasPrefix(tool, "mcp_"+server+"_") {
			tool = strings.TrimPrefix(tool, "mcp_"+server+"_")
		}
		if tool == "" {
			for _, prefix := range []string{"mcp__" + server + "__", "mcp_" + server + "_"} {
				if name, ok := strings.CutPrefix(raw, prefix); ok {
					tool = name
					break
				}
			}
		}
		return target{server, tool}, nil
	}
	if qualified, ok := strings.CutPrefix(raw, "mcp__"); ok {
		if name, tool, ok := strings.Cut(qualified, "__"); ok && name != "" && tool != "" {
			return target{name, tool}, nil
		}
		return target{}, configured
	}
	// Junie can omit mcp.server and store just the suffix in mcp.tool. Only
	// infer a split if exactly one configured server for this agent can match.
	raw = strings.TrimPrefix(raw, "mcp_")
	var candidates []string
	for _, name := range configured {
		if suffix, ok := strings.CutPrefix(raw, name+"_"); ok && suffix != "" {
			candidates = append(candidates, name)
		}
	}
	if len(candidates) == 1 {
		return target{candidates[0], strings.TrimPrefix(raw, candidates[0]+"_")}, nil
	}
	if len(candidates) == 0 {
		return target{}, configured
	}
	return target{}, candidates
}

func earlier(current, next time.Time) time.Time {
	if current.IsZero() || next.Before(current) {
		return next
	}
	return current
}

func sourceInProject(key, cwd string) bool {
	part := strings.Split(strings.TrimPrefix(key, "/"), "/")
	for i := 0; i+1 < len(part); i++ {
		if part[i] != "projects" {
			continue
		}
		dir := strings.ReplaceAll(strings.ReplaceAll(part[i+1], "~1", "/"), "~0", "~")
		if !filepath.IsAbs(dir) {
			continue
		}
		rel, err := filepath.Rel(dir, cwd)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return false
		}
	}
	return true
}

func (s *Stats) add(obs *observation, at time.Time, count bool) {
	if s.LastUsed == nil || at.After(*s.LastUsed) {
		s.LastUsed = &at
	}
	if !count {
		s.UnmatchedEvents++
		return
	}
	s.Calls++
	switch {
	case obs.completed && obs.failed:
		s.ConflictingOutcomes++
	case obs.failed:
		s.KnownOutcomes++
		s.Failures++
	case obs.completed:
		s.KnownOutcomes++
	}
	if obs.duration != nil && !obs.conflictingDuration {
		s.durations = append(s.durations, *obs.duration)
	}
}

func (s *Stats) finish() {
	if s.KnownOutcomes > 0 {
		value := float64(s.Failures) / float64(s.KnownOutcomes)
		s.FailureRate = &value
	}
	if len(s.durations) == 0 {
		return
	}
	slices.Sort(s.durations)
	s.DurationSamples = len(s.durations)
	p50, p95 := s.durations[int(math.Ceil(float64(s.DurationSamples)*.50))-1], s.durations[int(math.Ceil(float64(s.DurationSamples)*.95))-1]
	s.P50MS, s.P95MS = &p50, &p95
	s.durations = nil
}

func (r *Server) finish() {
	r.Stats.finish()
	slices.SortFunc(r.Locations, func(a, b Location) int { return cmp.Or(cmp.Compare(a.File, b.File), cmp.Compare(a.Key, b.Key)) })
	r.Locations = slices.Compact(r.Locations)
	for name, stats := range r.tools {
		stats.finish()
		r.Tools = append(r.Tools, Tool{Name: name, Stats: *stats})
	}
	slices.SortFunc(r.Tools, func(a, b Tool) int { return cmp.Compare(a.Name, b.Name) })
	r.tools = nil
}
