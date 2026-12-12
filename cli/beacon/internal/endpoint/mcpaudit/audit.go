// Package mcpaudit compares current MCP configuration with observed local activity.
package mcpaudit

import (
	"cmp"
	"errors"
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
	NoTelemetry   = "no MCP telemetry"
	Incomplete    = "incomplete coverage"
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
	Name       string `json:"name"`
	Status     string `json:"status"`
	InCatalog  bool   `json:"in_catalog"`
	Advertised bool   `json:"advertised"`
	Stats
}

type Server struct {
	Agent            string     `json:"agent"`
	Name             string     `json:"server"`
	Status           string     `json:"status"`
	Locations        []Location `json:"locations,omitempty"`
	Tools            []Tool     `json:"tools,omitempty"`
	HasToolCatalog   bool       `json:"has_tool_catalog"`
	UncatalogedTools int        `json:"uncataloged_tools,omitempty"`
	Stats
	tools          map[string]*Stats
	advertised     map[string]struct{}
	unresolvedTool bool
}

type Coverage struct {
	SkippedLogRecords int `json:"skipped_log_records"`
	IncompleteConfigs int `json:"incomplete_configs"`
	// incompleteAgents names the configuration owners whose MCP-capable files
	// could not be read in full. Only their servers lose unused candidates.
	incompleteAgents map[string]bool
}

// ConfigIncomplete records that a file of runtime that can define MCP servers
// could not be read or parsed in full, so its servers cannot be called unused.
func (c *Coverage) ConfigIncomplete(runtime string) {
	c.IncompleteConfigs++
	if c.incompleteAgents == nil {
		c.incompleteAgents = make(map[string]bool)
	}
	c.incompleteAgents[configAgent(agentName(runtime))] = true
}

type Report struct {
	Coverage                Coverage  `json:"coverage"`
	Since                   time.Time `json:"since"`
	Until                   time.Time `json:"until"`
	UsageScope              string    `json:"usage_scope"`
	ToolCoverage            string    `json:"tool_coverage"`
	Servers                 []Server  `json:"servers"`
	OutsideConfig           []Server  `json:"outside_config"`
	UnattributedActivity    int       `json:"unattributed_activity"`
	UnmatchedCatalogServers int       `json:"unmatched_catalog_servers,omitempty"`
	StaleCatalogServers     int       `json:"stale_catalog_servers,omitempty"`
}

type serverKey struct{ agent, name string }
type target struct{ server, tool string }
type callKey struct{ agent, host, account, profile, session, id string }

var errAuditBudget = errors.New("MCP audit exceeded its retained activity budget; use --log-path with a smaller log snapshot")

const maxActivityRecords = 100_000
const maxActivityKeyBytes = 16 << 20

type observation struct {
	mcpEvidence              bool
	target                   target
	conflictingTargets       map[target]struct{}
	possible                 map[string]struct{}
	start, invoked, terminal time.Time
	outcome                  callOutcome
	duration                 *int64
	conflictingDuration      bool
}

// Scan consumes the retained stream before cutting it into a time window, so a terminal
// event cannot turn a call with a known pre-window start into a new in-window call.
func Scan(config []inventory.MCPServer, cwd string, since, until time.Time, stream func(func(schema.Event) error) error, unused bool) (Report, error) {
	return ScanWithCoverage(config, cwd, since, until, stream, ScanOptions{Unused: unused}, &Coverage{})
}

type ScanOptions struct {
	Unused  bool
	Catalog ToolCatalog
}

// ScanWithCoverage accepts diagnostics collected by the caller, including skipped
// records reported by stream before it returns. Incomplete data cannot prove non-use.
func ScanWithCoverage(config []inventory.MCPServer, cwd string, since, until time.Time, stream func(func(schema.Event) error) error, opts ScanOptions, coverage *Coverage) (Report, error) {
	report := Report{Since: since.UTC(), Until: until.UTC(), UsageScope: "local log across projects", ToolCoverage: "observed_only", Servers: []Server{}, OutsideConfig: []Server{}}
	rows := map[serverKey]*Server{}
	configured := map[string][]string{}
	// byCanonical maps a server name as a tool name spells it to the configured
	// names that spell that way. Two configured names that collapse to one
	// spelling cannot be told apart by activity, so neither can be attributed.
	byCanonical := map[serverKey][]string{}
	for _, entry := range config {
		key := serverKey{configAgent(agentName(entry.Runtime)), normalize(entry.ServerName)}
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
			canonical := serverKey{key.agent, canonicalServer(key.name)}
			if len(byCanonical[canonical]) == 0 {
				configured[key.agent] = append(configured[key.agent], canonical.name)
			}
			byCanonical[canonical] = append(byCanonical[canonical], key.name)
		}
		rows[key].Locations = append(rows[key].Locations, locations...)
	}

	telemetry := map[string]bool{}
	uncertain := map[serverKey]bool{}
	calls := map[callKey]*observation{}
	inWindow := func(at time.Time) bool { return !at.IsZero() && !at.Before(since) && !at.After(until) }
	apply := func(agent string, obs *observation, count bool) {
		if !obs.mcpEvidence {
			return // An unnamed result cannot establish that a call was MCP.
		}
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
		agent = configAgent(agent)
		found := obs.target
		if found.server == "" || len(obs.conflictingTargets) > 0 {
			report.UnattributedActivity++
			for name := range obs.possible {
				uncertain[serverKey{agent, canonicalServer(name)}] = true
			}
			if found.server != "" {
				uncertain[serverKey{agent, canonicalServer(found.server)}] = true
			}
			for t := range obs.conflictingTargets {
				uncertain[serverKey{agent, canonicalServer(t.server)}] = true
			}
			return
		}
		canonical := serverKey{agent, canonicalServer(found.server)}
		key := canonical
		switch names := byCanonical[canonical]; len(names) {
		case 0:
		case 1:
			key.name = names[0]
		default:
			report.UnattributedActivity++
			uncertain[canonical] = true
			return
		}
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
		} else {
			row.unresolvedTool = true
		}
	}

	var records, keyBytes int
	err := stream(func(event schema.Event) error {
		action := event.Event.Action
		switch action {
		case "mcp.tool_listed", "tool.invoked", "mcp.tool_invoked", "tool.completed", "tool.failed":
			// Handled below.

		default:
			return nil
		}
		agent := agentName(event.Harness.Name)
		configOwner := configAgent(agent)
		mcp := event.MCP
		key := identity(agent, event)
		toolName := recordedToolName(event)
		if mcp == nil {
			if action != "tool.completed" && action != "tool.failed" {
				return nil
			}
			if qualifiedMCPName(toolName).server != "" {
				mcp = &schema.MCPInfo{Tool: toolName}
			} else if strings.TrimSpace(toolName) != "" || key.id == "" || agent != "claude_code" || event.Harness.CollectionMethod != asymptoteobserve.CollectionMethodPoll {
				return nil
			}
		}
		if mcp != nil && action != "mcp.tool_listed" {
			if m := mcp.Method; m != nil && m.Name != "" && m.Name != "tools/call" {
				return nil
			}
		}
		at, err := asymptoteobserve.ParseTimestamp(event.Timestamp)
		if agent == "" || err != nil || at.IsZero() {
			coverage.SkippedLogRecords++
			return nil
		}
		at = at.UTC()
		if at.After(until) {
			return nil
		}
		if action == "mcp.tool_listed" {
			if !inWindow(at) {
				return nil
			}
			// Require explicit attribution. Some producers emit only an opaque
			// route name, which cannot be joined reliably to inventory.
			names := byCanonical[serverKey{configOwner, canonicalServer(mcp.Server)}]
			if len(names) != 1 || !validCatalogLabel(mcp.Tool) {
				return nil
			}
			row := rows[serverKey{configOwner, names[0]}]
			if row == nil || len(row.Locations) == 0 {
				return nil
			}
			records++
			keyBytes += len(mcp.Tool) + 32
			if records > maxActivityRecords || keyBytes > maxActivityKeyBytes {
				return errAuditBudget
			}
			if row.advertised == nil {
				row.advertised = make(map[string]struct{})
			}
			row.advertised[normalize(mcp.Tool)] = struct{}{}
			return nil
		}
		if mcp != nil && inWindow(at) {
			telemetry[configOwner] = true
		}
		records++
		keyBytes += len(agent) + len(key.host) + len(key.account) + len(key.profile) + len(key.session) + len(key.id)
		if mcp != nil {
			keyBytes += len(mcp.Server) + len(mcp.Tool) + len(toolName)
		}
		if records > maxActivityRecords || keyBytes > maxActivityKeyBytes {
			return errAuditBudget
		}
		obs := calls[key]
		if obs == nil {
			obs = &observation{}
			key.id = strings.Clone(key.id)
		}
		if mcp != nil {
			obs.mcpEvidence = true
			t, candidates := resolve(agent, mcp, toolName, configured[configOwner])
			obs.observeTarget(t)
			if len(candidates) > 0 && obs.possible == nil {
				obs.possible = make(map[string]struct{})
			}
			for _, candidate := range candidates {
				keyBytes += len(candidate) + 32 // also budget the candidate-set entry overhead
				if keyBytes > maxActivityKeyBytes {
					return errAuditBudget
				}
				obs.possible[candidate] = struct{}{}
			}
		}
		switch action {
		case "tool.invoked":
			obs.start = earlier(obs.start, at)
		case "mcp.tool_invoked":
			obs.invoked = earlier(obs.invoked, at)
		case "tool.completed", "tool.failed":
			obs.terminal = earlier(obs.terminal, at)
		}
		obs.outcome.observe(event, agent, at)
		if mcp != nil {
			if d := mcp.DurationMS; d != nil && *d >= 0 {
				obs.conflictingDuration = obs.conflictingDuration || (obs.duration != nil && *obs.duration != *d)
				obs.duration = d
			}
		}
		if key.id == "" {
			apply(agent, obs, countsUnkeyedCall(action, event.Harness.CollectionMethod))
		} else {
			calls[key] = obs
		}
		return nil
	})
	if err != nil {
		return Report{}, err
	}
	report.Coverage = *coverage
	for key, obs := range calls {
		apply(key.agent, obs, true)
	}
	report.UnmatchedCatalogServers = len(opts.Catalog.tools)
	for key, row := range rows {
		if len(row.Locations) == 0 {
			if !opts.Unused {
				row.Status = NotConfigured
				row.finish(toolDeclarations{}, usageEvidence{}, false)
				report.OutsideConfig = append(report.OutsideConfig, *row)
			}
			continue
		}
		canonical := serverKey{key.agent, canonicalServer(key.name)}
		evidence := usageEvidence{
			uncertain:  uncertain[canonical] || len(byCanonical[canonical]) > 1,
			incomplete: coverage.SkippedLogRecords > 0 || coverage.incompleteAgents[key.agent],
			telemetry:  telemetry[key.agent],
		}
		row.Status = evidence.status(row.LastUsed != nil)
		tools, hasCatalog := opts.Catalog.tools[key]
		if hasCatalog {
			report.UnmatchedCatalogServers--
			row.HasToolCatalog = true
		}
		if hasCatalog || len(row.advertised) > 0 {
			report.ToolCoverage = "declared_and_observed"
		}
		row.finish(toolDeclarations{catalog: tools, advertised: row.advertised}, evidence, opts.Unused)
		if row.UncatalogedTools > 0 {
			report.StaleCatalogServers++
		}
		if !opts.Unused || row.Status == NoCalls || len(row.Tools) != 0 {
			report.Servers = append(report.Servers, *row)
		}
	}
	order := func(a, b Server) int { return cmp.Or(cmp.Compare(a.Agent, b.Agent), cmp.Compare(a.Name, b.Name)) }
	slices.SortFunc(report.Servers, order)
	slices.SortFunc(report.OutsideConfig, order)
	return report, nil
}

// A server-only record can be refined by a named tool. Disagreement about
// either known field is sticky, regardless of record order.
func (o *observation) observeTarget(t target) {
	if t.server == "" {
		return
	}
	if o.target.server == "" {
		o.target = t
		return
	}
	if t.server != o.target.server || (t.tool != "" && o.target.tool != "" && t.tool != o.target.tool) {
		if o.conflictingTargets == nil {
			o.conflictingTargets = make(map[target]struct{})
		}
		o.conflictingTargets[t] = struct{}{}
	} else if o.target.tool == "" {
		o.target.tool = t.tool
	}
}

func normalize(value string) string { return strings.ToLower(strings.TrimSpace(value)) }

// canonicalServer spells a server name as runtimes write it into a tool name:
// Claude Code replaces every character outside [a-zA-Z0-9_-] with "_" in
// mcp__<server>__<tool>, so a configured "my.server" is called as "my_server".
func canonicalServer(name string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-' {
			return r
		}
		return '_'
	}, normalize(name))
}

// countsUnkeyedCall decides which record of a call without an id counts it.
// Hook runtimes announce an MCP call before it runs (tool.invoked) and record it
// again afterwards (mcp.tool_invoked, or tool.failed), so only the record after
// the call counts there; a producer that writes one record per call counts it.
func countsUnkeyedCall(action, collectionMethod string) bool {
	hook := collectionMethod == asymptoteobserve.CollectionMethodHook
	switch action {
	case "mcp.tool_invoked":
		return true
	case "tool.invoked":
		return !hook
	case "tool.failed", "tool.completed":
		return hook
	}
	return false
}
func agentName(value string) string { return asymptoteobserve.NormalizeHarnessName(normalize(value)) }

// configAgent maps only surfaces known to share an inventory configuration.
// Call identity still uses the emitting harness, not this configuration key.
func configAgent(agent string) string {
	if agent == "codex_desktop" {
		return "codex_cli"
	}
	return agent
}

func identity(agent string, e schema.Event) callKey {
	if e.Session != nil && e.Session.ID != "" && e.GenAI != nil && e.GenAI.Tool != nil && e.GenAI.Tool.Call != nil {
		if id := strings.TrimSpace(e.GenAI.Tool.Call.ID); id != "" {
			account := ""
			if e.User.UID != "" {
				account = "uid:" + e.User.UID
			} else if e.User.Name != "" {
				account = "name:" + e.User.Name
			}
			return callKey{agent, e.Endpoint.Hostname, account, e.Harness.Profile, e.Session.ID, id}
		}
	}
	return callKey{}
}

func recordedToolName(e schema.Event) string {
	if e.Tool != nil && strings.TrimSpace(e.Tool.Name) != "" {
		return e.Tool.Name
	}
	if e.GenAI != nil && e.GenAI.Tool != nil {
		return e.GenAI.Tool.Name
	}
	return ""
}

func qualifiedMCPName(raw string) target {
	if qualified, ok := strings.CutPrefix(normalize(raw), "mcp__"); ok {
		if server, tool, ok := strings.Cut(qualified, "__"); ok && server != "" && tool != "" {
			return target{canonicalServer(server), tool}
		}
	}
	return target{}
}

func resolve(agent string, mcp *schema.MCPInfo, toolName string, configured []string) (target, []string) {
	server, tool := normalize(mcp.Server), normalize(mcp.Tool)
	if server != "" {
		server = canonicalServer(server)
	}
	raw := tool
	if name := normalize(toolName); strings.HasPrefix(name, "mcp_") {
		raw = name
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
	if strings.HasPrefix(raw, "mcp__") {
		if t := qualifiedMCPName(raw); t.server != "" {
			return t, nil
		}
		return target{}, configured
	}
	// Junie can omit mcp.server and store just the suffix in mcp.tool.
	// Current config can suggest candidates but cannot disambiguate history.
	qualified, prefixed := strings.CutPrefix(raw, "mcp_")
	if !prefixed {
		switch agent {
		case "junie_cli", "crush":
			qualified = raw // These producers can record only the suffix of a legacy name.
		default:
			return target{}, configured // A bare name may be unqualified or use a different ordering.
		}
	}
	if name, tool, ok := strings.Cut(qualified, "_"); ok && name != "" && tool != "" && !strings.Contains(tool, "_") {
		if prefixed || slices.Contains(configured, name) {
			return target{name, tool}, nil
		}
	}
	raw = qualified
	var candidates []string
	for _, name := range configured {
		if suffix, ok := strings.CutPrefix(raw, name+"_"); ok && suffix != "" {
			candidates = append(candidates, name)
		}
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
	switch obs.outcome.resolve() {
	case outcomeConflicting:
		s.ConflictingOutcomes++
	case outcomeFailed:
		s.KnownOutcomes++
		s.Failures++
	case outcomeSucceeded:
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

func (r *Server) finish(declared toolDeclarations, evidence usageEvidence, unusedOnly bool) {
	r.Stats.finish()
	slices.SortFunc(r.Locations, func(a, b Location) int { return cmp.Or(cmp.Compare(a.File, b.File), cmp.Compare(a.Key, b.Key)) })
	r.Locations = slices.Compact(r.Locations)
	r.Tools, r.UncatalogedTools = classifyTools(r.tools, declared, evidence.forTools(r.unresolvedTool), unusedOnly)
	r.tools = nil
	r.advertised = nil
}
