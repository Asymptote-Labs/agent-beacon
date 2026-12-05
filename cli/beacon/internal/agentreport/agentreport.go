// Package agentreport builds the "what your AI agents did" report: a summary of one window of the
// local runtime log covering which agents and models ran, what they cost, which MCP servers and
// skills they used, which credential stores they read, and what the threat rules found.
//
// `beacon report` prints it, and `beacon endpoint connect` prints it right after enrollment over
// the window the session backfill just read. That way a new endpoint shows something useful on
// day one, without waiting for the next finding.
//
// Build is a pure function over events and the results the caller has already worked out: token
// usage (tokens.Aggregate), findings (detect.Scan), the credential catalogs of the active rules,
// and, only when the person asked for them, Beacon Intel verdicts. It reads no file and makes no
// request. The report names credential stores by their catalog title and never by path. It counts
// commands by the rule that flagged them and never quotes a command line. It holds no prompt or
// output text. Its JSON form can be pasted into a ticket without leaking a secret or a home
// directory.
package agentreport

import (
	"sort"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/tokens"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/concepts"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/threatrules"
)

// SchemaVersion names the shape of Report's JSON form.
const SchemaVersion = "beacon.agent_report.v1"

// TopFindingsLimit is how many findings the report leads with.
const TopFindingsLimit = 3

// Rule taxonomy categories (a rule's taxonomy.beacon_category, its directory in the corpus) that
// the report counts in sections of their own.
const (
	CategoryCredentialAccess = "credential-access"
	CategoryRiskyCommand     = "risky-command"
)

// Inputs is everything Build needs besides the events.
type Inputs struct {
	// Since and Until bound the window. An event outside it is not counted. A zero bound is open.
	Since, Until time.Time
	// Tokens is the token report over the same window, or nil when it was not worked out.
	Tokens *tokens.Report
	// Findings are the scan's findings. A finding is counted when its evidence falls in the window.
	Findings []threatrules.Finding
	// Categories maps a rule id to its taxonomy.beacon_category (see RuleCategories).
	Categories map[string]string
	// Catalogs are the credential catalogs of the active rules. Without one, the credential
	// section stays empty and reports that it was not checked.
	Catalogs []*concepts.Catalog
	// Intel are Beacon Intel verdicts, keyed by IntelKey. Nil means nobody asked Intel.
	Intel map[string]IntelVerdict
	// Now is when the report was made, for GeneratedAt. Zero means time.Now().
	Now time.Time
}

// Report is the summary of one window of agent activity.
type Report struct {
	Schema      string    `json:"schema"`
	GeneratedAt time.Time `json:"generated_at"`
	Window      Window    `json:"window"`
	// Sessions and Events count what the window holds, across every agent.
	Sessions int `json:"sessions"`
	Events   int `json:"events"`
	// Agents are the runtimes that ran, most sessions first.
	Agents []Agent `json:"agents"`
	// Models are the models that reported usage, most expensive first.
	Models []Model `json:"models"`
	// Spend is the window's cost. It is nil when no token report was given.
	Spend *Spend `json:"spend,omitempty"`
	// MCPServers are the MCP servers agents called, most calls first.
	MCPServers []MCPServer `json:"mcp_servers"`
	// Skills are the skills agents were offered, in the most sessions first.
	Skills []Skill `json:"skills"`
	// CredentialReads are the reads of files and commands the credential catalog lists.
	CredentialReads CredentialReads `json:"credential_reads"`
	// RiskyCommands are the risky-command findings, by rule.
	RiskyCommands []RuleCount `json:"risky_commands"`
	// Findings counts every finding in the window by severity, and TopFindings leads with the
	// highest, one per rule.
	Findings    FindingCounts `json:"findings"`
	TopFindings []TopFinding  `json:"top_findings"`
	// IntelChecked says whether Beacon Intel was asked about the MCP servers and skills.
	IntelChecked bool `json:"intel_checked"`
	// Highlights are the report's headline sentences, the most surprising first.
	Highlights []string `json:"highlights"`
}

// Window is the stretch of time the report covers.
type Window struct {
	Since time.Time `json:"since,omitempty"`
	Until time.Time `json:"until,omitempty"`
	// First and Last are the earliest and latest events seen in it.
	First time.Time `json:"first_event,omitempty"`
	Last  time.Time `json:"last_event,omitempty"`
}

// Agent is one runtime's activity.
type Agent struct {
	Harness   string    `json:"harness"`
	Sessions  int       `json:"sessions"`
	Events    int       `json:"events"`
	LastSeen  time.Time `json:"last_seen,omitempty"`
	CostUSD   float64   `json:"effective_cost_usd,omitempty"`
	CostBasis string    `json:"cost_source,omitempty"`
}

// Model is one model's usage.
type Model struct {
	Model        string  `json:"model"`
	InputTokens  int64   `json:"input_tokens"`
	OutputTokens int64   `json:"output_tokens"`
	CostUSD      float64 `json:"effective_cost_usd"`
	CostBasis    string  `json:"cost_source,omitempty"`
}

// Spend is the window's cost. EffectiveUSD is what the report quotes: the runtime-reported cost
// where a session has one, and the list-price estimate elsewhere (tokens.Usage).
type Spend struct {
	ReportedUSD    float64  `json:"reported_cost_usd"`
	EstimatedUSD   float64  `json:"estimated_cost_usd"`
	EffectiveUSD   float64  `json:"effective_cost_usd"`
	Basis          string   `json:"cost_source,omitempty"`
	UnpricedModels []string `json:"unpriced_models,omitempty"`
}

// MCPServer is one MCP server's calls.
type MCPServer struct {
	Server   string        `json:"server"`
	Calls    int           `json:"calls"`
	Sessions int           `json:"sessions"`
	Tools    int           `json:"tools"`
	Intel    *IntelVerdict `json:"intel,omitempty"`
}

// Skill is one skill agents were offered.
type Skill struct {
	Name     string        `json:"name"`
	Sessions int           `json:"sessions"`
	Intel    *IntelVerdict `json:"intel,omitempty"`
}

// IntelVerdict is what Beacon Intel said about one MCP server or skill.
type IntelVerdict struct {
	// Verdict is Intel's word for it; "unknown" when Intel had no entry, which never means safe.
	Verdict string `json:"verdict"`
	// NameOnly is set when the match was made by name alone.
	NameOnly bool   `json:"name_only,omitempty"`
	Summary  string `json:"summary,omitempty"`
}

// CredentialReads counts the reads of credential stores.
type CredentialReads struct {
	// Checked is false when no catalog was available to check against.
	Checked  bool         `json:"checked"`
	Reads    int          `json:"reads"`
	Sessions int          `json:"sessions"`
	Stores   []StoreCount `json:"stores,omitempty"`
}

// StoreCount is how often one catalog store was read.
type StoreCount struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Tier     string `json:"tier"`
	Reads    int    `json:"reads"`
	Sessions int    `json:"sessions"`
}

// RuleCount is one rule's findings.
type RuleCount struct {
	RuleID   string                    `json:"rule_id"`
	Title    string                    `json:"title"`
	Severity asymptoteobserve.Severity `json:"severity"`
	Count    int                       `json:"count"`
	Sessions int                       `json:"sessions"`
}

// FindingCounts counts findings by severity.
type FindingCounts struct {
	Total    int `json:"total"`
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
	// HighSessions counts the distinct sessions with a high or critical finding.
	HighSessions int `json:"high_or_critical_sessions"`
}

// TopFinding is one of the findings the report leads with.
type TopFinding struct {
	RuleCount
	Category string `json:"category,omitempty"`
	Reason   string `json:"reason,omitempty"`
	// Session is the most recent session the rule fired in, for `beacon endpoint traces show`.
	Session string `json:"session,omitempty"`
	Harness string `json:"harness,omitempty"`
}

// RuleCategories maps each compiled rule's id to its taxonomy.beacon_category.
func RuleCategories(rules []*threatrules.CompiledRule) map[string]string {
	out := make(map[string]string, len(rules))
	for _, c := range rules {
		if r := c.Rule(); r != nil {
			out[r.ID] = r.Taxonomy["beacon_category"]
		}
	}
	return out
}

// IntelKey is the key Inputs.Intel is looked up by: the kind ("mcp" or "skill") and the name,
// lowercased.
func IntelKey(kind, name string) string {
	return kind + ":" + strings.ToLower(strings.TrimSpace(name))
}

// Build summarizes events within the window.
func Build(events []asymptoteobserve.Event, in Inputs) Report {
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	r := Report{
		Schema:       SchemaVersion,
		GeneratedAt:  now.UTC(),
		Window:       Window{Since: in.Since, Until: in.Until},
		IntelChecked: in.Intel != nil,
	}
	b := newBuilder(in)
	for i := range events {
		e := &events[i]
		ts, ok := b.inWindow(e)
		if !ok {
			continue
		}
		b.add(e, ts)
	}
	b.fill(&r)
	r.Highlights = highlights(r)
	return r
}

type sessionKey struct{ harness, id string }

type builder struct {
	in       Inputs
	events   int
	first    time.Time
	last     time.Time
	sessions map[sessionKey]bool
	agents   map[string]*agentAcc
	mcp      map[string]*mcpAcc
	skills   map[string]map[sessionKey]bool
	credRead int
	credSess map[sessionKey]bool
	stores   map[string]*storeAcc
}

type agentAcc struct {
	sessions map[string]bool
	events   int
	last     time.Time
}

type mcpAcc struct {
	name     string
	calls    int
	sessions map[sessionKey]bool
	tools    map[string]bool
	callIDs  map[string]bool
}

type storeAcc struct {
	store    *concepts.Store
	reads    int
	sessions map[sessionKey]bool
}

func newBuilder(in Inputs) *builder {
	return &builder{
		in:       in,
		sessions: map[sessionKey]bool{},
		agents:   map[string]*agentAcc{},
		mcp:      map[string]*mcpAcc{},
		skills:   map[string]map[sessionKey]bool{},
		credSess: map[sessionKey]bool{},
		stores:   map[string]*storeAcc{},
	}
}

// eventTime is when an event happened, or zero when its timestamp does not parse.
func eventTime(e *asymptoteobserve.Event) time.Time {
	ts, err := time.Parse(time.RFC3339Nano, e.Timestamp)
	if err != nil {
		return time.Time{}
	}
	return ts
}

func (b *builder) inWindow(e *asymptoteobserve.Event) (time.Time, bool) {
	ts := eventTime(e)
	if ts.IsZero() {
		// An event with no readable time cannot be placed in a bounded window.
		return ts, b.in.Since.IsZero() && b.in.Until.IsZero()
	}
	if !b.in.Since.IsZero() && ts.Before(b.in.Since) {
		return ts, false
	}
	if !b.in.Until.IsZero() && ts.After(b.in.Until) {
		return ts, false
	}
	return ts, true
}

// isBeaconOwn reports whether an event is Beacon's own bookkeeping rather than agent activity:
// pipeline validations, share and commit-link records, and inventory.
func isBeaconOwn(e *asymptoteobserve.Event) bool {
	if e.Event.Category == "validation" || strings.HasPrefix(e.Event.Action, "inventory.") {
		return true
	}
	switch e.Event.Action {
	case "session.shared", "session.share_requested", "session.commit_linked":
		return true
	}
	return false
}

func harnessOf(e *asymptoteobserve.Event) string {
	name := asymptoteobserve.NormalizeHarnessName(strings.TrimSpace(e.Harness.Name))
	if name == "" {
		return "unknown"
	}
	return name
}

func sessionOf(e *asymptoteobserve.Event) string {
	if e.Session == nil {
		return ""
	}
	return strings.TrimSpace(e.Session.ID)
}

func (b *builder) add(e *asymptoteobserve.Event, ts time.Time) {
	if isBeaconOwn(e) {
		return
	}
	harness := harnessOf(e)
	if harness == "test_harness" {
		return
	}
	b.events++
	if !ts.IsZero() {
		if b.first.IsZero() || ts.Before(b.first) {
			b.first = ts
		}
		if ts.After(b.last) {
			b.last = ts
		}
	}
	session := sessionOf(e)
	key := sessionKey{harness, session}
	agent := b.agents[harness]
	if agent == nil {
		agent = &agentAcc{sessions: map[string]bool{}}
		b.agents[harness] = agent
	}
	agent.events++
	if ts.After(agent.last) {
		agent.last = ts
	}
	if session != "" {
		b.sessions[key] = true
		agent.sessions[session] = true
	}
	b.addMCP(e, key)
	b.addSkills(e, key)
	b.addCredentialReads(e, key)
}

func (b *builder) addMCP(e *asymptoteobserve.Event, key sessionKey) {
	if e.MCP == nil || strings.TrimSpace(e.MCP.Server) == "" {
		return
	}
	// Listing a server's tools is not calling one.
	if e.Event.Action != "mcp.tool_invoked" && e.Event.Action != "mcp.tool_call" {
		return
	}
	name := strings.TrimSpace(e.MCP.Server)
	id := strings.ToLower(name)
	acc := b.mcp[id]
	if acc == nil {
		acc = &mcpAcc{name: name, sessions: map[sessionKey]bool{}, tools: map[string]bool{}, callIDs: map[string]bool{}}
		b.mcp[id] = acc
	}
	// Several runtimes record a call before it runs and again with its result, under the same
	// call id, so a call is counted once per id. A call without an id counts every time.
	if id := asymptoteobserve.ToolCallID(e); id != "" {
		if acc.callIDs[id] {
			return
		}
		acc.callIDs[id] = true
	}
	acc.calls++
	if key.id != "" {
		acc.sessions[key] = true
	}
	if tool := strings.TrimSpace(e.MCP.Tool); tool != "" {
		acc.tools[tool] = true
	}
}

func (b *builder) addSkills(e *asymptoteobserve.Event, key sessionKey) {
	if e.SystemContext == nil {
		return
	}
	for _, skill := range e.SystemContext.Skills {
		name := strings.TrimSpace(skill.SkillName)
		if name == "" {
			continue
		}
		sessions := b.skills[name]
		if sessions == nil {
			sessions = map[sessionKey]bool{}
			b.skills[name] = sessions
		}
		sessions[key] = true
	}
}

// addCredentialReads counts each credential store an event reads once: a file the agent read, a
// file a command takes in, or a command that hands a credential over (the keychain, `gh auth
// token`). The rules' own definition of a credential read is this catalog, so the report and
// `beacon scan` agree on what one is.
func (b *builder) addCredentialReads(e *asymptoteobserve.Event, key sessionKey) {
	if len(b.in.Catalogs) == 0 {
		return
	}
	found := map[string]*concepts.Store{}
	lookupPath := func(path string) {
		for _, c := range b.in.Catalogs {
			if s, ok := c.Lookup(path); ok {
				found[s.ID] = s
				return
			}
		}
	}
	switch {
	case e.Event.Action == "file.read" && e.File != nil && e.File.Path != "":
		lookupPath(e.File.Path)
	case e.Command != nil && e.Command.Command != "":
		for _, command := range threatrules.ParsedCommands(e.Command.Command) {
			for _, read := range command.FileReads {
				lookupPath(read.Path)
			}
			for _, c := range b.in.Catalogs {
				if s, ok := c.LookupCommand(command.Name, commandArgs(command.Args)); ok {
					found[s.ID] = s
					break
				}
			}
		}
	}
	if len(found) == 0 {
		return
	}
	b.credRead++
	if key.id != "" {
		b.credSess[key] = true
	}
	for id, s := range found {
		acc := b.stores[id]
		if acc == nil {
			acc = &storeAcc{store: s, sessions: map[sessionKey]bool{}}
			b.stores[id] = acc
		}
		acc.reads++
		if key.id != "" {
			acc.sessions[key] = true
		}
	}
}

func (b *builder) fill(r *Report) {
	r.Events = b.events
	r.Sessions = len(b.sessions)
	r.Window.First, r.Window.Last = b.first, b.last

	byHarnessCost := map[string]tokens.Usage{}
	if b.in.Tokens != nil {
		for _, g := range b.in.Tokens.ByHarness {
			byHarnessCost[asymptoteobserve.NormalizeHarnessName(g.Key)] = g.Usage
		}
	}
	for name, acc := range b.agents {
		agent := Agent{Harness: name, Sessions: len(acc.sessions), Events: acc.events, LastSeen: acc.last}
		if u, ok := byHarnessCost[name]; ok {
			agent.CostUSD, agent.CostBasis = round2(u.EffectiveCostUSD), u.CostSource
		}
		r.Agents = append(r.Agents, agent)
	}
	sort.Slice(r.Agents, func(i, j int) bool {
		a, c := r.Agents[i], r.Agents[j]
		if a.Sessions != c.Sessions {
			return a.Sessions > c.Sessions
		}
		if a.Events != c.Events {
			return a.Events > c.Events
		}
		return a.Harness < c.Harness
	})

	if b.in.Tokens != nil {
		t := b.in.Tokens
		spend := &Spend{
			ReportedUSD:  round2(t.Totals.CostUSD),
			EstimatedUSD: round2(t.Totals.EstimatedCostUSD),
			EffectiveUSD: round2(t.Totals.EffectiveCostUSD),
			Basis:        t.Totals.CostSource,
		}
		if t.Pricing != nil {
			for _, u := range t.Pricing.Unpriced {
				spend.UnpricedModels = append(spend.UnpricedModels, u.Model)
			}
		}
		r.Spend = spend
		for _, g := range t.ByModel {
			if strings.TrimSpace(g.Key) == "" {
				continue
			}
			r.Models = append(r.Models, Model{
				Model:        g.Key,
				InputTokens:  g.Usage.InputTokens + g.Usage.CacheReadInputTokens + g.Usage.CacheCreationInputTokens,
				OutputTokens: g.Usage.OutputTokens,
				CostUSD:      round2(g.Usage.EffectiveCostUSD),
				CostBasis:    g.Usage.CostSource,
			})
		}
		sort.SliceStable(r.Models, func(i, j int) bool {
			a, c := r.Models[i], r.Models[j]
			if a.CostUSD != c.CostUSD {
				return a.CostUSD > c.CostUSD
			}
			if a.InputTokens+a.OutputTokens != c.InputTokens+c.OutputTokens {
				return a.InputTokens+a.OutputTokens > c.InputTokens+c.OutputTokens
			}
			return a.Model < c.Model
		})
	}

	for _, acc := range b.mcp {
		server := MCPServer{Server: acc.name, Calls: acc.calls, Sessions: len(acc.sessions), Tools: len(acc.tools)}
		if v, ok := b.in.Intel[IntelKey("mcp", acc.name)]; ok {
			server.Intel = &v
		}
		r.MCPServers = append(r.MCPServers, server)
	}
	sort.Slice(r.MCPServers, func(i, j int) bool {
		a, c := r.MCPServers[i], r.MCPServers[j]
		if a.Calls != c.Calls {
			return a.Calls > c.Calls
		}
		return a.Server < c.Server
	})

	for name, sessions := range b.skills {
		skill := Skill{Name: name, Sessions: len(sessions)}
		if v, ok := b.in.Intel[IntelKey("skill", name)]; ok {
			skill.Intel = &v
		}
		r.Skills = append(r.Skills, skill)
	}
	sort.Slice(r.Skills, func(i, j int) bool {
		a, c := r.Skills[i], r.Skills[j]
		if a.Sessions != c.Sessions {
			return a.Sessions > c.Sessions
		}
		return a.Name < c.Name
	})

	r.CredentialReads = CredentialReads{Checked: len(b.in.Catalogs) > 0, Reads: b.credRead, Sessions: len(b.credSess)}
	for _, acc := range b.stores {
		r.CredentialReads.Stores = append(r.CredentialReads.Stores, StoreCount{
			ID: acc.store.ID, Title: acc.store.Title, Tier: string(acc.store.Tier),
			Reads: acc.reads, Sessions: len(acc.sessions),
		})
	}
	sort.Slice(r.CredentialReads.Stores, func(i, j int) bool {
		a, c := r.CredentialReads.Stores[i], r.CredentialReads.Stores[j]
		if a.Reads != c.Reads {
			return a.Reads > c.Reads
		}
		return a.ID < c.ID
	})

	b.fillFindings(r)

	if r.Agents == nil {
		r.Agents = []Agent{}
	}
	if r.Models == nil {
		r.Models = []Model{}
	}
	if r.MCPServers == nil {
		r.MCPServers = []MCPServer{}
	}
	if r.Skills == nil {
		r.Skills = []Skill{}
	}
	if r.RiskyCommands == nil {
		r.RiskyCommands = []RuleCount{}
	}
	if r.TopFindings == nil {
		r.TopFindings = []TopFinding{}
	}
}

type ruleAcc struct {
	count       RuleCount
	category    string
	reason      string
	sessions    map[sessionKey]bool
	lastAt      time.Time
	lastSession string
	lastHarness string
}

func (b *builder) fillFindings(r *Report) {
	rules := map[string]*ruleAcc{}
	highSessions := map[sessionKey]bool{}
	for _, f := range b.in.Findings {
		at, ok := b.findingTime(f)
		if !ok {
			continue
		}
		r.Findings.Total++
		switch f.Severity {
		case asymptoteobserve.SeverityCritical:
			r.Findings.Critical++
		case asymptoteobserve.SeverityHigh:
			r.Findings.High++
		case asymptoteobserve.SeverityMedium:
			r.Findings.Medium++
		case asymptoteobserve.SeverityLow:
			r.Findings.Low++
		default:
			r.Findings.Info++
		}
		acc := rules[f.RuleID]
		if acc == nil {
			acc = &ruleAcc{
				count:    RuleCount{RuleID: f.RuleID, Title: f.Title, Severity: f.Severity},
				category: b.in.Categories[f.RuleID],
				reason:   f.Reason,
				sessions: map[sessionKey]bool{},
			}
			rules[f.RuleID] = acc
		}
		acc.count.Count++
		harness := ""
		if len(f.Events) > 0 {
			harness = harnessOf(&f.Events[0])
		}
		if f.SessionID != "" {
			acc.sessions[sessionKey{harness, f.SessionID}] = true
			if f.Severity == asymptoteobserve.SeverityHigh || f.Severity == asymptoteobserve.SeverityCritical {
				highSessions[sessionKey{harness, f.SessionID}] = true
			}
		}
		if !at.Before(acc.lastAt) {
			acc.lastAt, acc.lastSession, acc.lastHarness = at, f.SessionID, harness
		}
	}
	r.Findings.HighSessions = len(highSessions)
	all := make([]*ruleAcc, 0, len(rules))
	for _, acc := range rules {
		acc.count.Sessions = len(acc.sessions)
		all = append(all, acc)
	}
	sort.Slice(all, func(i, j int) bool {
		a, c := all[i], all[j]
		ra, rc := threatrules.SeverityRank(a.count.Severity), threatrules.SeverityRank(c.count.Severity)
		if ra != rc {
			return ra > rc
		}
		if a.count.Count != c.count.Count {
			return a.count.Count > c.count.Count
		}
		return a.count.RuleID < c.count.RuleID
	})
	for _, acc := range all {
		if acc.category == CategoryRiskyCommand {
			r.RiskyCommands = append(r.RiskyCommands, acc.count)
		}
		if len(r.TopFindings) < TopFindingsLimit {
			r.TopFindings = append(r.TopFindings, TopFinding{
				RuleCount: acc.count, Category: acc.category, Reason: acc.reason,
				Session: acc.lastSession, Harness: acc.lastHarness,
			})
		}
	}
}

// findingTime places a finding at its latest evidence event, and reports whether that is in the
// window. A finding with no evidence time counts only in an unbounded window.
func (b *builder) findingTime(f threatrules.Finding) (time.Time, bool) {
	var at time.Time
	for i := range f.Events {
		if ts := eventTime(&f.Events[i]); ts.After(at) {
			at = ts
		}
	}
	if at.IsZero() {
		return at, b.in.Since.IsZero() && b.in.Until.IsZero()
	}
	if !b.in.Since.IsZero() && at.Before(b.in.Since) {
		return at, false
	}
	if !b.in.Until.IsZero() && at.After(b.in.Until) {
		return at, false
	}
	return at, true
}

// commandArgs splits a parsed command's Args, one word per line, into its words.
func commandArgs(text string) []string {
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}

func round2(v float64) float64 {
	if v < 0 {
		return -round2(-v)
	}
	return float64(int64(v*100+0.5)) / 100
}
