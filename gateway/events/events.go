// Package events is the analyzer that turns each call into Beacon events, in runtime.jsonl's
// schema, and records them. It runs first: the events it builds, sanitized once, are left on the
// Turn for every analyzer after it.
//
// A gateway sees the conversation as the model receives it, so events describe what the model was
// shown and what it asked for:
//
//	new system text              → session.context      gen_ai.system_instructions
//	new MCP tool definition      → mcp.tool_listed      gen_ai.tool.description, .definitions
//	new user turn                → prompt.submitted     prompt.text
//	a model turn the client sent → prompt.submitted     prompt.text, gen_ai.input.messages (role
//	  in unverified history                             assistant), raw gateway.history
//	the model's text             → agent.message        gen_ai.output.messages, gen_ai.response
//	the reply's token counts     → token.usage          gen_ai.usage, gen_ai.response
//	the model's tool call        → command.executed (shell), file.read (read), mcp.tool_invoked
//	                               (MCP), tool.invoked (fetch, anything else); one for each
//	                               target its arguments name (harness.Bind)
//	the tool's result            → file.read (read), mcp.tool_invoked (MCP), tool.completed
//	                               (shell, fetch, anything else), tool.failed (an error result)
//
// A gateway sees a tool call before the harness acts on it, so a call is recorded as the action
// it asks for: a rule can judge a read or a command before it happens. A read's or an MCP tool's
// result is recorded under the same action, where Beacon derives gen_ai.tool.call.result_text, the
// text rules match for content from outside the agent. A result never carries its call's target
// (the path, or the MCP server and tool): the call carries it, so a rule on the target fires once,
// and a call and its result never derive the same event id, whichever replica recorded the call
// and whether or not one did. The call's arguments, where the request still holds the call, are
// on the result's gen_ai.tool.call.arguments for a reader that wants to see what it answers. An
// MCP tool's call carries its arguments too, where Beacon derives
// gen_ai.tool.call.arguments_text beside the server and tool, so a rule on them also fires once.
//
// System text and tool definitions are resent on every call. They are recorded once per session;
// a request that resends them lists them on the Turn (Turn.Resent) for analyzers that judge them
// again, and builds their events only when one asks.
package events

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	obs "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"

	"github.com/asymptote-labs/agent-beacon/gateway"
	"github.com/asymptote-labs/agent-beacon/gateway/harness"
	"github.com/asymptote-labs/agent-beacon/gateway/llm"
	"github.com/asymptote-labs/agent-beacon/gateway/pipeline"
)

// maxEventBytes is the size Beacon's writers cap an event at.
const maxEventBytes = 65536

// maxIdentifier bounds each identifier an event carries: the caller, the harness, the model, a
// tool's name and target, an MCP server, a call or response id. They come from the call, which a
// client or a reply writes, and the blocks holding them are the ones an oversized line keeps
// (asymptoteobserve.FitEventLine): a long enough one left an event that could not be written at
// all. Content is bounded by sanitizing; identifiers are bounded here, so every event fits.
const maxIdentifier = 1024

// boundIdentifiers cuts e's identifiers to maxIdentifier.
func boundIdentifiers(e *obs.Event) {
	cut := func(s *string) {
		if len(*s) > maxIdentifier {
			*s = obs.TruncateString(*s, maxIdentifier)
		}
	}
	cut(&e.User.Name)
	cut(&e.User.UID)
	cut(&e.Harness.Name)
	cut(&e.Harness.Version)
	cut(&e.Model)
	if e.Client != nil {
		cut(&e.Client.Address)
	}
	if e.Tool != nil {
		cut(&e.Tool.Name)
		cut(&e.Tool.Path)
	}
	if e.File != nil {
		cut(&e.File.Path)
	}
	if e.MCP != nil {
		cut(&e.MCP.Server)
		cut(&e.MCP.Tool)
	}
	if e.GenAI != nil {
		if t := e.GenAI.Tool; t != nil {
			cut(&t.Name)
			if t.Call != nil {
				cut(&t.Call.ID)
			}
		}
		if r := e.GenAI.Response; r != nil {
			cut(&r.ID)
			cut(&r.Model)
		}
	}
}

// Retention values: what recorded events keep of the content they describe. They are
// asymptoteobserve's content retention values.
const (
	RetentionFull     = obs.ContentRetentionFull
	RetentionMetadata = obs.ContentRetentionMetadata
)

// Config configures the analyzer.
type Config struct {
	// Retention is what recorded events keep of the content they describe: "full" (the
	// default; sanitized and redacted as Beacon's writers do), or "metadata", which writes them
	// as Beacon's Metadata-only forwarding does (asymptoteobserve.StripToMetadata): identifiers,
	// names, paths, command lines, model and token usage, no prompt, reply, instructions,
	// tool arguments or results. Analyzers still read the whole event.
	Retention string `yaml:"retention"`
	// ExcerptPlan is the excerpt plan of the rules the recorded events are scanned with
	// (<rules store>/.excerpt-plan-2.json); empty uses the plan of the rules embedded in Beacon.
	// With full retention, an event whose prompt, tool description, tool result or command output
	// is cut keeps the excerpts of the cut text those rules would match on
	// (asymptoteobserve.Excerpter). New refuses a plan the gateway cannot use; one that becomes
	// unusable while it runs is logged, and events are then searched with the embedded plan,
	// which their excerpt_scan.plan names.
	ExcerptPlan string `yaml:"excerpt_plan"`
	// MetadataHash is what metadata retention writes for the digests, sizes and event ids it
	// keeps (asymptoteobserve.MetadataDigest): "plain" (the default; as computed), "keyed" (HMACs
	// under MetadataHashKeyFile's key, sizes rounded up to a power of two) or "omit" (digests and
	// sizes left out, ids keyed). A plain content.hash beside a command line or the name of an app
	// confirms a guessed output or prompt, and so does a plain event.id or root: session id. Keyed
	// and omit also key the session and call ids the pipeline derives (SessionKey).
	MetadataHash string `yaml:"metadata_hash"`
	// MetadataHashKeyFile is the file holding the key keyed and omit need: 64 hexadecimal digits on
	// a line (`openssl rand -hex 32`). Every replica must read the same key, or one conversation
	// gets a different root: session id on each.
	MetadataHashKeyFile string `yaml:"metadata_hash_key_file"`
	// Version stamps endpoint.agent_version.
	Version string `yaml:"-"`
}

// Analyzer implements pipeline.Analyzer.
type Analyzer struct {
	cfg Config
	// metadata is the digest recorded events are written with under metadata retention; nil
	// writes them whole.
	metadata *obs.MetadataDigest
	// sessionKey is the metadata hash key in keyed and omit modes (SessionKey).
	sessionKey []byte
	// excerpts is nil under metadata retention, which records no content to extend.
	excerpts *obs.Excerpter
	// stopPlanReports ends the reports of an excerpt plan that becomes unusable (Start).
	stopPlanReports func()
	seq             atomic.Uint64
}

// New validates cfg and reads the metadata hash key it names.
func New(cfg Config) (*Analyzer, error) {
	switch cfg.Retention {
	case "", RetentionFull:
		cfg.Retention = RetentionFull
	case RetentionMetadata:
	default:
		return nil, fmt.Errorf("content.retention %q: want %s or %s", cfg.Retention, RetentionFull, RetentionMetadata)
	}
	mode, err := obs.NormalizeMetadataHash(cfg.MetadataHash)
	if err != nil {
		return nil, fmt.Errorf("content.metadata_hash: %w", err)
	}
	a := &Analyzer{cfg: cfg}
	switch {
	case cfg.Retention == RetentionFull && (mode != obs.MetadataHashPlain || cfg.MetadataHashKeyFile != ""):
		return nil, fmt.Errorf("content.metadata_hash applies only with content.retention: %s", RetentionMetadata)
	case cfg.Retention == RetentionFull:
		a.excerpts = obs.ExcerptsFor(cfg.ExcerptPlan, obs.InlineExcerptBudget)
		// A plan the operator named and the gateway cannot use is refused here, rather than
		// passed over for the embedded one on every event it records.
		if err := a.excerpts.Load(); err != nil {
			return nil, fmt.Errorf("content.excerpt_plan: %w", err)
		}
		return a, nil
	case mode == obs.MetadataHashPlain && cfg.MetadataHashKeyFile != "":
		return nil, fmt.Errorf("content.metadata_hash_key_file is set but content.metadata_hash is %s; set it to %s or %s", mode, obs.MetadataHashKeyed, obs.MetadataHashOmit)
	case mode != obs.MetadataHashPlain && cfg.MetadataHashKeyFile == "":
		return nil, fmt.Errorf("content.metadata_hash %s needs content.metadata_hash_key_file", mode)
	}
	if mode != obs.MetadataHashPlain {
		data, err := os.ReadFile(cfg.MetadataHashKeyFile)
		if err != nil {
			return nil, fmt.Errorf("content.metadata_hash_key_file: %w", err)
		}
		if a.sessionKey, err = obs.ParseMetadataHashKey(data); err != nil {
			return nil, fmt.Errorf("content.metadata_hash_key_file %s: %w", cfg.MetadataHashKeyFile, err)
		}
	}
	if a.metadata, err = obs.NewMetadataDigest(mode, a.sessionKey); err != nil {
		return nil, err
	}
	return a, nil
}

// Start implements pipeline.Background: an excerpt plan that becomes unusable while the gateway
// runs is logged, once each time its file changes.
func (a *Analyzer) Start(env pipeline.Env) {
	if a.excerpts == nil || a.cfg.ExcerptPlan == "" || env.Log == nil {
		return
	}
	log := env.Log
	a.stopPlanReports = a.excerpts.ReportPlanErrors(func(err error) {
		log.Warn("content.excerpt_plan cannot be used; recorded events are searched with the plan of the rules built into Beacon until it changes", "error", err)
	})
}

// Stop implements pipeline.Background.
func (a *Analyzer) Stop() {
	if a.stopPlanReports != nil {
		a.stopPlanReports()
		a.stopPlanReports = nil
	}
}

// SessionKey implements pipeline.SessionKeyer: the metadata hash key in keyed and omit modes, so
// the root: and call session ids and the call ids the pipeline writes are keyed too; nil otherwise.
func (a *Analyzer) SessionKey() []byte { return a.sessionKey }

// Name implements pipeline.Analyzer.
func (a *Analyzer) Name() string { return "events" }

// Analyze implements pipeline.Analyzer. It builds the call's events, leaves them on the Turn,
// and records the ones that are new.
func (a *Analyzer) Analyze(_ context.Context, t *pipeline.Turn) (pipeline.Report, error) {
	b := builder{a: a, t: t}
	if t.Call.Phase == gateway.PhaseResponse {
		b.response()
	} else {
		b.request()
	}
	t.Events = b.events
	var rep pipeline.Report
	if len(b.events) > 0 {
		rep.Records = make([]pipeline.Record, 0, len(b.events))
		for _, e := range b.events {
			if e.Recorded {
				rep.Records = append(rep.Records, pipeline.Record{Kind: pipeline.KindEvent, Value: e})
			}
		}
	}
	return rep, nil
}

// ReportUnrecorded implements pipeline.UnrecordedReporter: a gateway.call_unrecorded event,
// Beacon's own, naming the call (gateway and call id in raw), its session, caller and model, and
// why its content went unrecorded, in error.type, which metadata-only retention keeps. It carries
// no content: the call's body was never read for it.
func (a *Analyzer) ReportUnrecorded(u *pipeline.UnrecordedCall) []pipeline.Record {
	b := builder{a: a, t: &pipeline.Turn{Call: u.Call, SessionID: u.SessionID, Harness: u.Harness}}
	e := b.event(obs.ActionGatewayCallUnrecorded, "system", obs.FidelityObserved)
	e.Event.Kind = "beacon_system"
	e.Severity = obs.SeverityLow
	e.Error = &obs.ErrorInfo{Type: string(u.Why)}
	what := "call"
	if p := u.Call.Phase; p == gateway.PhaseRequest || p == gateway.PhaseResponse {
		what = p.String()
	}
	e.Message = what + " went through " + u.Call.Gateway + " unrecorded: " + string(u.Why)
	if u.Detail != "" {
		e.Message += " (" + u.Detail + ")"
	}
	return []pipeline.Record{{Kind: pipeline.KindEvent, Value: b.finish(e, true)}}
}

// builder builds one call's events.
type builder struct {
	a      *Analyzer
	t      *pipeline.Turn
	events []*pipeline.Event
	// session, conversation and raw are shared by the call's events.
	session      *obs.SessionInfo
	conversation *obs.GenAIConversationInfo
	raw          map[string]interface{}
	rawBytes     int
	// unverified is set while the call's unverified history is recorded: its events carry
	// unverifiedRaw, raw with gateway.history "unverified".
	unverified         bool
	unverifiedRaw      map[string]interface{}
	unverifiedRawBytes int
}

func (b *builder) request() {
	r := b.t.Call.Request
	newSystem := make(map[string]bool, len(b.t.New.System))
	for _, m := range b.t.New.System {
		newSystem[m.Text()] = true
	}
	type toolKey struct{ name, description string }
	newTools := make(map[toolKey]bool, len(b.t.New.Tools))
	for _, tool := range b.t.New.Tools {
		newTools[toolKey{tool.Name, tool.Description}] = true
	}
	resent := b.t.WantsResent()
	// Joining a system message's text copies it (a system prompt is tens of KB), so it is done
	// only when the session has new system text or an analyzer reads resent content.
	for i := range r.Messages {
		m := &r.Messages[i]
		if m.Role != llm.RoleSystem || len(newSystem) == 0 && !resent {
			continue
		}
		text := m.Text()
		switch {
		case newSystem[text]:
			b.add(b.systemContext(text), true)
		case resent:
			b.t.Resent = append(b.t.Resent, pipeline.NewResent("session.context", m, nil, func() *pipeline.Event {
				return b.finish(b.systemContext(text), false)
			}))
		}
	}
	for i := range r.Tools {
		tool := &r.Tools[i]
		bound, _ := b.t.Harness.Bind(tool.Name, "") // a definition has no arguments, so no targets
		if bound.Kind != harness.MCP {
			continue
		}
		switch {
		case newTools[toolKey{tool.Name, tool.Description}]:
			b.add(b.toolListed(tool, bound), true)
		case resent:
			b.t.Resent = append(b.t.Resent, pipeline.NewResent("mcp.tool_listed", nil, tool, func() *pipeline.Event {
				return b.finish(b.toolListed(tool, bound), false)
			}))
		}
	}
	// History the scope never recorded comes first, as it did in the conversation, and is
	// recorded whatever the tail is.
	b.history()
	// A tail the session already reported (a client's retry) is analyzed again but not recorded.
	record := !b.t.New.TailReported
	var prompt []string
	for _, m := range b.t.New.Tail {
		for _, part := range m.Parts {
			switch {
			case part.Kind == llm.PartToolResult:
				b.result(part.Result, record)
			case m.Role == llm.RoleUser && part.Kind == llm.PartText && part.Text != "":
				prompt = append(prompt, part.Text)
			}
		}
	}
	if len(prompt) > 0 {
		text := strings.Join(prompt, "\n")
		e := b.event("prompt.submitted", "prompt", obs.FidelityObserved)
		e.Prompt = &obs.PromptInfo{Text: text}
		b.addCompleted(e, record, retained(text, true), len(text))
	}
}

// history records the messages before the tail that the call's scope never recorded
// (pipeline.Delta.History), each marked raw gateway.history "unverified": user turns and tool
// results as the tail is recorded, model turns the client sent as input it sent (sentTurn), and a
// gateway.history_unverified event saying how much of the history that was.
func (b *builder) history() {
	d := &b.t.New
	if len(d.History) == 0 {
		return
	}
	b.unverified = true
	for i := range d.History {
		m := &d.History[i]
		if m.Role == llm.RoleAssistant {
			b.sentTurn(m)
			continue
		}
		var prompt []string
		for _, part := range m.Parts {
			switch {
			case part.Kind == llm.PartToolResult:
				b.result(part.Result, true)
			case m.Role == llm.RoleUser && part.Kind == llm.PartText && part.Text != "":
				prompt = append(prompt, part.Text)
			}
		}
		if len(prompt) > 0 {
			text := strings.Join(prompt, "\n")
			e := b.event("prompt.submitted", "prompt", obs.FidelityObserved)
			e.Prompt = &obs.PromptInfo{Text: text}
			b.addCompleted(e, true, retained(text, true), len(text))
		}
	}
	b.unverified = false
	e := b.event(obs.ActionGatewayHistoryUnverified, "system", obs.FidelityObserved)
	e.Event.Kind = "beacon_system"
	e.Severity = obs.SeverityLow
	e.Message = fmt.Sprintf("request through %s carried history its caller's earlier calls did not: %d user turns or tool results and %d model turns the client sent, recorded now", b.t.Call.Gateway, len(d.History)-d.HistoryAssistant, d.HistoryAssistant)
	if d.HistoryMatched {
		e.Message += fmt.Sprintf("; its first %d messages matched what was recorded", d.HistoryFrom)
	} else {
		e.Message += "; none of it matched what was recorded"
	}
	b.add(e, true)
}

// sentTurn records a model turn the client sent in history its scope never recorded: a turn it
// forged, or a reply it prefilled. The model reads it as its own, so an instruction placed there
// steers it as surely as one in a user turn. It is recorded as what it is, input the client sent:
// prompt.submitted, whose prompt.text the content rules read, with the turn in
// gen_ai.input.messages under the assistant role. Never agent.message, which would say the model
// wrote it.
//
// Its tool calls are in the same event: each call's name and the strings its arguments carry
// follow the turn's text in prompt.text, and the calls are in its message. They are not recorded
// as the actions they ask for (command.executed, file.read and the rest), which would say the
// model asked for calls it may never have made, and have rules judge a command or a read no one
// ran; and, in a resumed conversation's history, judge again every call the model did make,
// which its reply recorded then. A call's result, which the history carries too, is recorded with
// its call's target, as any result is.
func (b *builder) sentTurn(m *llm.Message) {
	var lines []string
	parts := make([]interface{}, 0, len(m.Parts))
	size := 0
	for _, part := range m.Parts {
		switch part.Kind {
		case llm.PartText, llm.PartReasoning:
			if part.Text == "" {
				continue
			}
			kind := obs.GenAIPartTypeText
			if part.Kind == llm.PartReasoning {
				kind = obs.GenAIPartTypeReasoning
			}
			lines = append(lines, part.Text)
			parts = append(parts, map[string]interface{}{"type": kind, "content": part.Text})
		case llm.PartToolCall:
			c := part.Call
			if c.Name != "" {
				lines = append(lines, c.Name)
			}
			lines = argumentStrings(lines, c.Arguments)
			parts = append(parts, map[string]interface{}{"type": partToolCall, "id": c.ID, "name": c.Name, "arguments": c.Arguments})
			size += len(c.Arguments)
		}
	}
	text := strings.Join(lines, "\n")
	if text == "" {
		return
	}
	size += len(text)
	e := b.event("prompt.submitted", "prompt", obs.FidelityObserved)
	e.Prompt = &obs.PromptInfo{Text: text}
	input := []interface{}{map[string]interface{}{"role": obs.RoleAssistant, "parts": parts}}
	b.addCompleted(e, true, func(ev *obs.Event) {
		retain(ev, text, size, &obs.GenAIInfo{Input: &obs.GenAIInputInfo{Messages: input}})
	}, size)
}

// partToolCall is the OpenTelemetry GenAI part type of a tool call in a message.
const partToolCall = "tool_call"

// argumentStrings appends the strings a tool call's arguments carry, member names and values,
// decoded: the text the model reads in them, without JSON escapes a client could spell an
// instruction in to keep it from the rules. Arguments that are not JSON (a custom tool's free
// text) are appended whole.
func argumentStrings(out []string, args string) []string {
	if args == "" {
		return out
	}
	var v any
	if json.Unmarshal([]byte(args), &v) != nil {
		return append(out, args)
	}
	return jsonStrings(out, v)
}

// jsonStrings appends every non-empty member name and string in v, in a stable order.
func jsonStrings(out []string, v any) []string {
	switch v := v.(type) {
	case string:
		if v != "" {
			out = append(out, v)
		}
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(v)) {
			if k != "" {
				out = append(out, k)
			}
			out = jsonStrings(out, v[k])
		}
	case []any:
		for _, e := range v {
			out = jsonStrings(out, e)
		}
	}
	return out
}

func (b *builder) systemContext(text string) obs.Event {
	e := b.event("session.context", "session", obs.FidelityObserved)
	e.GenAI.SystemInstructions = obs.SystemInstructionParts(text)
	return e
}

// toolListed records an MCP tool definition: its description and its input schema, both of which
// the model reads before it calls the tool. The schema is kept whole in gen_ai.tool.definitions;
// the descriptions in it (a parameter's, a nested property's) also follow the tool's own in
// gen_ai.tool.description, the field rules read, so instructions hidden in a parameter's
// description are judged as instructions in the tool's are.
func (b *builder) toolListed(tool *llm.Tool, bound harness.Call) obs.Event {
	e := b.event("mcp.tool_listed", "mcp", obs.FidelityObserved)
	e.MCP = &obs.MCPInfo{Server: bound.Server, Tool: bound.Tool}
	info := &obs.GenAIToolInfo{Name: tool.Name, Description: tool.Description}
	var schema any
	if len(tool.Parameters) > 0 && json.Unmarshal(tool.Parameters, &schema) == nil && schema != nil {
		info.Definitions = schema
		if texts := schemaDescriptions(nil, schema); len(texts) > 0 {
			info.Description = strings.Join(append([]string{tool.Description}, texts...), "\n")
		}
	}
	e.GenAI.Tool = info
	return e
}

// schemaDescriptions appends every "description" string in a JSON schema, in a stable order.
func schemaDescriptions(out []string, v any) []string {
	switch v := v.(type) {
	case map[string]any:
		if d, ok := v["description"].(string); ok && d != "" {
			out = append(out, d)
		}
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if k != "description" {
				out = schemaDescriptions(out, v[k])
			}
		}
	case []any:
		for _, e := range v {
			out = schemaDescriptions(out, e)
		}
	}
	return out
}

// result records one tool result. A read's or an MCP tool's result repeats its call's action,
// where Beacon derives gen_ai.tool.call.result_text, without the target the call carries: no
// path, and no MCP server, tool or tool name, which are what Beacon's call identity and duplicate
// suppression key on (dedupeTarget). Its call's arguments go on the written record instead. Every
// other result completes its call as tool.completed (tool.failed for an error), a different
// action from any call's, keeping the call's primary target. A call that names several targets
// records each in an event of its own. One result answers all those events by their shared call ID.
func (b *builder) result(r *llm.ToolResult, record bool) {
	tc, found := b.t.ToolCall(r.CallID)
	call, _ := b.t.Harness.Bind(tc.Name, tc.Arguments)
	text := llm.JoinText(r.Parts)
	var e obs.Event
	targetless := false
	switch {
	case r.IsError:
		e = b.event("tool.failed", "tool", obs.FidelityObserved)
		e.Tool = target(call)
		e.MCP = mcpTarget(call)
	case call.Kind == harness.Read:
		e = b.event("file.read", "file", obs.FidelityInferred)
		e.Tool = &obs.ToolInfo{Name: call.Name}
		targetless = true
	case call.Kind == harness.MCP:
		e = b.event("mcp.tool_invoked", "mcp", obs.FidelityInferred)
		targetless = true
	case call.Kind == harness.Shell:
		e = b.event("tool.completed", "command", obs.FidelityObserved)
		e.Command = &obs.CommandInfo{Command: call.Command, Output: text}
		e.Tool = target(call)
	default:
		e = b.event("tool.completed", "tool", obs.FidelityObserved)
		e.Tool = target(call)
	}
	e.GenAI.Tool = &obs.GenAIToolInfo{Name: call.Name, Call: &obs.GenAIToolCallInfo{ID: r.CallID, Result: text}}
	if targetless && found {
		b.addCompleted(e, record, arguments(tc.Arguments, false), len(tc.Arguments))
		return
	}
	b.add(e, record)
}

// response records the model's reply: its text, its token counts, and the tool calls it made. A
// gateway sees the calls before the harness acts on them, so a command, read or MCP call is
// recorded, and can be judged, before it happens.
func (b *builder) response() {
	resp := b.t.Call.Response
	var info *obs.GenAIResponseInfo
	if resp.ID != "" || resp.Model != "" || resp.StopReason != "" {
		info = &obs.GenAIResponseInfo{ID: resp.ID, Model: resp.Model}
		if resp.StopReason != "" {
			info.FinishReasons = []string{resp.StopReason}
		}
	}
	if text := llm.JoinText(resp.Parts); text != "" {
		e := b.event("agent.message", "agent", obs.FidelityObserved)
		e.GenAI.Response = info
		b.addCompleted(e, true, retained(text, false), len(text))
	}
	if usage := b.usage(resp.Usage); usage != nil {
		e := b.event("token.usage", "metric", obs.FidelityObserved)
		e.GenAI.Usage = usage
		e.GenAI.Response = info
		b.add(e, true)
	}
	for _, tc := range llm.ToolCalls(resp.Parts) {
		// Record one event per target returned by Harness.Bind so each can be judged on its own.
		// The events share the call's id. The targets and tool.argument on the additional targets
		// keep the event IDs distinct.
		call, others := b.t.Harness.Bind(tc.Name, tc.Arguments)
		complete := arguments(tc.Arguments, len(others) > 0)
		b.toolCall(tc, call, complete)
		for _, other := range others {
			b.toolCall(tc, other, complete)
		}
	}
}

// toolCall records a tool call the model made, bound to one of its targets.
//
// An MCP tool's arguments are a field rules read (e.gen_ai.tool.call.arguments_text, beside
// mcp.server and mcp.tool), so they are on the event analyzers read, decoded as every tool call's
// are (arguments) and sanitized with the rest of the event by finish. Every other tool's arguments
// are bound into the fields rules read (command, file, tool) and left to the written record
// (complete).
func (b *builder) toolCall(tc llm.ToolCall, call harness.Call, complete func(*obs.Event)) {
	var e obs.Event
	info := &obs.GenAIToolCallInfo{ID: tc.ID}
	size := len(tc.Arguments)
	switch call.Kind {
	case harness.Shell:
		e = b.event("command.executed", "command", obs.FidelityInferred)
		e.Command = &obs.CommandInfo{Command: call.Command}
	case harness.Read:
		e = b.event("file.read", "file", obs.FidelityInferred)
		e.File = &obs.FileInfo{Path: call.Path, Operation: "read"}
		e.Truncated = call.TargetsTruncated
	case harness.MCP:
		e = b.event("mcp.tool_invoked", "mcp", obs.FidelityInferred)
		e.MCP = mcpTarget(call)
		info.Arguments = obs.DecodeToolArguments(tc.Arguments)
		complete, size = nil, 0
	default:
		e = b.event("tool.invoked", "tool", obs.FidelityObserved)
	}
	e.Tool = target(call)
	e.GenAI.Tool = &obs.GenAIToolInfo{Name: call.Name, Call: info}
	b.addCompleted(e, true, complete, size)
}

// usage is the reply's token counts as gen_ai.usage counts them: input, cache reads and cache
// writes are disjoint. OpenAI's protocols count cached tokens inside the input; Anthropic's apart.
func (b *builder) usage(u llm.Usage) *obs.GenAIUsageInfo {
	if u == (llm.Usage{}) {
		return nil
	}
	input := u.InputTokens
	if b.t.Call.Protocol == llm.GeminiGenerateContent || b.t.Call.Protocol == llm.OpenAIChat || b.t.Call.Protocol == llm.OpenAIResponses {
		input = max(input-u.CacheRead, 0)
	}
	output, read, write := u.OutputTokens, u.CacheRead, u.CacheWrite
	return &obs.GenAIUsageInfo{
		InputTokens:   &input,
		OutputTokens:  &output,
		CacheRead:     &obs.GenAIUsageCacheReadInfo{InputTokens: &read},
		CacheCreation: obs.NewCacheCreationUsage(write, nil),
	}
}

// target is the tool block of a bound call: its name, what it acts on, and for a target other than
// the one the tool acts on the argument it was read from.
func target(call harness.Call) *obs.ToolInfo {
	t := &obs.ToolInfo{Name: call.Name, Argument: call.Argument}
	switch call.Kind {
	case harness.Shell:
		t.Command = call.Command
	case harness.Read:
		t.Path = call.Path
	case harness.Fetch:
		t.Path = call.URL
	}
	return t
}

func mcpTarget(call harness.Call) *obs.MCPInfo {
	if call.Kind != harness.MCP {
		return nil
	}
	return &obs.MCPInfo{Server: call.Server, Tool: call.Tool}
}

// hostname is the gateway host, looked up once: asymptoteobserve.NewEvent asks the OS on every
// event.
var hostname, _ = os.Hostname()

// event starts an event as asymptoteobserve.NewEvent does, except that the user is the gateway's
// resolved identity, never the process's own (on a gateway that is the service account, not the
// person behind the call).
func (b *builder) event(action, category, fidelity string) obs.Event {
	c := b.t.Call
	if b.session == nil {
		b.session = &obs.SessionInfo{ID: b.t.SessionID}
		b.conversation = &obs.GenAIConversationInfo{ID: b.t.SessionID}
	}
	e := obs.Event{
		Timestamp:     obs.FormatTimestamp(c.Time),
		Vendor:        obs.Vendor,
		Product:       obs.Product,
		SchemaVersion: obs.SchemaVersion,
		Event:         obs.EventInfo{Kind: "agent_runtime", Action: action, Category: category, Fidelity: fidelity},
		Severity:      obs.SeverityInfo,
		Endpoint:      obs.EndpointInfo{Hostname: hostname, OS: runtime.GOOS, AgentVersion: b.a.cfg.Version},
		Harness:       obs.HarnessInfo{Name: b.t.Harness.Name, Version: b.t.Harness.Version, CollectionMethod: obs.CollectionMethodGateway},
		Origin:        obs.OriginLocal,
		Session:       b.session,
		Model:         c.Model,
		GenAI:         &obs.GenAIInfo{Conversation: b.conversation},
	}
	if id := c.Client.Identity; id.User != "" || id.Email != "" {
		e.User = obs.UserInfo{Name: firstNonEmpty(id.Email, id.User), UID: id.User}
	}
	if c.Client.Address != "" {
		e.Client = &obs.ClientInfo{Address: c.Client.Address}
	}
	return e
}

// rawBlock is the call's raw block, sanitized as SanitizeEvent sanitizes raw, once per call: every
// event of the call shares it (events are never modified once built). rawBytes is what it adds
// to an event's serialized size. It names the gateway and its call id, and the provider response
// the call continues, when it continues one.
func (b *builder) rawBlock() (map[string]interface{}, int) {
	if b.raw == nil {
		c := b.t.Call
		raw := map[string]interface{}{"gateway.name": c.Gateway, "gateway.call_id": c.ID}
		if b.t.PreviousResponse != "" {
			raw["gateway.previous_response_id"] = b.t.PreviousResponse
		}
		b.raw = obs.SanitizeMap(raw, obs.PrivacyOptions{RedactSecrets: true, StringLimit: obs.DefaultRawStringLimit})
		line, _ := json.Marshal(b.raw)
		b.rawBytes = len(`,"raw":`) + len(line)
	}
	return b.raw, b.rawBytes
}

// unverifiedRawBlock is the raw block of the events of history the call's scope never recorded:
// the call's, and gateway.history "unverified", built once per call.
func (b *builder) unverifiedRawBlock() (map[string]interface{}, int) {
	if b.unverifiedRaw == nil {
		raw, _ := b.rawBlock()
		// The raw block holds at most three keys; this adds a fourth.
		b.unverifiedRaw = make(map[string]interface{}, 4)
		maps.Copy(b.unverifiedRaw, raw)
		b.unverifiedRaw["gateway.history"] = "unverified"
		line, _ := json.Marshal(b.unverifiedRaw)
		b.unverifiedRawBytes = len(`,"raw":`) + len(line)
	}
	return b.unverifiedRaw, b.unverifiedRawBytes
}

// finish prepares the event as Beacon's writers do, with the call's raw block, sanitized once. Its
// action is named first, from the call as reported, as asymptoteobserve.PrepareEventForWrite names
// it before sanitizing: a bounded identifier would name another action than the endpoint's writers
// name for the same call. Analyzers read that action on the event, and it is the one written. A
// recorded event is stamped with its sequence; its id is derived when it is written or cited.
func (b *builder) finish(e obs.Event, record bool) *pipeline.Event {
	raw, rawBytes := b.rawBlock()
	if b.unverified {
		raw, rawBytes = b.unverifiedRawBlock()
	}
	obs.StampAction(&e)
	// The size check that sets field_truncated runs without raw, against the room raw leaves.
	boundIdentifiers(&e)
	e = obs.SanitizeEvent(e, maxEventBytes-rawBytes)
	e.Raw = raw
	if record {
		e.Sequence = b.a.seq.Add(1)
	}
	return &pipeline.Event{Beacon: e, Recorded: record, Metadata: b.a.metadata}
}

func (b *builder) add(e obs.Event, record bool) {
	b.addCompleted(e, record, nil, 0)
}

// addCompleted adds an event whose written form complete finishes (pipeline.Event.Complete), from
// text of size bytes. A recorded event's completion is left to its writer, off the call path, when
// the text is small; one from larger text is completed here, and the text let go: a completion
// holds its text until it runs, and a record waits in its output's queue (up to 16,384 of them)
// after the call's body budget is released, so a stalled output held every queued prompt whole
// (forty 8 MiB prompts held 320 MiB that the budget counted as free). A record holds at most
// truncationCheckFrom bytes of text it does not write.
//
// The excerpts of a prompt, tool description or tool result the event's cut removed
// (asymptoteobserve.Excerpter) are kept on the written record too, as its content marker is,
// whose redaction of the same text they reuse.
func (b *builder) addCompleted(e obs.Event, record bool, complete func(*obs.Event), size int) {
	cut := b.a.excerpts.Cut(&e)
	if complete != nil || cut.Size() > 0 {
		complete = excerpted(complete, b.a.excerpts, cut)
		size = max(size, cut.Size())
	}
	ev := b.finish(e, record)
	ev.Complete = complete
	if record && size >= truncationCheckFrom {
		ev.Written()
		ev.Complete = nil
	}
	heldBack(ev)
	b.events = append(b.events, ev)
}

// heldBack makes an event whose arguments are on the call path (an MCP tool's call) read there as
// its line is written. An event over Beacon's size limit has its retained content held back when
// it is written (asymptoteobserve.FitEventLine), so beacon scan never reads those arguments, and
// analyzers do not either: a rule has the verdict inline that it has over the log, where the event
// says it was cut (field_truncated) and has no e.gen_ai.tool.call.arguments_text. The event's id is
// still the whole event's, as the written line's is.
func heldBack(ev *pipeline.Event) {
	if !ev.Beacon.Truncated || ev.Complete != nil || ev.Beacon.GenAI == nil || ev.Beacon.GenAI.Tool == nil ||
		ev.Beacon.GenAI.Tool.Call == nil || ev.Beacon.GenAI.Tool.Call.Arguments == nil {
		return
	}
	written := *ev.Written()
	written.Event.ID = ev.ID()
	line, err := json.Marshal(written)
	if err != nil {
		return
	}
	line, err = obs.FitEventLine(line, obs.DefaultMaxEventBytes, nil)
	var fitted obs.Event
	if err != nil || json.Unmarshal(line, &fitted) != nil {
		return
	}
	if fitted.GenAI != nil && fitted.GenAI.Tool != nil && fitted.GenAI.Tool.Call != nil && fitted.GenAI.Tool.Call.Arguments != nil {
		return
	}
	genAI := *ev.Beacon.GenAI
	tool := *genAI.Tool
	call := *tool.Call
	call.Arguments = nil
	tool.Call = &call
	genAI.Tool = &tool
	ev.Beacon.GenAI = &genAI
}

// excerpted completes an event as complete does, then keeps the excerpts of what cut recorded,
// and lets go of the whole text the content marker redacted (asymptoteobserve.Excerpter.Excerpt),
// which a queued record would otherwise hold.
func excerpted(complete func(*obs.Event), x *obs.Excerpter, cut obs.ExcerptCut) func(*obs.Event) {
	return func(ev *obs.Event) {
		if complete != nil {
			complete(ev)
		}
		x.Excerpt(ev, cut, true)
		if !ev.Truncated && cut.Size() > 0 {
			if line, err := json.Marshal(ev); err == nil && len(line) > maxEventBytes {
				ev.Truncated = true
			}
		}
	}
}

// rawGenAI are the options SanitizeEvent sanitizes gen_ai with.
var rawGenAI = obs.PrivacyOptions{RedactSecrets: true, StringLimit: obs.DefaultRawStringLimit}

// truncationCheckFrom is the retained text length from which completing an event checks its size
// again: below it the marker and the message copy cannot take an event past maxEventBytes.
const truncationCheckFrom = 4096

// retained completes an event that retains text, a prompt (input) or a reply, as the session
// readers record one: a content marker (a redaction pass and a hash of the text) and gen_ai's
// message copy of the text, sanitized as SanitizeEvent sanitizes gen_ai. No rule reads either, so
// both are left to the written record (pipeline.Event.Written).
func retained(text string, input bool) func(*obs.Event) {
	return func(ev *obs.Event) {
		var add obs.GenAIInfo
		if input {
			add.Input = &obs.GenAIInputInfo{Messages: obs.TextInputMessages(text)}
		} else {
			add.Output = &obs.GenAIOutputInfo{Messages: obs.TextOutputMessages(text)}
		}
		retain(ev, text, len(text), &add)
	}
}

// retain adds to ev the content marker of text and add's input or output messages, sanitized as
// SanitizeEvent sanitizes gen_ai. size is what the messages hold, at least text's length.
func retain(ev *obs.Event, text string, size int, add *obs.GenAIInfo) {
	ev.Content = obs.RetainedContent(text, obs.DefaultRawStringLimit)
	clean := obs.SanitizeGenAI(add, rawGenAI)
	genAI := *ev.GenAI
	if add.Input != nil {
		genAI.Input = clean.Input
	} else {
		genAI.Output = clean.Output
	}
	ev.GenAI = &genAI
	if !ev.Truncated && size >= truncationCheckFrom {
		if line, err := json.Marshal(ev); err == nil && len(line) > maxEventBytes {
			ev.Truncated = true
		}
	}
}

// arguments completes a tool call's event with its arguments, sanitized as SanitizeEvent
// sanitizes gen_ai. Rules read only an MCP tool's arguments (toolCall puts those on the event), and
// what they match of every other tool is bound into command, file and tool, so these are left to
// the written record.
//
// The JSON text the model wrote is decoded first (asymptoteobserve.DecodeToolArguments), as the
// hooks and session readers record arguments: sanitizing cuts each string, and the text kept as one
// string would be cut as a whole document, past which nothing decodes.
func arguments(args string, shared bool) func(*obs.Event) {
	size := len(args)
	if size == 0 {
		return nil
	}
	sanitized := func() any {
		decoded := obs.DecodeToolArguments(args)
		if decoded == nil {
			return nil
		}
		add := obs.GenAIInfo{Tool: &obs.GenAIToolInfo{Call: &obs.GenAIToolCallInfo{Arguments: decoded}}}
		clean := obs.SanitizeGenAI(&add, rawGenAI)
		if clean == nil || clean.Tool == nil || clean.Tool.Call == nil {
			return nil
		}
		return clean.Tool.Call.Arguments
	}
	if shared {
		// A list of file targets can produce many events from one set of arguments.
		sanitized = sync.OnceValue(sanitized)
	}
	return func(ev *obs.Event) {
		genAI := *ev.GenAI
		tool := *genAI.Tool
		call := *tool.Call
		call.Arguments = sanitized()
		tool.Call = &call
		genAI.Tool = &tool
		ev.GenAI = &genAI
		if !ev.Truncated && size >= truncationCheckFrom {
			if line, err := json.Marshal(ev); err == nil && len(line) > maxEventBytes {
				ev.Truncated = true
			}
		}
	}
}

func firstNonEmpty(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}
