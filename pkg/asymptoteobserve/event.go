package asymptoteobserve

import (
	"errors"
	"os"
	"runtime"
	"strings"
	"time"
)

const (
	Vendor        = "beacon"
	Product       = "endpoint-agent"
	SchemaVersion = "1.0"
)

// The event.kind values: what an agent runtime did (every capture path's event of a runtime), and
// what Beacon itself did (its updates, its gateway's own state, its git linking budget).
const (
	KindAgentRuntime = "agent_runtime"
	KindBeaconSystem = "beacon_system"
)

type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// Rank orders severities from info (0) to critical (4); an unknown value ranks as info. It is the
// single ordering every reader compares severities by.
func (s Severity) Rank() int {
	switch s {
	case SeverityLow:
		return 1
	case SeverityMedium:
		return 2
	case SeverityHigh:
		return 3
	case SeverityCritical:
		return 4
	}
	return 0
}

type Origin string

const (
	OriginLocal Origin = "local"
	OriginCloud Origin = "cloud"
	OriginCI    Origin = "ci"
)

const (
	AttributeOrigin        = "beacon.origin"
	AttributeRunProvider   = "beacon.run.provider"
	AttributeRunID         = "beacon.run.run_id"
	AttributeRunAttempt    = "beacon.run.run_attempt"
	AttributeRunWorkflow   = "beacon.run.workflow"
	AttributeRunJob        = "beacon.run.job"
	AttributeRunEventName  = "beacon.run.event_name"
	AttributeRunCommit     = "beacon.run.commit"
	AttributeRunRepository = "beacon.run.repository"
	AttributeRunBranch     = "beacon.run.branch"
	AttributeRunPR         = "beacon.run.pr"
	AttributeRunPRNumber   = "beacon.run.pr_number"
	AttributeRunActor      = "beacon.run.actor"
	AttributeRunEphemeral  = "beacon.run.ephemeral"
)

// EventInfo names what happened. ID is the event's stable identity: see
// EventIDForLine for how it is derived and what equality between two of them
// means.
type EventInfo struct {
	ID       string `json:"id,omitempty"`
	Kind     string `json:"kind"`
	Action   string `json:"action"`
	Category string `json:"category,omitempty"`
	// Fidelity records whether Action was reported by the source or derived by Beacon.
	// See FidelityObserved / FidelityInferred in provenance.go. Empty when the question does
	// not apply, as it does not for events Beacon emits about itself.
	Fidelity string `json:"fidelity,omitempty"`
	// Repeat marks a line its writer judged to repeat another capture path's report of the same
	// prompt or the same phase of a tool call, which the log already held (ScreenEndpointLine). A
	// consumer that cannot follow the log in order drops marked lines to keep one report per prompt
	// and per call phase; Beacon's own readers decide the same with a RepeatFilter. It is never
	// written false.
	Repeat bool `json:"repeat,omitempty"`
}

type EndpointInfo struct {
	Hostname     string `json:"hostname,omitempty"`
	OS           string `json:"os"`
	AgentVersion string `json:"agent_version,omitempty"`
}

type UserInfo struct {
	Name string `json:"name,omitempty"`
	UID  string `json:"uid,omitempty"`
}

type HarnessInfo struct {
	Name           string `json:"name"`
	Version        string `json:"version,omitempty"`
	ExecutablePath string `json:"executable_path,omitempty"`
	// LaunchSurface is where the agent was started: a LaunchSurface* constant (launch.go). It is
	// set for the runtimes that run both in a terminal and in an editor under one name, and only
	// when the source says; user_agent names the IDE.
	LaunchSurface string `json:"launch_surface,omitempty"`
	ConfigPath    string `json:"config_path,omitempty"`
	// Profile names the runtime profile the event came from, for runtimes that keep separate
	// configuration and state per profile on one host.
	Profile string `json:"profile,omitempty"`
	// CompatSource is the foreign hook platform whose hook configuration ran this event, when a
	// runtime executes another runtime's hooks and Beacon relabels the event to the actual runtime.
	CompatSource string `json:"compat_source,omitempty"`
	// CollectionMethod records the mechanism that carried this event off the runtime.
	// See the CollectionMethod* constants in provenance.go. Empty for events Beacon emits
	// about itself, which no harness collected.
	CollectionMethod string `json:"collection_method,omitempty"`
}

type SessionInfo struct {
	ID               string `json:"id,omitempty"`
	WorkingDirectory string `json:"working_directory,omitempty"`
}

type TraceInfo struct {
	ID           string `json:"id,omitempty"`
	SpanID       string `json:"span_id,omitempty"`
	ParentSpanID string `json:"parent_span_id,omitempty"`
}

type ErrorInfo struct {
	Type string `json:"type,omitempty"`
}

type JSONRPCRequestInfo struct {
	ID string `json:"id,omitempty"`
}

type JSONRPCProtocolInfo struct {
	Version string `json:"version,omitempty"`
}

type JSONRPCInfo struct {
	Request  *JSONRPCRequestInfo  `json:"request,omitempty"`
	Protocol *JSONRPCProtocolInfo `json:"protocol,omitempty"`
}

type NetworkProtocolInfo struct {
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
}

// NetworkInfo is the network an event used: the protocol and transport of an MCP call, or, on the
// network.* events (network.go), one connection an agent or a command it ran asked for.
type NetworkInfo struct {
	Protocol  *NetworkProtocolInfo `json:"protocol,omitempty"`
	Transport string               `json:"transport,omitempty"`
	// Host is the host that was asked for, a name or an address: lower case, without a trailing dot,
	// so that a rule can compare it as it is. It is not server.address, which is read from what a tool
	// call says.
	Host string `json:"host,omitempty"`
	Port int    `json:"port,omitempty"`
	// Decision, Actor, Attribution and Inspection each hold one of the values in network.go.
	Decision    string `json:"decision,omitempty"`
	Actor       string `json:"actor,omitempty"`
	Attribution string `json:"attribution,omitempty"`
	Inspection  string `json:"inspection,omitempty"`
	// Method and Path are of a request that was readable (Inspection), and empty on any other. Path has
	// no query string, and metadata-only retention drops it.
	Method string `json:"method,omitempty"`
	Path   string `json:"path,omitempty"`
	// ServerName is the host a TLS connection named, on an event that says it was not Host.
	ServerName string `json:"server_name,omitempty"`
}

type RPCResponseInfo struct {
	StatusCode string `json:"status_code,omitempty"`
}

type RPCInfo struct {
	Response *RPCResponseInfo `json:"response,omitempty"`
}

type RunInfo struct {
	Provider   string `json:"provider,omitempty"`
	RunID      string `json:"run_id,omitempty"`
	RunAttempt string `json:"run_attempt,omitempty"`
	Workflow   string `json:"workflow,omitempty"`
	Job        string `json:"job,omitempty"`
	EventName  string `json:"event_name,omitempty"`
	Commit     string `json:"commit,omitempty"`
	Repository string `json:"repository,omitempty"`
	Branch     string `json:"branch,omitempty"`
	// PR holds the raw pull-request ref (e.g. refs/pull/12/merge) and is only
	// populated on pull-request events; it is left empty for non-PR refs such
	// as push builds. PRNumber is the parsed pull-request number.
	PR        string `json:"pr,omitempty"`
	PRNumber  string `json:"pr_number,omitempty"`
	Actor     string `json:"actor,omitempty"`
	Ephemeral bool   `json:"ephemeral,omitempty"`
}

type ToolInfo struct {
	Name    string `json:"name,omitempty"`
	Command string `json:"command,omitempty"`
	Path    string `json:"path,omitempty"`
	// Argument is the argument key a call's target was read from, on an event recorded for a
	// target other than the one its tool acts on: a gateway records a call whose arguments name
	// several targets (a path under two keys a read tool takes) as one event per target, each with
	// the call's id. It is part of the call-keyed event.id (EventIDForLine), which folds case and
	// trims space, so targets that differ only in those still get ids of their own. Rules do not
	// read it.
	Argument string `json:"argument,omitempty" cel:"-"`
}

type FileInfo struct {
	Path      string `json:"path,omitempty"`
	Operation string `json:"operation,omitempty"`
	Language  string `json:"language,omitempty"`
	DiffHash  string `json:"diff_hash,omitempty"`
	DiffBytes int    `json:"diff_bytes,omitempty"`
	// Diff is the retained unified diff for the edit. DiffHash is the hash of the
	// whole diff after secret redaction and DiffBytes the original diff's size
	// (DiffMarker), so both stay stable when the stored copy is truncated and
	// the hash never confirms a guess at a secret the stored diff no longer
	// shows; the accompanying Content marker says whether either happened.
	//
	// Declared here because the hook adapter has always written it. It assembles
	// events as maps, so `file.diff` reached the log while this struct -- what the
	// dashboard, `beacon scan` and the CEL rules engine read events through --
	// dropped it on parse. The diff was captured and unreadable at the same time,
	// and no rule could match on it because the field reference is generated from
	// this type.
	Diff string `json:"diff,omitempty"`
}

type CommandInfo struct {
	Command    string `json:"command,omitempty"`
	ExitCode   *int   `json:"exit_code,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`
	// Output is the retained combined output of the command, when the runtime
	// reports it. Same history as FileInfo.Diff: Cursor's afterShellExecution hook
	// has always written `command.output`, and this struct has always dropped it.
	Output string `json:"output,omitempty"`
	// ParsedCommands is Command read as a bash command line, for the threat-rules engine only:
	// the commands it runs, so a rule can tell `curl ... | sudo bash` from the same text inside
	// a quoted string or a here-document. It is never written or read; the engine fills it on
	// its own copy of each event, as it does GenAIToolCallInfo.ResultText. See
	// threatrules.ParsedCommands. The spec tag here and on ParsedCommand's fields is the Threat
	// Rules version that added the field; a rule that selects it must declare that version, and
	// threatrules reads the tags for that check and for the field reference.
	ParsedCommands []ParsedCommand `json:"-" cel:"parsed_commands" spec:"v1.2"`
	// ParsedIncomplete is set when Command was not read to its end: it does not parse, it ends
	// inside a quote, a here-document, a substitution or a compound command (as a cut capture
	// does), it is longer than the engine reads, or it names more than the engine reads
	// (hundreds of commands, a brace expansion of thousands of words). ParsedCommands then
	// lists the commands before that point only, and none in the last case, so nothing can be
	// concluded from a command's absence. Derived like ParsedCommands, never written or read.
	ParsedIncomplete bool `json:"-" cel:"parsed_incomplete" spec:"v2.0"`
}

// ParsedCommand is one command of a command line, as the threat-rules engine presents it to
// rules (e.command.parsed_commands). It is never serialized; the cel tags are the names a rule
// uses, and a spec tag the Threat Rules version that added a field after parsed_commands itself
// (CommandInfo.ParsedCommands). threatrules.ParsedCommands says how each field is derived.
type ParsedCommand struct {
	// Name is the base name of the command after the wrappers that run it here unchanged
	// (shellcmd's Command.Unwrapped says which): rm for `sudo /bin/rm -rf x`. Empty when it is
	// unknown.
	Name string `cel:"name"`
	// Argv are the command's words as the shell passes them, wrappers included; a word whose
	// value the parse cannot know (a parameter, substitution, glob or leading tilde) is "".
	Argv []string `cel:"argv"`
	// ArgvRaw are the same words as written, quotes and expansions included ($HOME, /*).
	ArgvRaw []string `cel:"argv_raw"`
	// Args are the words after the command's name as text, one per line, as Argv has them: for
	// one regular expression to ask for whole words that follow each other, as in
	// args.matches("(?m)^auth\ntoken$") for `sudo gh auth token`. A newline inside a word is a
	// space here.
	Args string `cel:"args" spec:"v2.0"`
	// Env are the NAME=value assignments before the command; an unknown value is "".
	Env map[string]string `cel:"env"`
	// FileEffects are the files the command evidently writes, and how.
	FileEffects []ParsedFileEffect `cel:"file_effects"`
	// FileWrites are the files the command evidently writes, and how, with every path as
	// written without its quotes, also where the value depends on an expansion (~/.bashrc,
	// $HOME/.ssh/authorized_keys), which FileEffects leaves out. Every effect is a write.
	FileWrites []ParsedFileEffect `cel:"file_writes" spec:"v2.0"`
	// Cwd is the directory the command runs in when the line changed into it before the
	// command, as a literal path with one trailing slash (`cd /tmp/probe && echo x > f`:
	// /tmp/probe/ for echo), in line order and in the shell the command runs in: a cd inside a
	// subshell, a substitution or a pipeline stage does not reach past it. "" when the line
	// has not changed directory or where it did is unknown (cd alone, cd -, popd, an operand
	// that depends on an expansion, a cd inside a loop or a function). A relative path of
	// FileWrites is under it.
	Cwd string `cel:"cwd" spec:"v2.0"`
	// FileReads are the files whose content the command evidently takes in, and how: directly
	// (what it prints, searches, copies, archives or sends), on its standard input, or written
	// into one of its words by a substitution. A path is as written without its quotes, also
	// where the value depends on an expansion ($HOME/.netrc, ~/.ssh/id_*).
	FileReads []ParsedFileRead `cel:"file_reads" spec:"v2.0"`
	// ScriptSends are the files an interpreter's inline script opens inside the arguments of a
	// call that sends them over the network: .env for
	// python3 -c "requests.post(url, data=open('.env'))". Each is also one of FileReads.
	ScriptSends []string `cel:"script_sends" spec:"v2.0"`
	// SocketRedirects are the command's redirections to or from bash's network pseudo-files
	// (/dev/tcp/host/port, /dev/udp/host/port), its own or through a descriptor an earlier exec
	// opened: where its output is sent, or its input comes from, without a network client.
	SocketRedirects []ParsedSocketRedirect `cel:"socket_redirects" spec:"v2.0"`
	// PackageInstalls are the packages the command asks a package manager to install by name:
	// npm, pnpm, yarn and bun adding a package, pip, uv, poetry and pipx installing one, cargo
	// add and cargo install, go get and go install. An install from a manifest or a lockfile
	// names none, and a package whose word is not a literal is left out.
	PackageInstalls []ParsedPackageInstall `cel:"package_installs" spec:"v2.3"`
	// Pipeline identifies the command's pipeline: the stages of one pipeline share it. Stage
	// is the 0-based position in it (curl ... | sh: sh is stage 1).
	Pipeline int `cel:"pipeline"`
	Stage    int `cel:"stage"`
	// EarlierStages and LaterStages are the indexes, in the list this command is in
	// (e.command.parsed_commands), of the commands at earlier and at later stages of its
	// pipeline, in the order of the list. In `curl u | tee f | sh` the list is curl, tee, sh:
	// curl has later stages [1, 2], tee earlier [0] and later [2], sh earlier [0, 1]. The
	// commands inside one compound stage ({ a; b; } | c) are at the same stage and are in
	// neither list of each other. Both are empty for a command alone in its pipeline. A rule
	// about two stages of one pipeline asks these, not every command of the line.
	EarlierStages []int `cel:"earlier_stages" spec:"v2.0"`
	LaterStages   []int `cel:"later_stages" spec:"v2.0"`
	// Nested is true for a command inside a command or process substitution, inside the
	// script a shell runs with -c or reads from a here-document, or run by a carrier (the
	// command of xargs, find -exec, ssh, docker exec, eval and the like).
	Nested bool `cel:"nested"`
	// RunsRead is true when the command hands a command line to another program to run (a
	// shell's script, the command of xargs, find -exec, ssh, docker exec, eval and the like)
	// and that command line was read to its end: its commands follow this one in the list.
	RunsRead bool `cel:"runs_read" spec:"v2.0"`
	// Span is the part of the command line that can decide what the command runs: its own
	// words, redirections and here-documents, starting earlier when something before it on
	// the line reaches it (an earlier stage of its pipeline, a command that wrote a file, a
	// variable). For a rule that must match text because the command is a program it cannot
	// see into, and wants the text that reaches that command, not the whole line.
	Span string `cel:"span" spec:"v2.0"`
}

// ParsedFileEffect is a file a parsed command evidently writes. Op is one of write, append,
// touch, truncate, edit, delete, move_from, move_to, link. In FileEffects Path is a path whose
// value is known; in FileWrites it is the path as written.
type ParsedFileEffect struct {
	Path string `cel:"path"`
	Op   string `cel:"op"`
}

// ParsedFileRead is a file whose content a parsed command takes in. Via is direct, stdin or
// argument.
type ParsedFileRead struct {
	Path string `cel:"path"`
	Via  string `cel:"via"`
}

// ParsedSocketRedirect is a redirection of a parsed command to or from a network pseudo-file.
// Path is the pseudo-file as written (/dev/tcp/host.example/4444). Op is write, read or
// readwrite.
type ParsedSocketRedirect struct {
	Path string `cel:"path"`
	Op   string `cel:"op"`
}

// ParsedPackageInstall is a package a parsed command installs. Ecosystem is npm, pypi, cargo or
// golang. Spec is the word that names it, without its quotes. Name is the package's name (a
// PyPI name normalized as the index compares names), "" for a git, URL or path source whose
// spec does not name it. Version is the version, range or tag asked for, as written, or "".
// Source is registry, git, url or path. Registry is the registry or index the command names, as
// written, or "".
type ParsedPackageInstall struct {
	Ecosystem string `cel:"ecosystem"`
	Spec      string `cel:"spec"`
	Name      string `cel:"name"`
	Version   string `cel:"version"`
	Source    string `cel:"source"`
	Registry  string `cel:"registry"`
}

type MCPMethodInfo struct {
	Name string `json:"name,omitempty"`
}

type MCPProtocolInfo struct {
	Version string `json:"version,omitempty"`
}

type MCPResourceInfo struct {
	URI string `json:"uri,omitempty"`
}

type MCPSessionInfo struct {
	ID string `json:"id,omitempty"`
}

type MCPInfo struct {
	Server   string           `json:"server,omitempty"`
	Tool     string           `json:"tool,omitempty"`
	Method   *MCPMethodInfo   `json:"method,omitempty"`
	Protocol *MCPProtocolInfo `json:"protocol,omitempty"`
	Resource *MCPResourceInfo `json:"resource,omitempty"`
	Session  *MCPSessionInfo  `json:"session,omitempty"`
	// DurationMS is an explicit tool-call measurement, when the producer has one.
	// It and Success are for reports such as `beacon mcp audit`, not rules: no spec
	// version declares them, so they stay out of CEL (`cel:"-"`).
	DurationMS *int64 `json:"duration_ms,omitempty" cel:"-"`
	// Success is the result producer's explicit outcome, if reported.
	Success *bool `json:"success,omitempty" cel:"-"`
}

type ApprovalInfo struct {
	Required bool   `json:"required,omitempty"`
	Decision string `json:"decision,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

type PolicyInfo struct {
	ID          string `json:"id,omitempty"`
	Name        string `json:"name,omitempty"`
	Decision    string `json:"decision,omitempty"`
	Enforcement string `json:"enforcement,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

// PromptInfo describes the user prompt an event belongs to.
//
// Text is set only on the prompt itself. ID is set on every event the prompt led to, from the
// prompt through the agent's response until the next prompt, so one value selects a whole turn.
// It is the runtime's own identifier, normalized from its spelling by PromptIDKeys; a present
// prompt object therefore no longer means the event is a prompt -- Text, or the prompt category,
// says that.
type PromptInfo struct {
	ID   string `json:"id,omitempty"`
	Text string `json:"text,omitempty"`
	// MessageID names a message the user queued into a prompt already running, among the messages
	// its prompt id covers: Claude Code gives a mid-turn message the running turn's prompt.id and a
	// record uuid of its own. It is set only on such a message, never on the prompt's first, so
	// every path's report of the first -- the hook's carries no message id -- names one prompt.
	MessageID string `json:"message_id,omitempty"`
}

// TurnInfo says how the agent's turn ended, as the runtime reported it on its turn-end hook.
//
// Status is the runtime's own word, kept verbatim: Cursor's stop hook sends completed, aborted or
// error. The block is set only when the runtime names a status. Beacon never fills in a default,
// because a turn recorded as completed when the runtime said nothing would read like one the
// runtime confirmed.
type TurnInfo struct {
	Status string `json:"status,omitempty"`
}

// SystemContextInfo says what a session.context event recorded when the runtime gave the model
// context of its own, outside the conversation: which kind it was, where Beacon read it, and for a
// skill index, which skills it listed. The text itself is in gen_ai.system_instructions. This block
// is metadata, so it stays on an event whose text is removed, as metadata-only forwarding does.
type SystemContextInfo struct {
	Kind   string         `json:"kind"`
	Source string         `json:"source,omitempty"`
	Skills []SkillRefInfo `json:"skills,omitempty"`
}

// SkillRefInfo names one skill. The fields are spelled and SkillNameHash is computed the way the
// configuration inventory records a skill it found on disk, so a skill the model was shown joins
// to the SKILL.md it came from.
type SkillRefInfo struct {
	SkillName     string `json:"skill_name,omitempty"`
	SkillNameHash string `json:"skill_name_hash,omitempty"`
}

// SystemContextInfo.Kind values.
const (
	// SystemContextSkillListing is a skill index: each skill's name and description, which the
	// runtime lists so the model can choose one. A skill's body is not part of it.
	SystemContextSkillListing = "skill_listing"
	// SystemContextInstructions is an instruction or memory file the runtime loaded on its own:
	// CLAUDE.md, AGENTS.md, a rule file, or a file one of them imports.
	SystemContextInstructions = "instructions"
	// SystemContextHookOutput is text a hook returned that the runtime handed the model: a hook's
	// output, the context it added, or the reason it blocked.
	SystemContextHookOutput = "hook_output"
	// SystemContextAgentListing is the list of subagents the model may spawn, with their descriptions.
	SystemContextAgentListing = "agent_listing"
	// SystemContextWorkspaceState is the workspace state the runtime attached, such as git status
	// and recent commit subjects.
	SystemContextWorkspaceState = "workspace_state"
	// SystemContextMCPInstructions is the instructions an MCP server sent when it connected.
	SystemContextMCPInstructions = "mcp_instructions"
	// SystemContextAttachedFile is a file the user referenced that the runtime attached whole.
	SystemContextAttachedFile = "attached_file"
	// SystemContextSystemPrompt is the runtime's system prompt as the model received it: the
	// runtime's own instructions and what was added to them, such as an output style, text a
	// launch flag appended, the language setting, or a subagent's definition.
	SystemContextSystemPrompt = "system_prompt"
	// SystemContextToolDefinitions is the definitions of the runtime's own tools the model was
	// shown: each tool's description and the descriptions in its input schema, such as a
	// response schema set at launch. MCP tools are mcp.tool_listed instead.
	SystemContextToolDefinitions = "tool_definitions"
)

// SystemContextInfo.Source values: where the runtime exposed the context to Beacon. With
// harness.name they say exactly which reader produced an event.
const (
	SystemContextSourceSystemPrompt = "system_prompt"
	SystemContextSourceTranscript   = "transcript"
	// SystemContextSourceAPIRequest is the request the runtime sent the model, as the runtime
	// logged it (Claude Code's API request bodies).
	SystemContextSourceAPIRequest = "api_request"
)

// ContentInfo marks how an event's retained raw content was handled. Hash is of
// the whole content after secret redaction and Bytes the original content's
// size, both before truncation, so events keep a stable identifier and size
// even when the stored text was cut down, and the hash confirms nothing
// redaction removed.
//
// Excerpts are what a writer kept, past its cut, of the texts a content rule
// reads (prompt.text, the tool result text, the tool description): a piece
// around each match a rule needed, and only when the rule's whole condition
// held of the whole redacted text (see Excerpter). ExcerptScan says the cut
// texts were searched, and how far.
type ContentInfo struct {
	Retention   string           `json:"retention"`
	Included    bool             `json:"included"`
	Redacted    bool             `json:"redacted,omitempty"`
	Truncated   bool             `json:"truncated,omitempty"`
	Hash        string           `json:"hash,omitempty"`
	Bytes       int              `json:"bytes,omitempty"`
	Excerpts    []ContentExcerpt `json:"excerpts,omitempty" spec:"v2.1"`
	ExcerptScan *ExcerptScanInfo `json:"excerpt_scan,omitempty" spec:"v2.1"`
	// redaction is the text the marker was computed over and its redaction, kept in memory (never
	// written) so a writer keeping excerpts of the same text does not redact it again.
	redaction *redaction
}

// ContentExcerpt is a piece of a field's whole redacted text a writer kept past its cut.
type ContentExcerpt struct {
	// Field is the CEL path the excerpt extends: prompt.text, gen_ai.tool.call.result_text or
	// gen_ai.tool.description.
	Field string `json:"field"`
	// Offset is the byte offset of the excerpt in the field's whole redacted text, the text
	// content.hash covers when the marker describes that field.
	Offset int `json:"offset"`
	// Text is that text from Offset; when Folded, every run of white space in it longer than
	// 64 bytes was cut to its first 64.
	Text   string `json:"text"`
	Folded bool   `json:"folded,omitempty"`
}

// ExcerptScanInfo records the search for excerpts of an event's cut texts.
type ExcerptScanInfo struct {
	// Plan is the first 12 hex digits of the digest of the excerpt plan the writer searched with.
	Plan string `json:"plan"`
	// Scanned is how many bytes of the cut texts were read; less than their length when the
	// writer's budget stopped the read.
	Scanned int `json:"scanned"`
	// Complete is false when a budget stopped the search before every rule's condition was
	// decided, or an excerpt was left out: an excerpt did not fit, or the line did not.
	Complete bool `json:"complete"`
	// Candidates counts the regions the rules' patterns were confirmed in.
	Candidates int `json:"candidates,omitempty"`
}

const (
	ContentRetentionMetadata = "metadata"
	ContentRetentionRedacted = "redacted"
	ContentRetentionFull     = "full"
)

type GenAIAgentInfo struct {
	Description string `json:"description,omitempty"`
	ID          string `json:"id,omitempty"`
	Name        string `json:"name,omitempty"`
	Version     string `json:"version,omitempty"`
}

type GenAIConversationInfo struct {
	ID string `json:"id,omitempty"`
}

type GenAIDataSourceInfo struct {
	ID string `json:"id,omitempty"`
}

type GenAIEmbeddingsInfo struct {
	DimensionCount *int `json:"dimension_count,omitempty"`
}

type GenAIEvaluationScoreInfo struct {
	Label string   `json:"label,omitempty"`
	Value *float64 `json:"value,omitempty"`
}

type GenAIEvaluationInfo struct {
	Explanation string                    `json:"explanation,omitempty"`
	Name        string                    `json:"name,omitempty"`
	Score       *GenAIEvaluationScoreInfo `json:"score,omitempty"`
}

type GenAIInputInfo struct {
	Messages interface{} `json:"messages,omitempty"`
}

type GenAIOperationInfo struct {
	Name string `json:"name,omitempty"`
}

type GenAIOutputInfo struct {
	Messages interface{} `json:"messages,omitempty"`
	Type     string      `json:"type,omitempty"`
}

type GenAIPromptInfo struct {
	Name string `json:"name,omitempty"`
}

type GenAIProviderInfo struct {
	Name string `json:"name,omitempty"`
}

type GenAIRequestInfo struct {
	ChoiceCount      *int     `json:"choice_count,omitempty"`
	EncodingFormats  []string `json:"encoding_formats,omitempty"`
	FrequencyPenalty *float64 `json:"frequency_penalty,omitempty"`
	MaxTokens        *int     `json:"max_tokens,omitempty"`
	Model            string   `json:"model,omitempty"`
	PresencePenalty  *float64 `json:"presence_penalty,omitempty"`
	Seed             *int     `json:"seed,omitempty"`
	StopSequences    []string `json:"stop_sequences,omitempty"`
	Stream           *bool    `json:"stream,omitempty"`
	Temperature      *float64 `json:"temperature,omitempty"`
	TopK             *float64 `json:"top_k,omitempty"`
	TopP             *float64 `json:"top_p,omitempty"`
}

type GenAIResponseInfo struct {
	FinishReasons    []string `json:"finish_reasons,omitempty"`
	ID               string   `json:"id,omitempty"`
	Model            string   `json:"model,omitempty"`
	TimeToFirstChunk *float64 `json:"time_to_first_chunk,omitempty"`
}

type GenAIRetrievalInfo struct {
	Documents interface{} `json:"documents,omitempty"`
	QueryText string      `json:"query_text,omitempty"`
}

type GenAITokenInfo struct {
	Type string `json:"type,omitempty"`
}

type GenAIToolCallInfo struct {
	Arguments interface{} `json:"arguments,omitempty"`
	ID        string      `json:"id,omitempty"`
	// UID names one call, or one approval, among those a runtime gives one call ID -- a runtime
	// whose call ids repeat within a session (actionContract.callUIDs): the runtime's own identifier
	// for it (an approval's id, a record's place in the runtime's log), or one Beacon's plugin for
	// the runtime mints when the call starts and sends with its result. It is part of the call's
	// action and of its call-keyed event.id, so two calls under one id stay apart without counting
	// them in log order. Rules do not read it.
	UID    string      `json:"uid,omitempty" cel:"-"`
	Result interface{} `json:"result,omitempty"`
	// ResultText is Result as plain text, for the threat-rules engine only. Result is
	// interface{} (a runtime may report a string, an object or a list of content
	// blocks), and CEL cannot address an interface{} field, so without this no rule
	// could match on what a file read, a web fetch or an MCP tool returned.
	//
	// It is never written or read: `json:"-"` keeps it off the wire, so the JSONL
	// contract is unchanged and a log line cannot assert it. The engine fills it on
	// its own copy of each event, from the retained Result, just before evaluation.
	// See threatrules.ToolResultText for exactly which events get a value.
	ResultText string `json:"-" cel:"result_text"`
	// ArgumentsText is Arguments as text, for the threat-rules engine only, for the same reason
	// as ResultText: Arguments is interface{} (the JSON text the model wrote, or the decoded
	// object), which CEL cannot address, so without this no rule could match on what the agent
	// asked an MCP tool to do. Never written or read (`json:"-"`); the engine fills it on its own
	// copy of each event. See threatrules.ToolCallArgumentsText for which events get a value.
	ArgumentsText string `json:"-" cel:"arguments_text" spec:"v2.2"`
}

type GenAIToolInfo struct {
	Call        *GenAIToolCallInfo `json:"call,omitempty"`
	Definitions interface{}        `json:"definitions,omitempty"`
	Description string             `json:"description,omitempty"`
	Name        string             `json:"name,omitempty"`
	Type        string             `json:"type,omitempty"`
}

// GenAIUsageCacheCreationInfo is the prompt-cache write count.
//
// InputTokens is every token written to the cache. Ephemeral1hInputTokens is the subset of those
// written with a one-hour TTL, which Anthropic bills at twice the input rate against 1.25x for the
// default five-minute TTL. It is a breakdown, never a parallel count: like reasoning inside output,
// it is already inside InputTokens and must not be added to any total. The name mirrors Anthropic's
// own usage.cache_creation.ephemeral_1h_input_tokens. Only sources that report the split set it, so
// absent means "not reported", not "no one-hour writes". Build it with NewCacheCreationUsage so it
// cannot exceed InputTokens.
type GenAIUsageCacheCreationInfo struct {
	InputTokens            *int64 `json:"input_tokens,omitempty"`
	Ephemeral1hInputTokens *int64 `json:"ephemeral_1h_input_tokens,omitempty"`
}

// NewCacheCreationUsage builds a cache-creation block from a write count and, when the source
// reports it, the one-hour subset. The subset is clamped to [0, inputTokens]: a breakdown larger
// than the count it breaks down is a malformed record, not extra writes.
func NewCacheCreationUsage(inputTokens int64, ephemeral1h *int64) *GenAIUsageCacheCreationInfo {
	out := &GenAIUsageCacheCreationInfo{InputTokens: &inputTokens}
	if ephemeral1h != nil {
		v := clampCacheSubset(*ephemeral1h, inputTokens)
		out.Ephemeral1hInputTokens = &v
	}
	return out
}

// OneHourInputTokens is the one-hour subset clamped to the write count, and zero when the source
// did not report it. Readers use this rather than the raw field, so a log line written by
// something other than Beacon cannot claim more one-hour writes than writes.
func (c *GenAIUsageCacheCreationInfo) OneHourInputTokens() int64 {
	if c == nil || c.Ephemeral1hInputTokens == nil {
		return 0
	}
	var total int64
	if c.InputTokens != nil {
		total = *c.InputTokens
	}
	return clampCacheSubset(*c.Ephemeral1hInputTokens, total)
}

// Minus is what c adds over an already-counted snapshot prior of the same usage, for callers
// that difference repeated or cumulative records field by field. Both counts are differenced and
// floored at zero, and the one-hour subset stays clamped to the differenced write count, so a
// delta can never carry more one-hour writes than writes. A nil prior counts as nothing counted.
func (c *GenAIUsageCacheCreationInfo) Minus(prior *GenAIUsageCacheCreationInfo) *GenAIUsageCacheCreationInfo {
	if c == nil {
		return nil
	}
	if prior == nil {
		prior = &GenAIUsageCacheCreationInfo{}
	}
	sub := func(next, counted *int64) *int64 {
		if next == nil {
			return nil
		}
		v := *next
		if counted != nil {
			v -= *counted
		}
		if v < 0 {
			v = 0
		}
		return &v
	}
	out := &GenAIUsageCacheCreationInfo{InputTokens: sub(c.InputTokens, prior.InputTokens)}
	if oneHour := sub(c.Ephemeral1hInputTokens, prior.Ephemeral1hInputTokens); oneHour != nil {
		var total int64
		if out.InputTokens != nil {
			total = *out.InputTokens
		}
		v := clampCacheSubset(*oneHour, total)
		out.Ephemeral1hInputTokens = &v
	}
	return out
}

func clampCacheSubset(subset, total int64) int64 {
	switch {
	case subset < 0 || total < 0:
		return 0
	case subset > total:
		return total
	}
	return subset
}

type GenAIUsageCacheReadInfo struct {
	InputTokens *int64 `json:"input_tokens,omitempty"`
}

type GenAIUsageReasoningInfo struct {
	OutputTokens *int64 `json:"output_tokens,omitempty"`
}

// GenAIContextInfo records how full the model's context was, which is a level rather than an
// amount and therefore does not belong in GenAIUsageInfo.
//
// Everything in gen_ai.usage is additive: a report sums it across events to answer "what did this
// session spend". Context size is the opposite -- it is a measurement at one moment, and summing it
// answers nothing. Qwen Code is the case that forced the distinction: its Stop hook reports the
// prompt token count for the turn, which in a multi-turn session already contains every prior turn,
// so adding those up inflates a session's total by roughly the square of its length. The number is
// exact and useful; it just is not spend.
//
// Keeping it in its own block means a consumer cannot reach it by accident. A rule or dashboard
// that sums gen_ai.usage still gets only additive fields, and one that wants context utilization
// asks for it by name.
//
// UsedTokens is how much of the window the request occupied. LimitTokens is the window the runtime
// reported for that call, which is better than a local model table when present because it reflects
// the tier actually in force. Neither has an OpenTelemetry GenAI semconv equivalent.
type GenAIContextInfo struct {
	UsedTokens  *int64 `json:"used_tokens,omitempty"`
	LimitTokens *int64 `json:"limit_tokens,omitempty"`
}

// GenAIUsageInfo mirrors the OpenTelemetry GenAI semconv usage attribute
// names. Token counts are int64 to match OTLP integer values. CostUSD has no
// semconv equivalent; it carries runtime-reported USD cost only (for example
// Claude Code's cost metric) and is never derived from local pricing tables.
type GenAIUsageInfo struct {
	CacheCreation *GenAIUsageCacheCreationInfo `json:"cache_creation,omitempty"`
	CacheRead     *GenAIUsageCacheReadInfo     `json:"cache_read,omitempty"`
	CostUSD       *float64                     `json:"cost_usd,omitempty"`
	InputTokens   *int64                       `json:"input_tokens,omitempty"`
	OutputTokens  *int64                       `json:"output_tokens,omitempty"`
	Reasoning     *GenAIUsageReasoningInfo     `json:"reasoning,omitempty"`
}

type GenAIWorkflowInfo struct {
	Name string `json:"name,omitempty"`
}

type GenAIInfo struct {
	Agent              *GenAIAgentInfo        `json:"agent,omitempty"`
	Context            *GenAIContextInfo      `json:"context,omitempty"`
	Conversation       *GenAIConversationInfo `json:"conversation,omitempty"`
	DataSource         *GenAIDataSourceInfo   `json:"data_source,omitempty"`
	Embeddings         *GenAIEmbeddingsInfo   `json:"embeddings,omitempty"`
	Evaluation         *GenAIEvaluationInfo   `json:"evaluation,omitempty"`
	Input              *GenAIInputInfo        `json:"input,omitempty"`
	Operation          *GenAIOperationInfo    `json:"operation,omitempty"`
	Output             *GenAIOutputInfo       `json:"output,omitempty"`
	Prompt             *GenAIPromptInfo       `json:"prompt,omitempty"`
	Provider           *GenAIProviderInfo     `json:"provider,omitempty"`
	Request            *GenAIRequestInfo      `json:"request,omitempty"`
	Response           *GenAIResponseInfo     `json:"response,omitempty"`
	Retrieval          *GenAIRetrievalInfo    `json:"retrieval,omitempty"`
	SystemInstructions interface{}            `json:"system_instructions,omitempty"`
	// SystemInstructionsText is SystemInstructions as plain text, for the threat-rules
	// engine only, for the same reason as GenAIToolCallInfo.ResultText: CEL cannot address
	// the interface{} semconv value. It is never written or read; the engine fills it on its
	// own copy of each event. See threatrules.SystemInstructionsText.
	SystemInstructionsText string             `json:"-" cel:"system_instructions_text"`
	Token                  *GenAITokenInfo    `json:"token,omitempty"`
	Tool                   *GenAIToolInfo     `json:"tool,omitempty"`
	Usage                  *GenAIUsageInfo    `json:"usage,omitempty"`
	Workflow               *GenAIWorkflowInfo `json:"workflow,omitempty"`
}

type DestinationInfo struct {
	Type   string `json:"type,omitempty"`
	Mode   string `json:"mode,omitempty"`
	Status string `json:"status,omitempty"`
}

// UserAgentInfo identifies the user agent (for browser-sourced events, the browser; for
// an agent an IDE ran, the IDE, such as "Cursor" or OrcaUserAgentName) that produced an event, in the
// OpenTelemetry and ECS `user_agent.*` shape. Name is what the agent claims to be, e.g.
// "Microsoft Edge", "Brave", or "Chromium", and Version is its version as reported (the
// browser extension sends the major version).
// It is metadata rather than content, so it survives metadata-only retention.
type UserAgentInfo struct {
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
}

// ChatInfo is where a chat-app turn was asked, for the browser extension's chat sites. SpaceID is
// the id of the Space (Perplexity's collection) the question was asked in, as the site names it in
// its request. It is an opaque id, not the Space's name or any content, so it survives
// metadata-only retention.
type ChatInfo struct {
	SpaceID string `json:"space_id,omitempty"`
}

// SkillInfo is the agent skill a tool call loads (SkillName): Claude Code's Skill tool, or a
// Pi-family `read skill://<name>`. Name is the skill's name as the runtime gives it. It is
// metadata rather than content, like a skill index's skill_name, so it survives metadata-only
// retention and a rule can allow or deny a skill by name (`e.skill.name`).
type SkillInfo struct {
	Name string `json:"name,omitempty"`
}

// VCSInfo is version-control context in the OpenTelemetry VCS semantic convention shape
// (vcs.ref.head.revision, vcs.ref.head.name, vcs.ref.head.type, vcs.repository.url.full).
// Attribution is Beacon's own and has no semconv equivalent: on a session.commit_linked event it
// records how the commit was matched to the session. Hook is Beacon's own too: on a
// git.hook_budget_exceeded event it records a git hook run that ran out of time. Everything here is
// metadata -- identifiers, names and counts, never file contents or commit messages -- so it
// survives metadata-only retention.
type VCSInfo struct {
	Ref         *VCSRefInfo         `json:"ref,omitempty"`
	Repository  *VCSRepositoryInfo  `json:"repository,omitempty"`
	Attribution *VCSAttributionInfo `json:"attribution,omitempty"`
	Hook        *VCSHookInfo        `json:"hook,omitempty"`
}

type VCSRefInfo struct {
	Head *VCSRefHeadInfo `json:"head,omitempty"`
}

type VCSRefHeadInfo struct {
	// Revision is the commit id.
	Revision string `json:"revision,omitempty"`
	// Name is the branch the commit was made on; empty on a detached HEAD.
	Name string `json:"name,omitempty"`
	// Type is "branch" when Name is set.
	Type string `json:"type,omitempty"`
}

type VCSRepositoryInfo struct {
	URL *VCSRepositoryURLInfo `json:"url,omitempty"`
}

type VCSRepositoryURLInfo struct {
	// Full is the remote's URL with any credentials removed.
	Full string `json:"full,omitempty"`
}

// VCSAttributionInfo records how a commit was matched to a session. Method names the rule
// (file_overlap: the session wrote files the commit changes); ChangedFiles is how many files the
// commit changes and MatchedFiles how many of those the session wrote.
type VCSAttributionInfo struct {
	Method       string `json:"method,omitempty"`
	ChangedFiles int    `json:"changed_files,omitempty"`
	MatchedFiles int    `json:"matched_files,omitempty"`
}

// VCSHookInfo is one run of a Beacon git hook that ran past its time budget. Name is the hook
// (post-commit, post-rewrite, pre-push) and Phase the step it was in when its time ran out.
// ElapsedMS is the whole run, PhaseElapsedMS the part of it spent in Phase, and GitSpawns how many
// git processes the run started. CutShort is true when running out of time left the hook's work
// undone (for post-commit, a commit left unlinked or a link event unrecorded); false means the
// work finished, late.
type VCSHookInfo struct {
	Name           string `json:"name,omitempty"`
	Phase          string `json:"phase,omitempty"`
	BudgetMS       int64  `json:"budget_ms,omitempty"`
	ElapsedMS      int64  `json:"elapsed_ms,omitempty"`
	PhaseElapsedMS int64  `json:"phase_elapsed_ms,omitempty"`
	GitSpawns      int64  `json:"git_spawns,omitempty"`
	CutShort       bool   `json:"cut_short,omitempty"`
}

type HealthInfo struct {
	Component string `json:"component,omitempty"`
	Status    string `json:"status,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

type ServerInfo struct {
	Address string `json:"address,omitempty"`
	Port    *int   `json:"port,omitempty"`
}

// ClientInfo is the client a request came from (OpenTelemetry's client.*): beacon-gateway records
// the address of a model call's caller, as the proxy in front of it determined it.
type ClientInfo struct {
	Address string `json:"address,omitempty"`
}

type Event struct {
	Timestamp string `json:"timestamp"`
	// Sequence orders events that share a timestamp, starting at 1; 0 means unsequenced. Ties are
	// routine: one metric export flushes a batch of datapoints that all carry the same collection
	// instant, one hook invocation can emit several events on a coarse clock, and one store record
	// maps to several events stamped with the record's own time.
	//
	// Each writer numbers its own events, so it orders one writer's stream, not the log as a whole:
	// the hook adapter counts emissions per hook process, the collector per export loop, and a
	// session sync numbers an event by its store record's position and its place in that record
	// (sessionsync.Sequence), so a re-read record numbers its events as before. Timestamp is the
	// cross-writer ordering key and Sequence is the tiebreaker beneath it -- see
	// threatrules.SortEvents, which is how correlation gets its ordered input.
	Sequence      uint64    `json:"sequence,omitempty"`
	Vendor        string    `json:"vendor"`
	Product       string    `json:"product"`
	SchemaVersion string    `json:"schema_version"`
	Event         EventInfo `json:"event"`
	// Action names the real action this event is a report of, shared by every capture path's
	// report of it; nil when no runtime identifier names one. See ActionInfo.
	Action        *ActionInfo            `json:"action,omitempty"`
	Severity      Severity               `json:"severity"`
	Endpoint      EndpointInfo           `json:"endpoint"`
	User          UserInfo               `json:"user,omitempty"`
	Harness       HarnessInfo            `json:"harness"`
	Origin        Origin                 `json:"origin,omitempty"`
	Error         *ErrorInfo             `json:"error,omitempty"`
	Run           *RunInfo               `json:"run,omitempty"`
	Session       *SessionInfo           `json:"session,omitempty"`
	Handoff       *HandoffInfo           `json:"handoff,omitempty"`
	Meeting       *MeetingInfo           `json:"meeting,omitempty"`
	Share         *ShareInfo             `json:"share,omitempty"`
	Trace         *TraceInfo             `json:"trace,omitempty"`
	JSONRPC       *JSONRPCInfo           `json:"jsonrpc,omitempty"`
	Network       *NetworkInfo           `json:"network,omitempty"`
	RPC           *RPCInfo               `json:"rpc,omitempty"`
	Server        *ServerInfo            `json:"server,omitempty"`
	Client        *ClientInfo            `json:"client,omitempty"`
	Tool          *ToolInfo              `json:"tool,omitempty"`
	File          *FileInfo              `json:"file,omitempty"`
	Command       *CommandInfo           `json:"command,omitempty"`
	MCP           *MCPInfo               `json:"mcp,omitempty"`
	Skill         *SkillInfo             `json:"skill,omitempty"`
	Approval      *ApprovalInfo          `json:"approval,omitempty"`
	Policy        *PolicyInfo            `json:"policy,omitempty"`
	Prompt        *PromptInfo            `json:"prompt,omitempty"`
	Turn          *TurnInfo              `json:"turn,omitempty"`
	SystemContext *SystemContextInfo     `json:"system_context,omitempty"`
	Content       *ContentInfo           `json:"content,omitempty"`
	Destination   *DestinationInfo       `json:"destination,omitempty"`
	Health        *HealthInfo            `json:"health,omitempty"`
	UserAgent     *UserAgentInfo         `json:"user_agent,omitempty"`
	Chat          *ChatInfo              `json:"chat,omitempty"`
	VCS           *VCSInfo               `json:"vcs,omitempty"`
	GenAI         *GenAIInfo             `json:"gen_ai,omitempty"`
	Model         string                 `json:"model,omitempty"`
	Repository    string                 `json:"repository,omitempty"`
	Branch        string                 `json:"branch,omitempty"`
	Message       string                 `json:"message,omitempty"`
	Raw           map[string]interface{} `json:"raw,omitempty"`
	Truncated     bool                   `json:"field_truncated,omitempty"`
	// written says the event was decoded from a line a writer already wrote (DecodeWrittenEvent),
	// kept in memory and never written: its texts are what that writer kept (Excerpter.Cut).
	written bool
}

type NewEventOptions struct {
	Action       string
	Category     string
	Severity     Severity
	Harness      HarnessInfo
	AgentVersion string
	Message      string
	Origin       Origin
	Run          *RunInfo
	// Fidelity is optional and defaults to empty rather than to FidelityObserved. A caller that
	// knows how it derived Action says so; one that has not been taught to think about it stays
	// silent instead of claiming the stronger of the two values by accident.
	Fidelity string
}

// NewEvent starts an agent-runtime event (KindAgentRuntime) at the current time, on this host, as
// the process's own user.
func NewEvent(opts NewEventOptions) Event {
	hostname, _ := os.Hostname()
	return NewEventAt(opts, hostname, ProcessUser(), time.Now())
}

// NewEventAt is NewEvent for a writer that knows the host, the user and the time itself: a gateway
// records the identity it resolved for the call (never its service account), at the time of the
// call, and looks its host up once rather than for every event.
//
// A Category left empty is the one the action table gives (InferEventCategory), so an event is
// filed the same way whether a reader meets it straight from a mapper or from the log;
// PrepareEventForWrite applies the same table to events built without this constructor. A caller
// passes a Category only for an action the table does not know.
func NewEventAt(opts NewEventOptions, hostname string, user UserInfo, at time.Time) Event {
	severity := opts.Severity
	if severity == "" {
		severity = SeverityInfo
	}
	category := opts.Category
	if category == "" {
		category = InferEventCategory(opts.Action)
	}
	return Event{
		Timestamp:     FormatTimestamp(at),
		Vendor:        Vendor,
		Product:       Product,
		SchemaVersion: SchemaVersion,
		Event: EventInfo{
			Kind:     KindAgentRuntime,
			Action:   opts.Action,
			Category: category,
			Fidelity: opts.Fidelity,
		},
		Severity: severity,
		Endpoint: EndpointInfo{
			Hostname:     hostname,
			OS:           runtime.GOOS,
			AgentVersion: opts.AgentVersion,
		},
		User:    user,
		Harness: opts.Harness,
		Origin:  opts.Origin,
		Run:     opts.Run,
		Message: opts.Message,
	}
}

func (e Event) Validate() error {
	if e.Vendor != Vendor {
		return errors.New("vendor must be beacon")
	}
	if e.Product != Product {
		return errors.New("product must be endpoint-agent")
	}
	if strings.TrimSpace(e.SchemaVersion) == "" {
		return errors.New("schema_version is required")
	}
	if strings.TrimSpace(e.Event.Kind) == "" || strings.TrimSpace(e.Event.Action) == "" {
		return errors.New("event.kind and event.action are required")
	}
	if e.Severity == "" {
		return errors.New("severity is required")
	}
	if e.Endpoint.OS == "" {
		return errors.New("endpoint.os is required")
	}
	if e.Harness.Name == "" {
		return errors.New("harness.name is required")
	}
	if e.Origin != "" {
		switch e.Origin {
		case OriginLocal, OriginCloud, OriginCI:
		default:
			return errors.New("origin must be local, cloud, or ci")
		}
	}
	if e.Event.Fidelity != "" && !ValidFidelity(e.Event.Fidelity) {
		return errors.New("event.fidelity must be observed or inferred")
	}
	if e.Harness.CollectionMethod != "" && !ValidCollectionMethod(e.Harness.CollectionMethod) {
		return errors.New("harness.collection_method must be " + collectionMethodsText())
	}
	if e.Content != nil && e.Content.Retention != "" {
		switch e.Content.Retention {
		case ContentRetentionMetadata, ContentRetentionRedacted, ContentRetentionFull:
		default:
			return errors.New("content.retention must be metadata, redacted, or full")
		}
	}
	if e.Action != nil && !e.Action.Valid() && !e.Action.ReplayMark() {
		return errors.New("action needs an id and a known kind, or a kind and replay_of")
	}
	return nil
}
