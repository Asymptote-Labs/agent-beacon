// Package harness identifies the agent harness behind a model call and binds its tool calls to
// the neutral action they perform (read, shell, fetch, mcp), so analyzers see a file read as a
// file read whichever harness made it.
package harness

import (
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"

	obs "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// Harness is the client that made a call.
type Harness struct {
	// Name is the canonical harness name (asymptoteobserve.NormalizeHarnessName) of the user
	// agent's product; obs.HarnessUnknown without a user agent.
	Name    string
	Version string
}

// Identify names the harness from a user agent's leading product token
// ("claude-cli/2.1.306 (external, cli)" → claude_code 2.1.306). The product is everything before
// the version's "/", spaces included, since Codex sends its originator there ("Codex
// Desktop/0.164.0"); a user agent with no version is its first word. The name ends in
// asymptoteobserve.NormalizeHarnessName, so a gateway's events name a harness as every other
// collection path does, and a Codex originator names its surface as asymptoteobserve.CodexSurface
// does on the OTLP path.
func Identify(userAgent string) Harness {
	userAgent = strings.TrimSpace(userAgent)
	product, version, found := strings.Cut(userAgent, "/")
	if found {
		version, _, _ = strings.Cut(version, " ")
	} else {
		product, _, _ = strings.Cut(userAgent, " ")
	}
	product = strings.TrimSpace(product)
	if product == "" {
		return Harness{Name: obs.HarnessUnknown}
	}
	name := obs.NormalizeHarnessName(product)
	if obs.HarnessFamily(name) == obs.HarnessCodexCLI {
		name = obs.CodexSurface(product)
	}
	return Harness{Name: name, Version: version}
}

// Kind is the neutral action a tool call performs.
type Kind uint8

// Kinds.
const (
	// Other is a tool the bindings do not know.
	Other Kind = iota
	// Shell runs a command.
	Shell
	// Read reads a file.
	Read
	// Fetch fetches a URL.
	Fetch
	// MCP calls an MCP server's tool.
	MCP
)

// Call represents one neutral action and target from a tool call. A tool call produces one
// Call per bound target.
type Call struct {
	Kind    Kind
	Name    string
	Command string // Shell
	Path    string // Read
	URL     string // Fetch
	Server  string // MCP
	Tool    string // MCP
	// Argument locates an additional target within the call's arguments, for example "cmd" or
	// "include[2]". The primary target leaves this empty. It is recorded in tool.argument so each
	// target has a distinct event.id.
	Argument string
	// TargetsTruncated marks the primary call when the read_many_files cap omits a target.
	TargetsTruncated bool
}

// maxToolName bounds a tool name as a bound call carries it, and with it the MCP server and tool
// parsed from it. Providers allow 64 or 128 characters; a longer name is the client's choice, and
// was copied into the events of every call and result that named it, each re-encoded whole when
// its size was checked: one name of a megabyte answered by a thousand results cost gigabytes.
const maxToolName = 256

// Bind binds a tool call when the client harness is unknown.
func Bind(name, arguments string) (call Call, others []Call) {
	return Harness{}.Bind(name, arguments)
}

// Bind recovers the neutral action of a tool call from its name and JSON arguments, using the
// schemas of Claude Code, Codex, omp, OpenCode, Gemini CLI, and VS Code Copilot Chat. The shared
// read_file binding accepts the path keys used by both Gemini CLI and VS Code Copilot Chat.
//
// call carries the first target in the binding's argument order. others holds a Call for each
// additional distinct target, up to maxReadManyExtraTargets for read_many_files. Keeping targets
// separate lets rules match one path or command at a time.
func (h Harness) Bind(name, arguments string) (call Call, others []Call) {
	name = obs.TruncateString(name, maxToolName)
	c := Call{Name: name}
	switch {
	case mcpCall(h.Name, name, &c):
		// mcp__<server>__<tool> (Claude Code, Codex and the runtimes that copied them), Gemini CLI's
		// and VS Code Copilot Chat's mcp_<server>_<tool>, or a name in the MCP namespace no split
		// reads the server out of (Oh My Pi's minted spelling): asymptoteobserve.MCPToolCall.
	case obs.IsShellCommandTool(name):
		args := parseArgs(arguments)
		keys := obs.ToolCommandLineKeys
		if name == "exec_command" {
			keys = execCommandKeys
		}
		call, others = bindEach(c, args, argText, shellTarget, keys...)
		if call.Command == "" {
			// A shell whose command line is under a name of its own (DeepSeek Harness's
			// terminal_send).
			call = shellTarget(c, obs.ToolCommandLine(name, args))
		}
		return call, others
	case name == "Read" || name == "read" || name == "view_image":
		k1, k2, k3 := "path", "file_path", "filePath"
		switch name {
		case "Read":
			k1, k2, k3 = "file_path", "filePath", "path"
		case "read":
			k1, k2, k3 = "filePath", "path", "file_path"
		}
		return bindEach(c, parseArgs(arguments), argString, readTarget, k1, k2, k3)
	case name == "read_file":
		return bindEach(c, parseArgs(arguments), argString, fileTarget, "file_path", "filePath", "absolute_path", "path")
	case name == "read_many_files":
		return bindReadMany(c, parseArgs(arguments))
	case name == "WebFetch" || name == "webfetch" || name == "fetch" || name == "web_fetch":
		c.Kind = Fetch
		c.URL = argString(parseArgs(arguments)["url"])
	}
	return c, nil
}

// mcpCall binds c to the MCP call its name states (asymptoteobserve.MCPToolCall), and reports
// whether the name is one.
func mcpCall(harness, name string, c *Call) bool {
	_, mcp, ok := obs.MCPToolCall(harness, name)
	if ok {
		c.Kind = MCP
		if mcp != nil {
			c.Server, c.Tool = mcp.Server, mcp.Tool
		}
	}
	return ok
}

// execCommandKeys are asymptoteobserve.ToolCommandLineKeys with cmd first: Codex's exec_command
// runs its cmd, so a command beside it is another target rather than the call's own.
var execCommandKeys = append([]string{"cmd"}, slices.DeleteFunc(slices.Clone(obs.ToolCommandLineKeys), func(k string) bool { return k == "cmd" })...)

// parseArgs decodes a call's JSON arguments, nil when they are not an object. Only the kinds that
// read an argument decode them: a tool definition binds with none, and an MCP or unknown call's
// arguments are never read.
func parseArgs(arguments string) map[string]any {
	if arguments == "" {
		return nil
	}
	var args map[string]any
	_ = json.Unmarshal([]byte(arguments), &args)
	return args
}

// bindEach binds c to the value under each of keys in args, read by text and bound by target, in
// the order of keys: the first value that is set is the call's, and every later one that is not
// identical to one before it is another call, bound with the key it was read from (Argument). A
// call with no value under any key is c bound to "".
//
// Values are compared exactly. Two that differ only in case or in surrounding space are two
// targets: a path in another case is another file on a case-sensitive filesystem, a path with a
// trailing space another file, and a rule reads the value as written (a path pattern anchored at
// its end misses "id_rsa "), so keeping either one alone could leave the one the harness runs
// unjudged. The call-keyed event.id folds case and trims space, so it cannot tell such targets
// apart by the value; the argument key is what keeps their ids apart (as it does for values that
// a size limit cuts to one prefix), and the call's own target carries none, so its id stays the
// one every capture path derives for the call.
func bindEach(c Call, args map[string]any, text func(any) string, target func(Call, string) Call, keys ...string) (Call, []Call) {
	var buf [4]string
	seen := buf[:0]
	var others []Call
	for _, k := range keys {
		v := text(args[k])
		if v == "" || slices.Contains(seen, v) {
			continue
		}
		if seen = append(seen, v); len(seen) > 1 {
			other := target(c, v)
			other.Argument = k
			others = append(others, other)
		}
	}
	first := ""
	if len(seen) > 0 {
		first = seen[0]
	}
	return target(c, first), others
}

// Each additional target produces an event, so bound the number of events per call.
const maxReadManyExtraTargets = 64

func bindReadMany(c Call, args map[string]any) (Call, []Call) {
	c.Kind = Read
	seen := make(map[string]bool)
	var others []Call
	// Older Gemini CLI versions accepted paths plus an optional include list.
	for _, key := range []string{"paths", "include"} {
		values, _ := args[key].([]any)
		for i, value := range values {
			path := argString(value)
			if path == "" || seen[path] {
				continue
			}
			if len(others) == maxReadManyExtraTargets {
				c.TargetsTruncated = true
				return c, others
			}
			seen[path] = true
			if c.Path == "" {
				c.Path = path
				continue
			}
			other := fileTarget(c, path)
			other.Argument = key + "[" + strconv.Itoa(i) + "]"
			others = append(others, other)
		}
	}
	return c, others
}

func shellTarget(c Call, command string) Call {
	c.Kind, c.Command = Shell, command
	return c
}

// readTarget binds a read to its target: a path, or a URL, which omp's read takes as well and
// answers with the page.
func readTarget(c Call, target string) Call {
	if isURL(target) {
		c.Kind, c.URL = Fetch, target
		return c
	}
	return fileTarget(c, target)
}

func fileTarget(c Call, path string) Call {
	c.Kind, c.Path = Read, path
	return c
}

func argString(v any) string {
	s, _ := v.(string)
	return s
}

// argText is a command argument as text: a string, or an argv list joined by spaces.
func argText(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case []any:
		parts := make([]string, 0, len(v))
		for _, a := range v {
			if s, ok := a.(string); ok {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, " ")
	}
	return ""
}

func isURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Host != "" && (u.Scheme == "http" || u.Scheme == "https")
}
