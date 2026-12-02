// Package harness identifies the agent harness behind a model call and binds its tool calls to
// the neutral action they perform (read, shell, fetch, mcp), so analyzers see a file read as a
// file read whichever harness made it.
package harness

import (
	"encoding/json"
	"net/url"
	"slices"
	"strings"

	obs "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// Harness is the client that made a call.
type Harness struct {
	// Name is the canonical harness name (asymptoteobserve.NormalizeHarnessName) of the user
	// agent's product; "unknown" without a user agent.
	Name    string
	Version string
}

// products maps user-agent product tokens that do not name their harness to the name they mean.
var products = map[string]string{
	"claude-cli":   "claude_code",
	"codex_cli_rs": "codex_cli",
	"codex_exec":   "codex_cli",
	"codex-tui":    "codex_cli",
	"geminicli":    "gemini_cli",
	// VS Code's Copilot Chat extension; the bare word "copilot" would normalize to the CLI.
	"githubcopilotchat": "vscode_copilot",
}

// Identify names the harness from a user agent's leading product token
// ("claude-cli/2.1.306 (external, cli)" → claude_code 2.1.306). The name ends in
// asymptoteobserve.NormalizeHarnessName, so a gateway's events name a harness as every other
// collection path does.
func Identify(userAgent string) Harness {
	token, _, _ := strings.Cut(strings.TrimSpace(userAgent), " ")
	product, version, _ := strings.Cut(token, "/")
	product = strings.ToLower(product)
	if product == "" {
		return Harness{Name: "unknown"}
	}
	if name, ok := products[product]; ok {
		product = name
	}
	return Harness{Name: obs.NormalizeHarnessName(product), Version: version}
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

// Call is a tool call bound to its neutral action, and to one target of it: every field holds one
// value, as a rule reads it (a path pattern anchored at the end of file.path, a command parsed
// from command.command). A call whose arguments name several targets binds to a Call for each.
type Call struct {
	Kind    Kind
	Name    string
	Command string // Shell
	Path    string // Read
	URL     string // Fetch
	Server  string // MCP
	Tool    string // MCP
	// Argument is the argument key a target other than the one the tool acts on was read from
	// (one of the others Bind returns), "" on the call itself. It is recorded in tool.argument,
	// which keeps the event's call-keyed event.id apart from those of the call's other targets.
	Argument string
}

// maxToolName bounds a tool name as a bound call carries it, and with it the MCP server and tool
// parsed from it. Providers allow 64 or 128 characters; a longer name is the client's choice, and
// was copied into the events of every call and result that named it, each re-encoded whole when
// its size was checked: one name of a megabyte answered by a thousand results cost gigabytes.
const maxToolName = 256

// Bind recovers the neutral action of a tool call from its name and JSON arguments, using the
// tool names and argument keys of Claude Code, Codex, omp and OpenCode. Bindings key on the tool
// name, not the harness, because the names do not collide.
//
// call is the call as its tool runs it: bound from the key the named tool takes its target under
// (exec_command's cmd and every other shell's command; Read's file_path, OpenCode's read
// filePath, omp's read path). others holds a Call for each different target the arguments name
// under another of those keys, nil when there is none. The harness may run any of them, so each
// is recorded, and recorded alone: joined into one value, one per line, as they once were, a
// credential path followed by a decoy matched no path rule (their patterns end at the end of the
// value), and a command beside another was judged as one script.
func Bind(name, arguments string) (call Call, others []Call) {
	name = obs.TruncateString(name, maxToolName)
	c := Call{Name: name}
	switch {
	case strings.HasPrefix(name, "mcp__"):
		// Claude Code and Codex: mcp__<server>__<tool>.
		c.Kind = MCP
		c.Server, c.Tool, _ = strings.Cut(strings.TrimPrefix(name, "mcp__"), "__")
	case name == "Bash" || name == "bash" || name == "shell" || name == "local_shell" || name == "exec_command":
		k1, k2 := "command", "cmd"
		if name == "exec_command" {
			k1, k2 = k2, k1
		}
		return bindEach(c, parseArgs(arguments), argText, shellTarget, k1, k2)
	case name == "Read" || name == "read" || name == "view_image":
		k1, k2, k3 := "path", "file_path", "filePath"
		switch name {
		case "Read":
			k1, k2, k3 = "file_path", "filePath", "path"
		case "read":
			k1, k2, k3 = "filePath", "path", "file_path"
		}
		return bindEach(c, parseArgs(arguments), argString, readTarget, k1, k2, k3)
	case name == "WebFetch" || name == "webfetch" || name == "fetch" || name == "web_fetch":
		c.Kind = Fetch
		c.URL = argString(parseArgs(arguments)["url"])
	}
	return c, nil
}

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

func shellTarget(c Call, command string) Call {
	c.Kind, c.Command = Shell, command
	return c
}

// readTarget binds a read to its target: a path, or a URL, which omp's read takes as well and
// answers with the page.
func readTarget(c Call, target string) Call {
	if isURL(target) {
		c.Kind, c.URL = Fetch, target
	} else {
		c.Kind, c.Path = Read, target
	}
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
