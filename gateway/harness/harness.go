// Package harness identifies the agent harness behind a model call and binds its tool calls to
// the neutral action they perform (read, shell, fetch, mcp), so analyzers see a file read as a
// file read whichever harness made it.
package harness

import (
	"encoding/json"
	"net/url"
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

// Call is a tool call bound to its neutral action.
type Call struct {
	Kind    Kind
	Name    string
	Command string // Shell
	Path    string // Read
	URL     string // Fetch
	Server  string // MCP
	Tool    string // MCP
}

// maxToolName bounds a tool name as a bound call carries it, and with it the MCP server and tool
// parsed from it. Providers allow 64 or 128 characters; a longer name is the client's choice, and
// was copied into the events of every call and result that named it, each re-encoded whole when
// its size was checked: one name of a megabyte answered by a thousand results cost gigabytes.
const maxToolName = 256

// Bind recovers the neutral action of a tool call from its name and JSON arguments, using the
// tool names and argument keys of Claude Code, Codex, omp and OpenCode. Bindings key on the tool
// name, not the harness, because the names do not collide.
func Bind(name, arguments string) Call {
	name = obs.TruncateString(name, maxToolName)
	c := Call{Name: name}
	switch {
	case strings.HasPrefix(name, "mcp__"):
		// Claude Code and Codex: mcp__<server>__<tool>.
		c.Kind = MCP
		c.Server, c.Tool, _ = strings.Cut(strings.TrimPrefix(name, "mcp__"), "__")
	case name == "Bash" || name == "bash" || name == "shell" || name == "local_shell" || name == "exec_command":
		c.Kind = Shell
		c.Command = command(name, parseArgs(arguments))
	case name == "Read" || name == "read" || name == "view_image":
		target := readTarget(name, parseArgs(arguments))
		if first, _, _ := strings.Cut(target, "\n"); isURL(first) {
			// omp's read takes a URL as well as a path and returns the page.
			c.Kind, c.URL = Fetch, target
		} else {
			c.Kind, c.Path = Read, target
		}
	case name == "WebFetch" || name == "webfetch" || name == "fetch" || name == "web_fetch":
		c.Kind = Fetch
		c.URL = firstString(parseArgs(arguments), "url")
	}
	return c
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

// command reads a shell call's command: a string, or Codex's argv list, from the key the named
// tool runs (exec_command's cmd, every other's command) and then the other. Bound in one fixed
// order for every tool, a call could carry the command it ran under one key and a decoy under the
// other, and only the decoy was recorded. A command under both keys that differs is recorded as
// both, one per line, so a rule sees the one that ran whichever it was.
func command(name string, args map[string]any) string {
	first, second := argText(args["command"]), argText(args["cmd"])
	if name == "exec_command" {
		first, second = second, first
	}
	return addLine(first, second)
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

// readTarget reads a read call's path from the key the named tool takes it under, then the others:
// Claude Code's Read file_path, OpenCode's read filePath and omp's read path. Paths under several
// keys that differ are all kept, one per line, as command keeps differing commands.
func readTarget(name string, args map[string]any) string {
	k1, k2, k3 := "path", "file_path", "filePath"
	switch name {
	case "Read":
		k1, k2, k3 = "file_path", "filePath", "path"
	case "read":
		k1, k2, k3 = "filePath", "path", "file_path"
	}
	str := func(k string) string { s, _ := args[k].(string); return s }
	return addLine(addLine(str(k1), str(k2)), str(k3))
}

// addLine appends v to lines as a line of its own, unless it is empty or already one of them. Only
// a call that names different values under two keys pays for the join.
func addLine(lines, v string) string {
	if v == "" {
		return lines
	}
	if lines == "" {
		return v
	}
	for line := range strings.SplitSeq(lines, "\n") {
		if line == v {
			return lines
		}
	}
	return lines + "\n" + v
}

func firstString(args map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := args[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

func isURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Host != "" && (u.Scheme == "http" || u.Scheme == "https")
}
