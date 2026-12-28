// Package mcpidentity says what the MCP server a tool call names runs: the public package its
// launch command fetches, or the address of a remote one, as controlset's server identities are
// written. A tool call carries only the name its user gave the server, so the answer is in the
// agent's own configuration, read here the way the agent reads it.
//
// It answers nothing rather than guess: for a script, a binary or a container, a server on this
// machine's own ports, one the configuration does not have (a connector, a flag at launch), and
// configuration it cannot read.
package mcpidentity

import (
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/controlset"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/launchpkg"
)

// Identity is what a server runs.
type Identity struct {
	// Public are its identities, which name something anyone can look up: npm:<name>, pypi:<name>
	// or its controlset.ServerAddress. A bridge to a remote server has both its package and the
	// address.
	Public []string
	// Private is its package when that may come from a registry or index other than the public one,
	// such as a company's mirror. The name may be private too: it must not leave this machine
	// unless whoever receives it has it already.
	Private string
}

// Env is where the configuration is and what the agent's launchers inherit.
type Env struct {
	Home    string
	Environ []string
	// ClaudeManagedDir and CodexSystemDir are where an administrator configures each agent for the
	// whole machine, and System is whether to read the system's own launcher configuration.
	ClaudeManagedDir string
	CodexSystemDir   string
	System           bool
}

// CurrentEnv is this process's. A hook runs as the agent's user, with the agent's environment.
func CurrentEnv() Env {
	home, _ := os.UserHomeDir()
	return Env{
		Home: home, Environ: os.Environ(), System: true,
		ClaudeManagedDir: hookcmd.ClaudeManagedSettingsDir(),
		CodexSystemDir:   filepath.Dir(hookcmd.CodexRequirementsPath()),
	}
}

// Of is what the server that harness reports by this name runs. roots are the folders the session
// is in, the first one its own; a harness whose configuration it does not know has none.
func Of(env Env, harness, server string, roots []string) Identity {
	if server == "" {
		return Identity{}
	}
	var def definition
	switch harness {
	case asymptoteobserve.HarnessClaudeCode:
		def = claudeServer(env, server, roots)
	case asymptoteobserve.HarnessCodexCLI:
		def = codexServer(env, server, roots)
	case asymptoteobserve.HarnessCursor:
		def = cursorServer(env, server, roots)
	}
	return def.identity(env, first(roots))
}

// OfURL is what a remote server at this address is, for a harness that reports the address with
// the call.
func OfURL(raw string) Identity {
	return definition{"url": raw}.identity(Env{}, "")
}

// ---------------------------------------------------------------------------
// One server's definition
// ---------------------------------------------------------------------------

// definition is a server as a configuration file has it: nil when it has none, and empty when it
// has several and nothing says which was called.
type definition map[string]any

// bridges are packages that connect a stdio client to the remote server in their arguments.
var bridges = []string{"npm:mcp-remote"}

// identity is what d runs when an agent starts it in dir, as agents start every server in the
// project, whose own registry configuration its launcher then reads.
func (d definition) identity(env Env, dir string) Identity {
	if len(d) == 0 {
		return Identity{}
	}
	vars := environ(env.Environ)
	if raw, _ := d["url"].(string); raw != "" {
		if address := controlset.ServerAddress(vars.expand(raw)); address != "" {
			return Identity{Public: []string{address}}
		}
		return Identity{}
	}
	launch := make(map[string]any, len(d))
	for key, value := range d {
		launch[key] = vars.expandAll(value)
	}
	p, ok := launchpkg.Resolve(launch, nil, launchpkg.LocalRegistries(launchpkg.RegistryEnv{
		Home: env.Home, WorkingDir: dir, Environ: env.Environ, System: env.System,
	}))
	if !ok {
		return Identity{}
	}
	var identity Identity
	if p.Private {
		identity.Private = p.Ref
	} else {
		identity.Public = []string{p.Ref}
	}
	if slices.Contains(bridges, p.Ref) {
		if address := bridgedAddress(launch, p.Ref); address != "" {
			identity.Public = append(identity.Public, address)
		}
	}
	return identity
}

// bridgedAddress is the address of the remote server a bridge connects to: the first one after the
// bridge's own word. One before it is an option of the launcher, such as its registry.
func bridgedAddress(launch map[string]any, bridge string) string {
	_, name, _ := strings.Cut(bridge, ":")
	_, args := launchpkg.Command(launch)
	for i, arg := range slices.Backward(args) {
		if word, _, _ := strings.Cut(arg, "@"); word != name {
			continue
		}
		for _, arg := range args[i+1:] {
			if address := controlset.ServerAddress(arg); address != "" {
				return address
			}
		}
		break
	}
	return ""
}

type environ []string

// reference is ${NAME} and ${NAME:-default} (Claude Code), and ${env:NAME} (Cursor).
var reference = regexp.MustCompile(`\$\{(?:env:)?([A-Za-z_][A-Za-z0-9_]*)(:-[^}]*)?\}`)

// expand puts the environment's values in for the references to them. One with neither a value nor
// a default stays as it is, as agents leave it.
func (e environ) expand(s string) string {
	if !strings.Contains(s, "${") {
		return s
	}
	return reference.ReplaceAllStringFunc(s, func(ref string) string {
		parts := reference.FindStringSubmatch(ref)
		for i := len(e) - 1; i >= 0; i-- {
			if value, ok := strings.CutPrefix(e[i], parts[1]+"="); ok {
				return value
			}
		}
		if parts[2] != "" {
			return parts[2][2:]
		}
		return ref
	})
}

func (e environ) expandAll(value any) any {
	switch v := value.(type) {
	case string:
		return e.expand(v)
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = e.expandAll(item)
		}
		return out
	}
	return value
}

// ---------------------------------------------------------------------------
// Where each agent keeps them
// ---------------------------------------------------------------------------

// servers are the servers one source defines, by name.
type servers map[string]any

// find is the server a call names, by its own name first, else the one agents write so.
func (s servers) find(server string) definition {
	if def, ok := s[server].(map[string]any); ok {
		return def
	}
	var found definition
	for name, value := range s {
		def, ok := value.(map[string]any)
		if !ok || controlset.ToolServerName(name) != controlset.ToolServerName(server) {
			continue
		}
		if found != nil {
			return definition{}
		}
		found = def
	}
	return found
}

// maxConfigBytes bounds a configuration file; Claude Code's own state file can be some megabytes.
const maxConfigBytes = 64 << 20

// read decodes a configuration file. exists is false only for one that is not there, or whose
// place is not known.
func read(path string, unmarshal func([]byte, any) error) (root map[string]any, exists bool) {
	if !filepath.IsAbs(path) {
		return nil, false
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, !errors.Is(err, fs.ErrNotExist)
	}
	if !info.Mode().IsRegular() || info.Size() > maxConfigBytes {
		return nil, true
	}
	data, err := os.ReadFile(path)
	if err != nil || unmarshal(data, &root) != nil {
		return nil, true
	}
	return root, true
}

func readJSON(path string) (map[string]any, bool) { return read(path, json.Unmarshal) }

func table(root map[string]any, keys ...string) map[string]any {
	for _, key := range keys {
		root, _ = root[key].(map[string]any)
	}
	return root
}

// upward are dir and the folders above it, nearest first.
func upward(dir string) []string {
	if !filepath.IsAbs(dir) {
		return nil
	}
	return launchpkg.ProjectDirs(dir)
}

// samePath tells whether a folder a configuration file names is dir. Windows gives a path's case no
// meaning, and Codex writes a project's in lower case there.
func samePath(written, dir string) bool {
	written = filepath.Clean(filepath.FromSlash(written))
	return written == dir || (runtime.GOOS == "windows" && strings.EqualFold(written, dir))
}

func first(roots []string) string {
	if len(roots) == 0 {
		return ""
	}
	return roots[0]
}

// claudeServer looks in the order Claude Code gives its sources: an administrator's
// managed-mcp.json, which leaves no other, or the servers managed settings provide (a drop-in over
// the main file, as `beacon mcp managed` writes one); the project's entry in the state file;
// .mcp.json, but for a server the user rejected; the state file; plugins.
//
// A policy delivered by an MDM profile or the Windows registry is not read. It can have Claude Code
// ignore the managed settings files, and this still answers from them.
func claudeServer(env Env, server string, roots []string) definition {
	if root, exists := readJSON(filepath.Join(env.ClaudeManagedDir, "managed-mcp.json")); exists {
		return servers(table(root, "mcpServers")).find(server)
	}
	provided := servers{}
	dropIns, _ := filepath.Glob(filepath.Join(env.ClaudeManagedDir, "managed-settings.d", "*.json"))
	managed := append([]string{filepath.Join(env.ClaudeManagedDir, "managed-settings.json")}, dropIns...)
	for _, path := range managed {
		settings, _ := readJSON(path)
		maps.Copy(provided, table(settings, "managedMcpServers"))
	}
	if def := provided.find(server); def != nil {
		return def
	}

	state, _ := readJSON(asymptoteobserve.ClaudeStateFile(env.Home))
	dirs := upward(first(roots))
	projects := table(state, "projects")
	for _, dir := range dirs {
		for path := range projects {
			if !samePath(path, dir) {
				continue
			}
			if def := servers(table(projects, path, "mcpServers")).find(server); def != nil {
				return def
			}
		}
	}
	for _, dir := range dirs {
		root, _ := readJSON(filepath.Join(dir, ".mcp.json"))
		def := servers(table(root, "mcpServers")).find(server)
		if def == nil {
			continue
		}
		if claudeRejects(env, server, managed, dirs) {
			break
		}
		return def
	}
	if def := servers(table(state, "mcpServers")).find(server); def != nil {
		return def
	}
	return claudePluginServer(env, server)
}

// claudeRejects tells whether a settings file rejects the .mcp.json server of this name, which Claude
// Code then never connects. A rejection counts from any of them: an administrator's, the user's or
// the project's.
func claudeRejects(env Env, server string, managed, dirs []string) bool {
	files := append(slices.Clone(managed), filepath.Join(asymptoteobserve.ClaudeConfigDir(env.Home), "settings.json"))
	for _, dir := range dirs {
		files = append(files, filepath.Join(dir, ".claude", "settings.json"), filepath.Join(dir, ".claude", "settings.local.json"))
	}
	return slices.ContainsFunc(files, func(path string) bool {
		settings, _ := readJSON(path)
		rejected, _ := settings["disabledMcpjsonServers"].([]any)
		return slices.ContainsFunc(rejected, func(name any) bool {
			s, _ := name.(string)
			return s != "" && controlset.ToolServerName(s) == controlset.ToolServerName(server)
		})
	})
}

// claudePluginServer is a server an installed plugin brings, which Claude Code names
// plugin_<plugin>_<server>. Installs that define it differently leave no way to tell which was
// called.
func claudePluginServer(env Env, server string) definition {
	if !strings.HasPrefix(server, "plugin_") {
		return nil
	}
	record, _ := readJSON(filepath.Join(asymptoteobserve.ClaudeConfigDir(env.Home), "plugins", "installed_plugins.json"))
	var found definition
	for id, value := range table(record, "plugins") {
		installs, ok := value.([]any)
		if !ok {
			installs = []any{value}
		}
		for _, install := range installs {
			entry, _ := install.(map[string]any)
			dir, _ := entry["installPath"].(string)
			if !filepath.IsAbs(dir) {
				continue
			}
			name, _, _ := strings.Cut(id, "@")
			manifest, _ := readJSON(filepath.Join(dir, ".claude-plugin", "plugin.json"))
			if own, _ := manifest["name"].(string); own != "" {
				name = own
			}
			for key, value := range claudePluginServers(dir, manifest) {
				def, ok := value.(map[string]any)
				if !ok || controlset.ToolServerName("plugin_"+name+"_"+key) != server {
					continue
				}
				if found != nil && !sameServer(found, def) {
					return definition{}
				}
				found = def
			}
		}
	}
	return found
}

// claudePluginServers are a plugin's servers: its .mcp.json, and those its manifest has inline or
// in files of its own.
func claudePluginServers(dir string, manifest map[string]any) servers {
	out := servers{}
	add := func(root map[string]any) {
		if wrapped, ok := root["mcpServers"].(map[string]any); ok {
			root = wrapped
		}
		for name, def := range root {
			out[name] = def
		}
	}
	root, _ := readJSON(filepath.Join(dir, ".mcp.json"))
	add(root)
	declared, ok := manifest["mcpServers"].([]any)
	if !ok {
		declared = []any{manifest["mcpServers"]}
	}
	for _, item := range declared {
		switch v := item.(type) {
		case map[string]any:
			add(v)
		case string:
			if filepath.IsLocal(v) {
				root, _ := readJSON(filepath.Join(dir, v))
				add(root)
			}
		}
	}
	return out
}

func sameServer(a, b definition) bool {
	x, errX := json.Marshal([]any{a["command"], a["args"], a["url"]})
	y, errY := json.Marshal([]any{b["command"], b["args"], b["url"]})
	return errX == nil && errY == nil && string(x) == string(y)
}

// codexServer merges the server's tables as Codex merges its layers: the machine's config.toml, the
// user's, then that of each folder from the outermost in, when the user trusts the project.
func codexServer(env Env, server string, roots []string) definition {
	home := codexHome(env)
	system, _ := read(filepath.Join(env.CodexSystemDir, "config.toml"), toml.Unmarshal)
	user, _ := read(filepath.Join(home, "config.toml"), toml.Unmarshal)
	layers := []map[string]any{system, user}
	dirs := upward(first(roots))
	if codexTrusts(table(user, "projects"), dirs) {
		for _, dir := range slices.Backward(dirs) {
			if layer := filepath.Join(dir, ".codex"); layer != home {
				root, _ := read(filepath.Join(layer, "config.toml"), toml.Unmarshal)
				layers = append(layers, root)
			}
		}
	}
	var merged definition
	for _, layer := range layers {
		def := servers(table(layer, "mcp_servers")).find(server)
		switch {
		case def == nil:
		case len(def) == 0:
			return definition{}
		case merged == nil:
			merged = def
		default:
			merge(merged, def)
		}
	}
	return merged
}

// codexHome is Codex's own directory: CODEX_HOME, which may be relative to where the agent runs, or
// ~/.codex. The CLI's codexsession.HomeDir is the same rule for stores it reads as another user.
func codexHome(env Env) string {
	if home := os.Getenv("CODEX_HOME"); home != "" {
		if abs, err := filepath.Abs(home); err == nil {
			return abs
		}
	}
	return filepath.Join(env.Home, ".codex")
}

func codexTrusts(projects map[string]any, dirs []string) bool {
	for path := range projects {
		if level, _ := table(projects, path)["trust_level"].(string); level != "trusted" {
			continue
		}
		if slices.ContainsFunc(dirs, func(dir string) bool { return samePath(path, dir) }) {
			return true
		}
	}
	return false
}

func merge(into, from map[string]any) {
	for key, value := range from {
		if nested, ok := value.(map[string]any); ok {
			if existing, ok := into[key].(map[string]any); ok {
				merge(existing, nested)
				continue
			}
		}
		into[key] = value
	}
}

// cursorServer looks in each workspace folder's .cursor/mcp.json before the user's, as Cursor does.
// Folders that define it differently leave no way to tell which was called.
func cursorServer(env Env, server string, roots []string) definition {
	var found definition
	for _, dir := range roots {
		def := servers(CursorServers(dir)).find(server)
		if found != nil && def != nil && !sameServer(found, def) {
			return definition{}
		}
		if def != nil {
			found = def
		}
	}
	if found != nil {
		return found
	}
	return servers(CursorServers(env.Home)).find(server)
}

// CursorServers are the servers, by name, that Cursor reads from dir: a workspace folder or the
// user's home.
func CursorServers(dir string) map[string]any {
	root, _ := readJSON(filepath.Join(dir, ".cursor", "mcp.json"))
	return table(root, "mcpServers")
}
