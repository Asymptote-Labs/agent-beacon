package inventory

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"
	"gopkg.in/yaml.v3"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/claudesession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/clinesession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/codexsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/harness"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/hermessession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionfs"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/jsonmap"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/launchpkg"
)

const (
	formatJSON         = "json"
	formatTOML         = "toml"
	formatYAML         = "yaml"
	formatMetadataOnly = "metadata_only"

	KindNativeConfig  = "native_config"
	KindHookConfig    = "hook_config"
	KindPlugin        = "plugin"
	KindProfile       = "profile"
	KindManagedConfig = "managed_config"

	TransportStdio     = "stdio"
	TransportHTTP      = "http"
	TransportSSE       = "sse"
	TransportWebSocket = "websocket"
	TransportUnknown   = "unknown"

	ScopeUser      = "user"
	ScopeProject   = "project"
	ScopeManaged   = "managed"
	ScopeWorkspace = "workspace"
	ScopeSystem    = "system"
	ScopeUnknown   = "unknown"

	StatusOK          = "ok"
	StatusPartial     = "partial"
	StatusParseFailed = "parse_failed"
	StatusNotFound    = "not_found"
	StatusUnreadable  = "unreadable"
	StatusUnsupported = "unsupported"

	RedactionFull = "full"
)

type Options struct {
	HomeDir    string
	WorkingDir string
	// SkipProjectScope leaves project-scoped config out of the scan and never falls back to the
	// process working directory. The scheduled heartbeat sets it: a job under launchd or systemd
	// has no meaningful cwd (it is `/`), so project scope belongs to `beacon endpoint inventory`.
	SkipProjectScope bool
	Runtimes         []string
	Now              func() time.Time
	// IncludeContents opts into capturing redacted, size-limited raw bodies of
	// config, hook, and skill files plus full (redacted) MCP server definitions.
	// When false (the default) inventory stays metadata- and hash-only.
	IncludeContents bool
	// MCPOnly skips skill inventory and package resolution for config/usage joins.
	MCPOnly bool
	// MaxContentBytes caps retained content per file. Zero uses DefaultMaxContentBytes.
	MaxContentBytes int
	// LauncherEnv is where MCP servers' launchers look for registry and index settings beyond
	// the scanned home's own config files: the environment and working directory they inherit,
	// and whether the system's files count. Nil reads the home's and the system's files only,
	// which is all a scheduled job, whose environment is not the user's shell, can know. Every
	// inventory snapshot is scanned that way, so a server's package_registry does not depend on
	// which command took the snapshot. Its Home is always the scanned home.
	LauncherEnv *launchpkg.RegistryEnv
	// ResolvePackages answers which package each server runs. The answer reads the launcher
	// config the user chose (an npmrc's userconfig, a project, a server's PATH), so it must be
	// read with that user's rights, never root's: the system job, which scans as root, passes one
	// that runs as the console user. Nil resolves in this process, which a confined scan never
	// does: there every package is held back as private.
	ResolvePackages func(launchpkg.RegistryEnv, []launchpkg.Query) ([]launchpkg.Answer, error)
}

// PackageRegistry values: where a server's launcher fetches the package it runs.
const (
	PackageRegistryPublic  = "public"
	PackageRegistryPrivate = "private"
)

type Result struct {
	GeneratedAt string      `json:"generated_at"`
	Configs     []Config    `json:"configs"`
	MCPServers  []MCPServer `json:"mcp_servers"`
	Skills      []Skill     `json:"skills"`
	UserScope   UserScope   `json:"user_scope"`
}

type UserScope struct {
	Mode        string `json:"mode"`
	HomePath    string `json:"home_path,omitempty"`
	HomeHash    string `json:"home_hash,omitempty"`
	WorkingDir  string `json:"working_dir,omitempty"`
	WorkDirHash string `json:"working_dir_hash,omitempty"`
}

type Config struct {
	Runtime      string `json:"runtime"`
	Path         string `json:"path,omitempty"`
	PathHash     string `json:"path_hash,omitempty"`
	Scope        string `json:"scope"`
	ConfigKind   string `json:"config_kind"`
	ParserMode   string `json:"parser_mode"`
	Exists       bool   `json:"exists"`
	Readable     bool   `json:"readable"`
	Reason       string `json:"reason,omitempty"`
	ParserStatus string `json:"parser_status"`
	FileSHA256   string `json:"file_sha256,omitempty"`
	ModifiedAt   string `json:"modified_at,omitempty"`
	// Volatile is true for a runtime state file whose raw content changes on every session, so
	// the snapshot digest ignores its file hash and mtime; parsed MCP servers still count.
	Volatile       bool             `json:"volatile,omitempty"`
	MCPServerCount int              `json:"mcp_server_count"`
	BeaconManaged  bool             `json:"beacon_managed"`
	Redaction      string           `json:"redaction"`
	Content        *CapturedContent `json:"content,omitempty"`
}

type MCPServer struct {
	Runtime        string `json:"runtime"`
	ServerName     string `json:"server_name,omitempty"`
	ServerNameHash string `json:"server_name_hash,omitempty"`
	SourcePath     string `json:"source_path,omitempty"`
	SourcePathHash string `json:"source_path_hash,omitempty"`
	SourceScope    string `json:"source_scope"`
	// SourceKeys holds local config entry paths using JSON Pointer escaping (also for TOML/YAML).
	// Keep these out of inventory snapshots: nested entry keys can include project paths.
	SourceKeys      []string               `json:"-"`
	Transport       string                 `json:"transport"`
	CommandPresent  bool                   `json:"command_present"`
	CommandName     string                 `json:"command_name,omitempty"`
	CommandNameHash string                 `json:"command_name_hash,omitempty"`
	ArgsCount       int                    `json:"args_count,omitempty"`
	URLPresent      bool                   `json:"url_present"`
	EnvKeys         []string               `json:"env_keys,omitempty"`
	EnvKeyCount     int                    `json:"env_key_count,omitempty"`
	DefinitionHash  string                 `json:"definition_hash"`
	ParserStatus    string                 `json:"parser_status"`
	Redaction       string                 `json:"redaction"`
	Definition      map[string]interface{} `json:"definition,omitempty"`
	// Package is the npm or PyPI package the server's launch command runs from the public
	// registry, as Beacon Intel looks it up (npm:<name> or pypi:<name>, no version), and
	// PackageRegistry is "public". When the command, its env or the launcher config the scan
	// read points that ecosystem at another registry or index, PackageRegistry is "private" and
	// Package is left out, since the name may be private too. Both are empty for anything else
	// (a binary, a script, a remote URL).
	Package         string `json:"package,omitempty"`
	PackageRegistry string `json:"package_registry,omitempty"`
	// PrivatePackage names the package when PackageRegistry is "private". In memory only, for
	// Beacon Intel's check by name, which the caller must opt into; never serialized.
	PrivatePackage string `json:"-"`
	// Launch is the redacted definition, kept whether or not contents are captured, so a reader
	// such as Beacon Intel can tell which program a server runs without the record carrying its
	// arguments. In memory only; never serialized.
	Launch map[string]interface{} `json:"-"`
	// projectDirs are the directories of the projects whose entry in a runtime's own config
	// declares the server (Claude Code's ~/.claude.json projects.<path>.mcpServers), which the
	// runtime starts it in, so its launcher reads the config it finds there.
	projectDirs []string
}

type candidate struct {
	runtime string
	path    string
	scope   string
	format  string
	kind    string
	// volatile marks a runtime state file the runtime itself rewrites constantly (session
	// bookkeeping, timestamps, project lists). Its raw content hash is reported but left out of
	// the snapshot digest; the MCP servers parsed from it carry their own definition hashes.
	volatile bool
}

func Scan(opts Options) Result {
	redaction := RedactionFull
	home := opts.HomeDir
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	wd := opts.WorkingDir
	if wd == "" && !opts.SkipProjectScope {
		wd, _ = os.Getwd()
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	result := Result{
		GeneratedAt: now().UTC().Format(time.RFC3339),
		UserScope: UserScope{
			Mode:        "current_user",
			HomePath:    valueForPath(home, redaction),
			HomeHash:    hashString(home),
			WorkingDir:  valueForPath(wd, redaction),
			WorkDirHash: hashString(wd),
		},
	}
	co := contentOptions{include: opts.IncludeContents, maxBytes: opts.MaxContentBytes}
	for _, item := range filterCandidates(withoutProjectScope(candidates(home, wd), wd), opts.Runtimes) {
		config, servers := inspectCandidate(item, redaction, co)
		if item.scope == ScopeProject {
			// The runtime starts a server its project's config declares in that project, so the
			// launcher reads the project's own registry config.
			for i := range servers {
				if len(servers[i].projectDirs) == 0 {
					servers[i].projectDirs = []string{wd}
				}
			}
		}
		result.Configs = append(result.Configs, config)
		result.MCPServers = append(result.MCPServers, servers...)
	}
	if !opts.MCPOnly {
		resolvePackages(result.MCPServers, home, opts)
		result.Skills = scanSkills(home, wd, redaction, opts.Runtimes, co)
	}
	return result
}

// resolvePackages names the npm or PyPI package each server runs and where its launcher fetches
// it from, with the home Scan resolved. A resolver that fails holds every package back as private:
// a name Beacon could not check may be a private one.
func resolvePackages(servers []MCPServer, home string, opts Options) {
	if len(servers) == 0 {
		return
	}
	env := launchpkg.RegistryEnv{System: true}
	if opts.LauncherEnv != nil {
		env = *opts.LauncherEnv
	}
	env.Home = home
	queries := make([]launchpkg.Query, len(servers))
	for i, s := range servers {
		queries[i] = launchpkg.Query{Launch: s.Launch, ProjectDirs: s.projectDirs}
	}
	resolve := opts.ResolvePackages
	if resolve == nil && !sessionfs.Confined(home) {
		resolve = func(env launchpkg.RegistryEnv, queries []launchpkg.Query) ([]launchpkg.Answer, error) {
			return launchpkg.ResolveAll(env, queries), nil
		}
	}
	var answers []launchpkg.Answer
	if resolve != nil {
		if got, err := resolve(env, queries); err == nil && len(got) == len(queries) {
			answers = got
		}
	}
	for i := range servers {
		if answers != nil {
			if answers[i].OK {
				servers[i].RecordPackage(answers[i].Package)
			}
			continue
		}
		if p, ok := launchpkg.FromCommand(launchpkg.Command(servers[i].Launch)); ok {
			p.Private = true
			servers[i].RecordPackage(p)
		}
	}
}

// RecordPackage records the package a server runs. A package from a private registry or index
// keeps its name in memory only (PrivatePackage): the name may be private too.
func (s *MCPServer) RecordPackage(p launchpkg.Package) {
	if p.Private {
		s.Package, s.PackageRegistry, s.PrivatePackage = "", PackageRegistryPrivate, p.Ref
		return
	}
	s.Package, s.PackageRegistry, s.PrivatePackage = p.Ref, PackageRegistryPublic, ""
}

// withoutProjectScope drops project-scoped candidates when there is no working directory to
// scope them to; otherwise they would resolve relative to the process cwd.
func withoutProjectScope(items []candidate, wd string) []candidate {
	if wd != "" {
		return items
	}
	out := items[:0]
	for _, item := range items {
		if item.scope != ScopeProject {
			out = append(out, item)
		}
	}
	return out
}

func filterCandidates(items []candidate, runtimes []string) []candidate {
	allowed := RuntimeSet(runtimes)
	if len(allowed) == 0 {
		return items
	}
	out := make([]candidate, 0, len(items))
	for _, item := range items {
		if allowed[item.runtime] {
			out = append(out, item)
		}
	}
	return out
}

// RuntimeSet is a configured runtime filter as canonical names, nil for no filter, so a filter
// written with any spelling of a runtime (vscode, claude) selects the rows inventory names
// canonically.
func RuntimeSet(runtimes []string) map[string]bool {
	if len(runtimes) == 0 {
		return nil
	}
	out := map[string]bool{}
	for _, runtime := range runtimes {
		if runtime = asymptoteobserve.NormalizeHarnessName(runtime); runtime != "" {
			out[runtime] = true
		}
	}
	return out
}

func candidates(home, wd string) []candidate {
	items := []candidate{}
	items = append(items, claudeCandidates(home, wd)...)
	items = append(items, codexCandidates(home, wd)...)
	items = append(items, cursorCandidates(home, wd)...)
	items = append(items, geminiCandidates(home)...)
	items = append(items, antigravityCandidates(home, wd)...)
	items = append(items, vscodeCandidates(home, wd)...)
	items = append(items, factoryCandidates(home, wd)...)
	items = append(items, copilotCandidates(home, wd)...)
	items = append(items, opencodeCandidates(home, wd)...)
	items = append(items, kiloCandidates(home, wd)...)
	items = append(items, clineCandidates(home, wd)...)
	items = append(items, piCandidates(home, wd)...)
	items = append(items, ompCandidates(home, wd)...)
	items = append(items, openClawCandidates(home, wd)...)
	items = append(items, primeCandidates(home, wd)...)
	items = append(items, omoCandidates(home, wd)...)
	items = append(items, ampCandidates(home, wd)...)
	items = append(items, hermesCandidates(home)...)
	items = append(items, devinCandidates(home, wd)...)
	items = append(items, grokCandidates(home, wd)...)
	items = append(items, qwenCandidates(home, wd)...)
	items = append(items, museCandidates(home)...)
	items = append(items, openHandsCandidates(home, wd)...)
	items = append(items, kiroCandidates(home, wd)...)
	items = append(items, gooseCandidates(home, wd)...)
	items = append(items, dshCandidates(home)...)
	items = append(items, kimiCandidates(home)...)
	items = append(items, cortexCandidates(home, wd)...)
	items = append(items, auggieCandidates(home, wd)...)
	items = append(items, vibeCandidates(home)...)
	items = append(items, junieCandidates(home)...)
	items = append(items, fxCandidates(home, wd)...)
	seen := map[string]bool{}
	out := make([]candidate, 0, len(items))
	for _, item := range items {
		key := item.runtime + "\x00" + item.path
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, item)
	}
	return out
}

// claudeCandidates resolves the user-scope files through CLAUDE_CONFIG_DIR, as Claude Code does.
// Project and managed scope are unaffected.
func claudeCandidates(home, wd string) []candidate {
	items := []candidate{}
	if state := claudesession.StateFile(home); state != "" {
		items = append(items, candidate{runtime: asymptoteobserve.HarnessClaudeCode, path: state, scope: ScopeUser, format: formatJSON, kind: KindNativeConfig, volatile: true})
	}
	if dir := claudesession.ConfigDir(home); dir != "" {
		items = append(items, candidate{runtime: asymptoteobserve.HarnessClaudeCode, path: filepath.Join(dir, "settings.json"), scope: ScopeUser, format: formatJSON, kind: KindNativeConfig})
	}
	return append(items,
		candidate{runtime: asymptoteobserve.HarnessClaudeCode, path: filepath.Join(wd, ".claude", "settings.json"), scope: ScopeProject, format: formatJSON, kind: KindNativeConfig},
		candidate{runtime: asymptoteobserve.HarnessClaudeCode, path: "/Library/Application Support/ClaudeCode/managed-settings.json", scope: ScopeManaged, format: formatJSON, kind: KindManagedConfig},
	)
}

// codexCandidates resolves the user-scope files through CODEX_HOME, as Codex does, and leaves them
// out when CODEX_HOME names something Codex itself would refuse to start with. Project scope is
// always <wd>/.codex.
func codexCandidates(home, wd string) []candidate {
	items := []candidate{}
	if dir, err := codexsession.HomeDir(home); err == nil {
		items = append(items,
			candidate{runtime: asymptoteobserve.HarnessCodexCLI, path: filepath.Join(dir, "config.toml"), scope: ScopeUser, format: formatTOML, kind: KindNativeConfig},
			candidate{runtime: asymptoteobserve.HarnessCodexCLI, path: filepath.Join(dir, "hooks.json"), scope: ScopeUser, format: formatJSON, kind: KindHookConfig},
		)
	}
	return append(items,
		candidate{runtime: asymptoteobserve.HarnessCodexCLI, path: filepath.Join(wd, ".codex", "config.toml"), scope: ScopeProject, format: formatTOML, kind: KindNativeConfig},
		candidate{runtime: asymptoteobserve.HarnessCodexCLI, path: filepath.Join(wd, ".codex", "hooks.json"), scope: ScopeProject, format: formatJSON, kind: KindHookConfig},
	)
}

func cursorCandidates(home, wd string) []candidate {
	return []candidate{
		{runtime: asymptoteobserve.HarnessCursor, path: filepath.Join(home, ".cursor", "mcp.json"), scope: ScopeUser, format: formatJSON, kind: KindNativeConfig},
		{runtime: asymptoteobserve.HarnessCursor, path: filepath.Join(wd, ".cursor", "mcp.json"), scope: ScopeProject, format: formatJSON, kind: KindNativeConfig},
		{runtime: asymptoteobserve.HarnessCursor, path: filepath.Join(home, ".cursor", "hooks.json"), scope: ScopeUser, format: formatJSON, kind: KindHookConfig},
		{runtime: asymptoteobserve.HarnessCursor, path: filepath.Join(wd, ".cursor", "hooks.json"), scope: ScopeProject, format: formatJSON, kind: KindHookConfig},
	}
}

func geminiCandidates(home string) []candidate {
	return []candidate{{runtime: asymptoteobserve.HarnessGeminiCLI, path: harness.GeminiSettingsPath(home), scope: ScopeUser, format: formatJSON, kind: KindNativeConfig}}
}

func antigravityCandidates(home, wd string) []candidate {
	return []candidate{
		{runtime: asymptoteobserve.HarnessAntigravityCLI, path: filepath.Join(home, ".gemini", "config", "hooks.json"), scope: ScopeUser, format: formatJSON, kind: KindHookConfig},
		{runtime: asymptoteobserve.HarnessAntigravityCLI, path: filepath.Join(wd, ".agents", "hooks.json"), scope: ScopeProject, format: formatJSON, kind: KindHookConfig},
	}
}

func vscodeCandidates(home, wd string) []candidate {
	return []candidate{
		{runtime: asymptoteobserve.HarnessVSCodeCopilot, path: vscodeUserSettingsPath(home), scope: ScopeUser, format: formatJSON, kind: KindNativeConfig},
		{runtime: asymptoteobserve.HarnessVSCodeCopilot, path: filepath.Join(wd, ".vscode", "settings.json"), scope: ScopeProject, format: formatJSON, kind: KindNativeConfig},
		{runtime: asymptoteobserve.HarnessVSCodeCopilot, path: filepath.Join(home, ".copilot", "hooks", "beacon.json"), scope: ScopeUser, format: formatJSON, kind: KindHookConfig},
		{runtime: asymptoteobserve.HarnessVSCodeCopilot, path: filepath.Join(wd, ".github", "hooks", "beacon.json"), scope: ScopeProject, format: formatJSON, kind: KindHookConfig},
	}
}

func factoryCandidates(home, wd string) []candidate {
	return []candidate{
		{runtime: asymptoteobserve.HarnessFactory, path: shellProfilePath(home), scope: ScopeUser, format: formatMetadataOnly, kind: KindProfile},
		{runtime: asymptoteobserve.HarnessFactory, path: filepath.Join(home, ".factory", "settings.json"), scope: ScopeUser, format: formatJSON, kind: KindHookConfig},
		{runtime: asymptoteobserve.HarnessFactory, path: filepath.Join(wd, ".factory", "settings.json"), scope: ScopeProject, format: formatJSON, kind: KindHookConfig},
	}
}

func copilotCandidates(home, wd string) []candidate {
	copilotDir := filepath.Join(home, ".copilot")
	if custom := strings.TrimSpace(os.Getenv("COPILOT_HOME")); custom != "" {
		copilotDir = custom
	}
	return []candidate{
		{runtime: asymptoteobserve.HarnessCopilotCLI, path: shellProfilePath(home), scope: ScopeUser, format: formatMetadataOnly, kind: KindProfile},
		{runtime: asymptoteobserve.HarnessCopilotCLI, path: filepath.Join(copilotDir, "hooks", "beacon-copilot.json"), scope: ScopeUser, format: formatJSON, kind: KindHookConfig},
		{runtime: asymptoteobserve.HarnessCopilotCLI, path: filepath.Join(wd, ".github", "hooks", "beacon-copilot.json"), scope: ScopeProject, format: formatJSON, kind: KindHookConfig},
	}
}

// opencodeCandidates resolves the user plugin through OPENCODE_CONFIG_DIR and XDG_CONFIG_HOME, as
// OpenCode does.
func opencodeCandidates(home, wd string) []candidate {
	items := []candidate{}
	if dir, err := hooks.OpenCodeConfigDir(home); err == nil {
		items = append(items, candidate{runtime: asymptoteobserve.HarnessOpenCode, path: filepath.Join(dir, "plugins", "beacon.ts"), scope: ScopeUser, format: formatMetadataOnly, kind: KindPlugin})
	}
	return append(items, candidate{runtime: asymptoteobserve.HarnessOpenCode, path: filepath.Join(wd, ".opencode", "plugins", "beacon.ts"), scope: ScopeProject, format: formatMetadataOnly, kind: KindPlugin})
}

// kiloCandidates resolves the user plugin through KILO_CONFIG_DIR and XDG_CONFIG_HOME, as
// Kilo does.
func kiloCandidates(home, wd string) []candidate {
	items := []candidate{}
	if dir, err := hooks.KiloConfigDir(home); err == nil {
		items = append(items, candidate{runtime: "kilo_code", path: filepath.Join(dir, "plugin", "beacon.ts"), scope: ScopeUser, format: formatMetadataOnly, kind: KindPlugin})
	}
	return append(items, candidate{runtime: "kilo_code", path: filepath.Join(wd, ".kilo", "plugin", "beacon.ts"), scope: ScopeProject, format: formatMetadataOnly, kind: KindPlugin})
}

// clineCandidates resolves the user plugin through CLINE_DIR, as Cline does. Project scope is
// always <wd>/.cline.
func clineCandidates(home, wd string) []candidate {
	items := []candidate{}
	if dir := clinesession.ClineDir(home); dir != "" {
		items = append(items, candidate{runtime: asymptoteobserve.HarnessCline, path: filepath.Join(dir, "plugins", "beacon.ts"), scope: ScopeUser, format: formatMetadataOnly, kind: KindPlugin})
	}
	return append(items, candidate{runtime: asymptoteobserve.HarnessCline, path: filepath.Join(wd, ".cline", "plugins", "beacon.ts"), scope: ScopeProject, format: formatMetadataOnly, kind: KindPlugin})
}

// piCandidates covers both documented Pi extension locations.
//
// The paths come from the installer rather than being rebuilt here: hooks.PiExtensionPath is the
// one definition of where Beacon writes, and a second copy of that path is how inventory comes to
// report on a file the installer does not touch. A resolution error yields no candidate rather than
// a relative path, which would otherwise make inventory report on whatever sits under the current
// working directory.
func piCandidates(home, wd string) []candidate {
	items := []candidate{}
	if home != "" {
		if path, err := hooks.PiExtensionPathForHome(home); err == nil {
			items = append(items, candidate{
				runtime: asymptoteobserve.HarnessPiCLI,
				path:    path,
				scope:   ScopeUser, format: formatMetadataOnly, kind: KindPlugin,
			})
		}
	}
	if wd != "" {
		items = append(items, candidate{
			runtime: asymptoteobserve.HarnessPiCLI,
			path:    filepath.Join(wd, ".pi", "extensions", "beacon.ts"),
			scope:   ScopeProject, format: formatMetadataOnly, kind: KindPlugin,
		})
	}
	return items
}

// ompCandidates covers both Oh My Pi extension locations.
//
// Like piCandidates, the paths come from the installer rather than being rebuilt here: a second
// copy of the path is how inventory comes to report on a file the installer does not touch. That
// matters more for Oh My Pi than for Pi, because its user path is not a fixed string -- a profile
// or a PI_CODING_AGENT_DIR override moves it, and only the installer knows the rule.
func ompCandidates(home, wd string) []candidate {
	items := []candidate{}
	if home != "" {
		if path, err := hooks.OmpExtensionPathForHome(home, hooks.LevelUser); err == nil {
			items = append(items, candidate{
				runtime: asymptoteobserve.HarnessOMP,
				path:    path,
				scope:   ScopeUser, format: formatMetadataOnly, kind: KindPlugin,
			})
		}
	}
	if wd != "" {
		items = append(items, candidate{
			runtime: asymptoteobserve.HarnessOMP,
			path:    filepath.Join(wd, ".omp", "extensions", "beacon.ts"),
			scope:   ScopeProject, format: formatMetadataOnly, kind: KindPlugin,
		})
	}
	return items
}

// openClawCandidates covers both OpenClaw plugin locations.
//
// The user path comes from the installer rather than being rebuilt here, for the reason
// ompCandidates gives: OPENCLAW_STATE_DIR moves it, and only the installer knows the rule. The
// project path is the literal OpenClaw joins onto its workspace, which has no override.
//
// The candidate is the plugin *entry*, not its directory, because the entry is what carries
// Beacon's marker -- the manifests beside it are byte-identical for every install and identify
// nothing.
func openClawCandidates(home, wd string) []candidate {
	items := []candidate{}
	if home != "" {
		if path, err := hooks.OpenClawEntryPathForHome(home, hooks.LevelUser); err == nil {
			items = append(items, candidate{
				runtime: asymptoteobserve.HarnessOpenClawGateway,
				path:    path,
				scope:   ScopeUser, format: formatMetadataOnly, kind: KindPlugin,
			})
		}
	}
	if wd != "" {
		items = append(items, candidate{
			runtime: asymptoteobserve.HarnessOpenClawGateway,
			path:    filepath.Join(wd, ".openclaw", "extensions", "beacon-endpoint", "beacon.js"),
			scope:   ScopeProject, format: formatMetadataOnly, kind: KindPlugin,
		})
	}
	return items
}

// primeCandidates covers both Prime Agent extension locations.
//
// Like ompCandidates, the user path comes from the installer rather than being rebuilt here,
// because it is not a fixed string: PRIME_AGENT_CODING_AGENT_DIR moves it, and only the installer
// knows that rule. The project path keeps the `agent` segment the user path has -- Prime Agent
// joins the same two-segment literal at both scopes, unlike Pi and Oh My Pi, whose project
// directories drop it.
func primeCandidates(home, wd string) []candidate {
	items := []candidate{}
	if home != "" {
		if path, err := hooks.PrimeExtensionPathForHome(home, hooks.LevelUser); err == nil {
			items = append(items, candidate{
				runtime: asymptoteobserve.HarnessPrimeAgent,
				path:    path,
				scope:   ScopeUser, format: formatMetadataOnly, kind: KindPlugin,
			})
		}
	}
	if wd != "" {
		items = append(items, candidate{
			runtime: asymptoteobserve.HarnessPrimeAgent,
			path:    filepath.Join(wd, ".prime", "agent", "extensions", "beacon.ts"),
			scope:   ScopeProject, format: formatMetadataOnly, kind: KindPlugin,
		})
	}
	return items
}

// omoCandidates covers both Senpi extension locations.
//
// Like primeCandidates, the user path comes from the installer rather than being rebuilt here,
// because it is not a fixed string: OMO_CODING_AGENT_DIR (and its legacy SENPI_/PI_ fallbacks)
// moves it, and only the installer knows that rule. The project path keeps the `agent` segment the
// user path has -- Senpi's own resolveAgentDir joins the same two-segment literal at both scopes,
// unlike Pi and Oh My Pi, whose project directories drop it.
func omoCandidates(home, wd string) []candidate {
	items := []candidate{}
	if home != "" {
		if path, err := hooks.OmoExtensionPathForHome(home, hooks.LevelUser); err == nil {
			items = append(items, candidate{
				runtime: asymptoteobserve.HarnessOMOSenpi,
				path:    path,
				scope:   ScopeUser, format: formatMetadataOnly, kind: KindPlugin,
			})
		}
	}
	if wd != "" {
		items = append(items, candidate{
			runtime: asymptoteobserve.HarnessOMOSenpi,
			path:    filepath.Join(wd, ".omo", "agent", "extensions", "beacon.ts"),
			scope:   ScopeProject, format: formatMetadataOnly, kind: KindPlugin,
		})
	}
	return items
}

// ampCandidates covers both Amp plugin locations. The user path comes from the installer, because
// XDG_CONFIG_HOME moves it; the project path is the workspace's .amp/plugins.
func ampCandidates(home, wd string) []candidate {
	items := []candidate{}
	if home != "" {
		if path, err := hooks.AmpPluginPathForHome(home, hooks.LevelUser); err == nil {
			items = append(items, candidate{runtime: asymptoteobserve.HarnessAmp, path: path, scope: ScopeUser, format: formatMetadataOnly, kind: KindPlugin})
		}
	}
	if wd != "" {
		items = append(items, candidate{runtime: asymptoteobserve.HarnessAmp, path: filepath.Join(wd, ".amp", "plugins", "beacon.ts"), scope: ScopeProject, format: formatMetadataOnly, kind: KindPlugin})
	}
	return items
}

// hermesCandidates resolves config.yaml through HERMES_HOME and the active profile, as Hermes does,
// and leaves it out when the active profile names one Hermes itself would refuse to start with.
func hermesCandidates(home string) []candidate {
	dir, err := hermessession.HomeDir(home)
	if err != nil {
		return nil
	}
	return []candidate{{runtime: asymptoteobserve.HarnessHermes, path: filepath.Join(dir, "config.yaml"), scope: ScopeUser, format: formatYAML, kind: KindNativeConfig}}
}

func devinCandidates(home, wd string) []candidate {
	return []candidate{
		{runtime: asymptoteobserve.HarnessDevinCLI, path: filepath.Join(home, ".config", "devin", "config.json"), scope: ScopeUser, format: formatJSON, kind: KindNativeConfig},
		{runtime: asymptoteobserve.HarnessDevinCLI, path: filepath.Join(wd, ".devin", "hooks.v1.json"), scope: ScopeProject, format: formatJSON, kind: KindHookConfig},
		{runtime: asymptoteobserve.HarnessDevinDesktop, path: filepath.Join(home, ".codeium", "windsurf", "hooks.json"), scope: ScopeUser, format: formatJSON, kind: KindHookConfig},
		{runtime: asymptoteobserve.HarnessDevinDesktop, path: filepath.Join(wd, ".windsurf", "hooks.json"), scope: ScopeProject, format: formatJSON, kind: KindHookConfig},
	}
}

// Qwen Code keeps hooks in the same settings.json as the rest of its configuration, so this is a
// native config file that Beacon merges into rather than a file Beacon owns. That is why it is
// classified KindHookConfig and detected by the hook command it contains rather than by a
// Beacon-managed marker: there is no marker to write into a file the user also edits.
//
// The user file follows QWEN_HOME, as Qwen Code does, through the same resolver the installer uses.
func qwenCandidates(home, wd string) []candidate {
	items := []candidate{}
	if path, err := hooks.QwenSettingsPathForHome(hooks.LevelUser, home); err == nil {
		items = append(items, candidate{runtime: asymptoteobserve.HarnessQwenCode, path: path, scope: ScopeUser, format: formatJSON, kind: KindHookConfig})
	}
	return append(items, candidate{runtime: asymptoteobserve.HarnessQwenCode, path: filepath.Join(wd, ".qwen", "settings.json"), scope: ScopeProject, format: formatJSON, kind: KindHookConfig})
}

// Muse Code is two files: the managed hooks file Beacon owns outright, and Muse's own settings.json,
// which Beacon edits by exactly one key. Both are reported, because either one alone is a broken
// install and Muse says nothing about either -- a hooks file nothing points at is never read, and a
// managed_hooks_path with no file behind it registers nothing. An inventory that showed only the
// file Beacon wrote would report a half-install as a whole one.
//
// User scope only, with no project entry: Muse's project .muse/hooks.json is ignored by the
// shipping build, so the installer refuses that scope and there is no project path to find.
//
// XDG_CONFIG_HOME is read here rather than assumed away, for the same reason the installer reads
// it: on a machine that sets it, ~/.config/muse is not where Muse looks, and an inventory scanning
// the wrong directory reports "not installed" for a working install.
func museCandidates(home string) []candidate {
	dir := museConfigDir(home)
	return []candidate{
		{runtime: asymptoteobserve.HarnessMuseCode, path: filepath.Join(dir, "beacon-endpoint-hooks.json"), scope: ScopeUser, format: formatJSON, kind: KindHookConfig},
		{runtime: asymptoteobserve.HarnessMuseCode, path: filepath.Join(dir, "settings.json"), scope: ScopeUser, format: formatJSON, kind: KindHookConfig},
	}
}

// OpenHands keeps hooks in .openhands/hooks.json, which the user also edits, so this is a native
// config file Beacon merges into rather than one it owns -- KindHookConfig, detected by the hook
// command it contains, because there is no marker to write into a file with a closed schema.
//
// Both scopes are reported, and reporting both is the point rather than thoroughness. OpenHands
// reads the first hooks.json it finds instead of merging the two, so a project file shadows the
// user one entirely; an inventory that showed only the user file would report a working install
// for a repository whose own hooks.json means Beacon's never runs.
//
// OH_PERSISTENCE_DIR is read here rather than assumed away, for the same reason the installer
// reads it: on a machine that sets it, ~/.openhands is not where OpenHands looks, and an inventory
// scanning the wrong directory reports "not installed" for a working install.
func openHandsCandidates(home, wd string) []candidate {
	return []candidate{
		{runtime: asymptoteobserve.HarnessOpenHands, path: filepath.Join(openHandsUserDir(home), "hooks.json"), scope: ScopeUser, format: formatJSON, kind: KindHookConfig},
		{runtime: asymptoteobserve.HarnessOpenHands, path: filepath.Join(wd, ".openhands", "hooks.json"), scope: ScopeProject, format: formatJSON, kind: KindHookConfig},
	}
}

// Kiro keeps hooks as standalone files in a directory it scans, and Beacon writes one of its own
// there -- so unlike OpenHands' hooks.json this is a file Beacon owns outright, and unlike Muse
// Code's managed file there is no second file that has to point at it. One path per scope, and
// finding it is the whole answer.
//
// Both scopes are reported, and here that is coverage rather than the shadowing problem OpenHands
// has: Kiro merges hook files across scopes instead of taking the first it finds, so a user-scope
// and a project-scope install are both live and an inventory showing one would understate what is
// installed rather than overstate it.
//
// KIRO_HOME is read here rather than assumed away, for the same reason the installer reads it: on
// a machine that sets it, ~/.kiro is not where Kiro looks, and an inventory scanning the wrong
// directory reports "not installed" for a working install.
func kiroCandidates(home, wd string) []candidate {
	return []candidate{
		{runtime: asymptoteobserve.HarnessKiro, path: filepath.Join(kiroUserDir(home), "hooks", "beacon-endpoint.json"), scope: ScopeUser, format: formatJSON, kind: KindHookConfig},
		{runtime: asymptoteobserve.HarnessKiro, path: filepath.Join(wd, ".kiro", "hooks", "beacon-endpoint.json"), scope: ScopeProject, format: formatJSON, kind: KindHookConfig},
	}
}

// gooseCandidates covers Beacon's goose plugin hooks file at both user and project scopes.
//
// The user path comes from hooks.GoosePluginPathForHome so an absolute GOOSE_PATH_ROOT relocates
// it identically to the installer while a relative value is ignored. Both scopes are listed
// because a project-scope `beacon-endpoint` plugin replaces the user-scope one by name.
func gooseCandidates(home, wd string) []candidate {
	items := []candidate{}
	if path, err := hooks.GoosePluginPathForHome(home, hooks.LevelUser); err == nil {
		items = append(items, candidate{
			runtime: "goose",
			path:    path,
			scope:   ScopeUser,
			format:  formatJSON,
			kind:    KindHookConfig,
		})
	}
	if wd != "" {
		items = append(items, candidate{
			runtime: "goose",
			path:    filepath.Join(wd, ".agents", "plugins", "beacon-endpoint", "hooks", "hooks.json"),
			scope:   ScopeProject,
			format:  formatJSON,
			kind:    KindHookConfig,
		})
	}
	return items
}

// dshCandidates covers both halves of a DeepSeek Harness install.
//
// Two files rather than one, because on this runtime either alone is inert: the hooks file is a
// file nothing reads until the patch layer mounts the bridge at it, and the mount is a bridge that
// registers nothing until the hooks file is there. Listing both is what lets the inventory report a
// half-install -- which here is the failure that looks most like success, the same reason Muse Code
// gets two candidates.
//
// No project scope, because dsh has none: its plugin tree is composed from the Harness home, so
// there is nowhere in a repository for a hook bridge to be mounted from. A `wd` parameter is
// therefore not taken at all rather than taken and ignored.
//
// The patch file is listed as YAML and the hooks file as JSON, which is what they are -- and the
// patch file is also the user's own, so the inventory may well find rows in it that have nothing to
// do with Beacon. Detection keys on Beacon's mount, not on the file existing.
//
// Each profile's own patch layer is listed too, because that is where a declarative setup (a Nix
// store path, say) mounts the bridge at Beacon's hooks file instead of Beacon's row in the home
// layer. Without it, an install that works would look like a half-install here.
func dshCandidates(home string) []candidate {
	dir := dshUserDir(home)
	items := []candidate{
		{runtime: asymptoteobserve.HarnessDeepSeek, path: filepath.Join(dir, "beacon-endpoint-hooks.json"), scope: ScopeUser, format: formatJSON, kind: KindHookConfig},
		{runtime: asymptoteobserve.HarnessDeepSeek, path: filepath.Join(dir, "cordis.patch.yml"), scope: ScopeUser, format: formatYAML, kind: KindHookConfig},
	}
	entries, _ := readDirPath(filepath.Join(dir, "profiles"))
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		layer := filepath.Join(dir, "profiles", entry.Name(), "cordis.patch.yml")
		if _, err := statPath(layer); err == nil {
			items = append(items, candidate{runtime: asymptoteobserve.HarnessDeepSeek, path: layer, scope: ScopeUser, format: formatYAML, kind: KindHookConfig})
		}
	}
	return items
}

// kimiCandidates covers the one file a Kimi Code install touches.
//
// One file, and it is the runtime's own `config.toml` -- the same file that holds
// `[providers.<name>].api_key`, the model catalog and the permission rules. That is worth
// noticing here rather than only in the installer: this row points the inventory at a document
// where Beacon's hooks are a minority of the content, so detection keys on the hook command and
// nothing about the file existing counts as an install.
//
// No project scope, because Kimi Code has none: it reads one user-level config file, and the
// project-local `.kimi-code` directory holds only a workspace override and an MCP server list,
// neither of which can register a hook. A `wd` parameter is therefore not taken at all rather
// than taken and ignored -- the same shape as dsh above.
func kimiCandidates(home string) []candidate {
	return []candidate{
		{runtime: asymptoteobserve.HarnessKimiCode, path: filepath.Join(kimiUserDir(home), "config.toml"), scope: ScopeUser, format: formatTOML, kind: KindNativeConfig},
	}
}

// cortexCandidates covers the two files a Cortex Code install writes: hooks.json in its user
// directory (CORTEX_HOME, else $SNOWFLAKE_HOME/cortex, else ~/.snowflake/cortex), and Cortex Code's
// own project file, `.cortex/settings.json`. Both hold the person's own hooks beside Beacon's, so
// only Beacon's hook command marks either one managed.
func cortexCandidates(home, wd string) []candidate {
	return []candidate{
		{runtime: asymptoteobserve.HarnessCortexCode, path: filepath.Join(hooks.CortexHomeDirForHome(home), "hooks.json"), scope: ScopeUser, format: formatJSON, kind: KindHookConfig},
		{runtime: asymptoteobserve.HarnessCortexCode, path: filepath.Join(wd, ".cortex", "settings.json"), scope: ScopeProject, format: formatJSON, kind: KindHookConfig},
	}
}

// junieCandidates covers Junie CLI's user config, `$JUNIE_HOME/config.json`, which is where Junie
// reads every hook it runs, Beacon's among them. Like Kimi Code's config.toml it is the runtime's
// own file and Beacon's hooks are a minority of it, so it is KindNativeConfig and the tell is the
// hook command. No project row: Junie ignores the hooks in a project's .junie/config.json as
// untrusted.
func junieCandidates(home string) []candidate {
	return []candidate{
		{runtime: asymptoteobserve.HarnessJunieCLI, path: filepath.Join(hooks.JunieHomeDirForHome(home), "config.json"), scope: ScopeUser, format: formatJSON, kind: KindNativeConfig},
	}
}

// kimiUserDir resolves the Kimi Code data root, mirroring the installer.
//
// Exported to the test as a function rather than restated there as a literal path, so the
// expected-candidate list stays correct on a developer machine that happens to set
// KIMI_CODE_HOME.
func kimiUserDir(home string) string {
	if base := strings.TrimSpace(os.Getenv("KIMI_CODE_HOME")); base != "" {
		return base
	}
	return filepath.Join(home, ".kimi-code")
}

// auggieCandidates covers Auggie CLI's user settings.json and a workspace's .augment/settings.json,
// the two files Beacon's hooks are merged into.
//
// KindNativeConfig rather than KindHookConfig because each file is Auggie's whole settings -- its
// model, tool permissions and other hooks beside Beacon's -- so the tell is the hook command, not
// the file existing. The project file is listed because Auggie loads a workspace's hooks with no
// trust prompt, so a repository can carry an install.
func auggieCandidates(home, wd string) []candidate {
	return []candidate{
		{runtime: asymptoteobserve.HarnessAuggie, path: filepath.Join(auggieUserDir(home), "settings.json"), scope: ScopeUser, format: formatJSON, kind: KindNativeConfig},
		{runtime: asymptoteobserve.HarnessAuggie, path: filepath.Join(wd, ".augment", "settings.json"), scope: ScopeProject, format: formatJSON, kind: KindNativeConfig},
	}
}

// auggieUserDir resolves Auggie's agent directory, mirroring the installer
// (AUGGIE_CODING_AGENT_DIR, then AUGMENT_CACHE_DIR, then ~/.augment).
func auggieUserDir(home string) string {
	return hooks.AuggieAgentDirForHome(home)
}

// vibeCandidates covers Mistral Vibe's user-level hooks.toml, the one file Beacon's hooks are
// merged into. User scope only, because Vibe reads one user-level hooks file.
//
// KindNativeConfig rather than KindHookConfig because the file is Vibe's own hooks file and can hold
// other tools' hooks beside Beacon's, so the tell is the hook command, not the file existing.
func vibeCandidates(home string) []candidate {
	return []candidate{
		{runtime: "mistral_vibe", path: filepath.Join(vibeUserDir(home), "hooks.toml"), scope: ScopeUser, format: formatTOML, kind: KindNativeConfig},
	}
}

// vibeUserDir resolves Vibe's data root, mirroring the installer (VIBE_HOME, then ~/.vibe).
func vibeUserDir(home string) string {
	if dir := strings.TrimSpace(os.Getenv("VIBE_HOME")); dir != "" {
		return dir
	}
	return filepath.Join(home, ".vibe")
}

// dshUserDir resolves the Harness home, mirroring the installer.
//
// Exported to the test as a function rather than restated there as a literal path, so the
// expected-candidate list stays correct on a developer machine that happens to set DSH_HOME.
func dshUserDir(home string) string {
	if base := strings.TrimSpace(os.Getenv("DSH_HOME")); base != "" {
		return base
	}
	return filepath.Join(home, ".dsh")
}

// kiroUserDir resolves the global Kiro directory, mirroring the installer.
//
// Exported to the test as a function rather than restated there as a literal path, so the
// expected-candidate list stays correct on a developer machine that happens to set the variable.
func kiroUserDir(home string) string {
	if base := strings.TrimSpace(os.Getenv("KIRO_HOME")); base != "" {
		return base
	}
	return filepath.Join(home, ".kiro")
}

// openHandsUserDir resolves the user-level OpenHands state directory, mirroring the installer.
//
// Exported to the test as a function rather than restated there as a literal path, so the
// expected-candidate list stays correct on a developer machine that happens to set the variable.
func openHandsUserDir(home string) string {
	if base := strings.TrimSpace(os.Getenv("OH_PERSISTENCE_DIR")); base != "" {
		return base
	}
	return filepath.Join(home, ".openhands")
}

// museConfigDir resolves the directory Muse Code keeps settings.json in, mirroring the installer.
//
// XDG_CONFIG_HOME is read from the process environment, the same way vscodeUserSettingsPath does
// it: on a machine that sets it, ~/.config/muse is not where Muse looks, and scanning the wrong
// directory reports "not installed" for a working install. Exported to the test as a function
// rather than restated there as a literal path, so the expected-candidate list stays correct on a
// developer machine that happens to set the variable.
//
// No GOOS switch, unlike VS Code's: Muse Code ships for macOS and Linux only, and uses the same
// ~/.config location on both rather than a Library path on macOS.
func museConfigDir(home string) string {
	if base := os.Getenv("XDG_CONFIG_HOME"); base != "" {
		return filepath.Join(base, "muse")
	}
	return filepath.Join(home, ".config", "muse")
}

// fx keeps no Beacon-written file, so every entry here is fx's own configuration rather than
// something Beacon installed -- which is why they are all KindNativeConfig and why beacon_managed
// stays false for them. Reporting them is still the point of an inventory: what runtimes are on
// this machine and what they are wired to.
//
// The MCP files are the reason this is worth having at all. fx's profile server list lives in
// ~/.fx/mcp.json under an `mcp` key (with `mcpServers` accepted as an alias), and a workspace can
// add a Claude-compatible .mcp.json with `mcpServers` -- both keys the scanner already reads, so
// fx's MCP servers land in the same inventory as every other runtime's with no parser of their own.
//
// The workspace .mcp.json is attributed to fx and to nothing else here, even though other runtimes
// read the same file: attributing one file to several runtimes would report one server as several,
// and fx is the runtime this pass is adding. A machine running two agents over one .mcp.json still
// gets its servers inventoried once.
func fxCandidates(home, wd string) []candidate {
	return []candidate{
		{runtime: asymptoteobserve.HarnessVercelFx, path: filepath.Join(home, ".fx", "settings.json"), scope: ScopeUser, format: formatJSON, kind: KindNativeConfig},
		{runtime: asymptoteobserve.HarnessVercelFx, path: filepath.Join(home, ".fx", "mcp.json"), scope: ScopeUser, format: formatJSON, kind: KindNativeConfig},
		{runtime: asymptoteobserve.HarnessVercelFx, path: filepath.Join(wd, ".mcp.json"), scope: ScopeProject, format: formatJSON, kind: KindNativeConfig},
	}
}

func grokCandidates(home, wd string) []candidate {
	return []candidate{
		{runtime: asymptoteobserve.HarnessGrok, path: filepath.Join(home, ".grok", "hooks", "beacon-endpoint.json"), scope: ScopeUser, format: formatJSON, kind: KindHookConfig},
		{runtime: asymptoteobserve.HarnessGrok, path: filepath.Join(wd, ".grok", "hooks", "beacon-endpoint.json"), scope: ScopeProject, format: formatJSON, kind: KindHookConfig},
	}
}

func vscodeUserSettingsPath(home string) string {
	switch runtime.GOOS {
	case "linux":
		base := os.Getenv("XDG_CONFIG_HOME")
		if base == "" {
			base = filepath.Join(home, ".config")
		}
		return filepath.Join(base, "Code", "User", "settings.json")
	case "windows":
		if appData := os.Getenv("APPDATA"); appData != "" {
			return filepath.Join(appData, "Code", "User", "settings.json")
		}
		return filepath.Join(home, "AppData", "Roaming", "Code", "User", "settings.json")
	}
	return filepath.Join(home, "Library", "Application Support", "Code", "User", "settings.json")
}

func shellProfilePath(home string) string {
	switch filepath.Base(os.Getenv("SHELL")) {
	case "zsh":
		return filepath.Join(home, ".zshrc")
	case "bash":
		return filepath.Join(home, ".bash_profile")
	default:
		return filepath.Join(home, ".profile")
	}
}

func inspectCandidate(item candidate, redaction string, co contentOptions) (Config, []MCPServer) {
	config := Config{
		Volatile:     item.volatile,
		Runtime:      item.runtime,
		Path:         valueForPath(item.path, redaction),
		PathHash:     hashString(item.path),
		Scope:        item.scope,
		ConfigKind:   item.kind,
		ParserMode:   item.format,
		ParserStatus: StatusNotFound,
		Redaction:    redaction,
	}
	info, err := statPath(item.path)
	if err != nil {
		config.Reason = errReason(err)
		if !os.IsNotExist(err) {
			config.ParserStatus = StatusUnreadable
		}
		return config, nil
	}
	config.Exists = true
	config.ModifiedAt = info.ModTime().UTC().Format(time.RFC3339)
	if info.IsDir() {
		config.ParserStatus = StatusUnsupported
		config.Reason = "path is a directory"
		return config, nil
	}
	data, err := readFilePath(item.path)
	if err != nil {
		config.ParserStatus = StatusUnreadable
		config.Reason = errReason(err)
		return config, nil
	}
	config.Readable = true
	config.FileSHA256 = hashBytes(data)
	config.BeaconManaged = beaconManaged(item, data)
	if co.include {
		config.Content = captureContent(data, co.limit())
	}

	servers, parseErr := parseMCPServers(item, data, redaction, co)
	config.MCPServerCount = len(servers)
	config.ParserStatus = StatusOK
	if parseErr != nil {
		config.ParserStatus = StatusParseFailed
		config.Reason = parseErr.Error()
	}
	return config, servers
}

func parseMCPServers(item candidate, data []byte, redaction string, co contentOptions) ([]MCPServer, error) {
	switch item.format {
	case formatMetadataOnly:
		return nil, nil
	case formatJSON:
		var root map[string]interface{}
		if err := json.Unmarshal(data, &root); err != nil {
			return nil, err
		}
		return serversFromMap(item, root, redaction, co), nil
	case formatTOML:
		var root map[string]interface{}
		if err := toml.Unmarshal(data, &root); err != nil {
			return nil, err
		}
		return serversFromMap(item, root, redaction, co), nil
	case formatYAML:
		var root map[string]interface{}
		if err := yaml.Unmarshal(data, &root); err != nil {
			return nil, err
		}
		return serversFromMap(item, root, redaction, co), nil
	default:
		return nil, fmt.Errorf("unsupported config format %q", item.format)
	}
}

func serversFromMap(item candidate, root map[string]interface{}, redaction string, co contentOptions) []MCPServer {
	servers := serversFromNestedMCPBlocks(item, root, redaction, co, "")
	if raw, ok := root["servers"]; ok {
		servers = append(servers, serversFromBlock(item, raw, redaction, co, "/servers")...)
	}
	return dedupeServers(servers)
}

func sourceKey(parent, key string) string {
	return parent + "/" + strings.ReplaceAll(strings.ReplaceAll(key, "~", "~0"), "/", "~1")
}

func serversFromNestedMCPBlocks(item candidate, value interface{}, redaction string, co contentOptions, parent string) []MCPServer {
	var servers []MCPServer
	switch typed := value.(type) {
	case map[string]interface{}:
		for key, nested := range typed {
			path := sourceKey(parent, key)
			if key == "projects" {
				if projects, ok := nested.(map[string]interface{}); ok {
					servers = append(servers, serversFromProjects(item, projects, redaction, co, path)...)
					continue
				}
			}
			if isMCPServerBlockKey(key) {
				servers = append(servers, serversFromBlock(item, nested, redaction, co, path)...)
			}
			servers = append(servers, serversFromNestedMCPBlocks(item, nested, redaction, co, path)...)
		}
	case []interface{}:
		for i, nested := range typed {
			servers = append(servers, serversFromNestedMCPBlocks(item, nested, redaction, co, fmt.Sprintf("%s/%d", parent, i))...)
		}
	}
	return servers
}

// serversFromProjects reads a projects block keyed by project directory (Claude Code's
// ~/.claude.json), and records each server's project so a reader knows where it is started.
func serversFromProjects(item candidate, projects map[string]interface{}, redaction string, co contentOptions, parent string) []MCPServer {
	var servers []MCPServer
	for dir, nested := range projects {
		found := serversFromNestedMCPBlocks(item, nested, redaction, co, sourceKey(parent, dir))
		if filepath.IsAbs(dir) {
			for i := range found {
				if len(found[i].projectDirs) == 0 {
					found[i].projectDirs = []string{dir}
				}
			}
		}
		servers = append(servers, found...)
	}
	return servers
}

func isMCPServerBlockKey(key string) bool {
	switch key {
	case "mcpServers", "mcp_servers", "mcp":
		return true
	default:
		return false
	}
}

func serversFromBlock(item candidate, raw interface{}, redaction string, co contentOptions, parent string) []MCPServer {
	block, ok := raw.(map[string]interface{})
	if !ok {
		return nil
	}
	var servers []MCPServer
	for name, value := range block {
		def, ok := value.(map[string]interface{})
		if !ok {
			continue
		}
		if looksLikeServerDefinition(def) {
			servers = append(servers, serverFromDefinition(item, name, def, redaction, co, sourceKey(parent, name)))
			continue
		}
		for nestedName, nestedValue := range def {
			nestedDef, ok := nestedValue.(map[string]interface{})
			if ok && looksLikeServerDefinition(nestedDef) {
				servers = append(servers, serverFromDefinition(item, nestedName, nestedDef, redaction, co, sourceKey(sourceKey(parent, name), nestedName)))
			}
		}
	}
	return servers
}

func looksLikeServerDefinition(def map[string]interface{}) bool {
	for _, key := range []string{"command", "args", "env", "url", "transport"} {
		if _, ok := def[key]; ok {
			return true
		}
	}
	return false
}

func serverFromDefinition(item candidate, name string, def map[string]interface{}, redaction string, co contentOptions, key string) MCPServer {
	command := jsonmap.String(def["command"])
	url := jsonmap.String(def["url"])
	envKeys := mapKeys(def["env"])
	// Fingerprint the redacted definition, not the raw one. The raw block is where an MCP server's
	// API token actually lives (`env: {GITHUB_TOKEN: ghp_...}`), and this is the only field that
	// carried those values into a digest: EnvKeys already drops secret-marked keys and Definition
	// is already redacted. A digest is not a disclosure, but a digest over a definition whose only
	// varying part is one token is guessable, and an inventory has no reason to hold that.
	//
	// Redaction is stable per key rather than per value, so the fingerprint still answers what it
	// is for -- a server was added, a command or URL changed -- and it stops answering one thing it
	// was never meant to: that a token was rotated while everything else stayed put.
	redactedDef := redactStructuredMap(def)
	server := MCPServer{
		Runtime:        item.runtime,
		ServerName:     valueForName(name, redaction),
		ServerNameHash: hashString(name),
		SourcePath:     valueForPath(item.path, redaction),
		SourcePathHash: hashString(item.path),
		SourceScope:    item.scope,
		SourceKeys:     []string{key},
		Transport:      inferTransport(def, url, command),
		CommandPresent: command != "",
		CommandName:    valueForName(filepath.Base(command), redaction),
		ArgsCount:      sliceLen(def["args"]),
		URLPresent:     url != "",
		EnvKeys:        valuesForEnvKeys(envKeys, redaction),
		EnvKeyCount:    len(envKeys),
		DefinitionHash: "sha256:" + canonicalHash(redactedDef),
		ParserStatus:   StatusOK,
		Redaction:      redaction,
	}
	if command != "" {
		server.CommandNameHash = hashString(filepath.Base(command))
	}
	server.Launch = redactedDef
	if co.include {
		server.Definition = redactedDef
	}
	return server
}

func inferTransport(def map[string]interface{}, url, command string) string {
	transport := strings.ToLower(jsonmap.String(def["transport"]))
	switch transport {
	case TransportStdio, TransportHTTP, TransportSSE, TransportWebSocket:
		return transport
	}
	lowerURL := strings.ToLower(url)
	switch {
	case strings.HasPrefix(lowerURL, "ws://"), strings.HasPrefix(lowerURL, "wss://"):
		return TransportWebSocket
	case strings.Contains(lowerURL, "sse"):
		return TransportSSE
	case strings.HasPrefix(lowerURL, "http://"), strings.HasPrefix(lowerURL, "https://"):
		return TransportHTTP
	case command != "":
		return TransportStdio
	default:
		return TransportUnknown
	}
}

func mergeDirs(dirs, more []string) []string {
	for _, d := range more {
		if !slices.Contains(dirs, d) {
			dirs = append(dirs, d)
		}
	}
	sort.Strings(dirs)
	return dirs
}

func dedupeServers(servers []MCPServer) []MCPServer {
	seen := map[string]int{}
	out := make([]MCPServer, 0, len(servers))
	for _, server := range servers {
		key := server.Runtime + "\x00" + server.SourcePathHash + "\x00" + server.ServerNameHash + "\x00" + server.DefinitionHash
		if i, ok := seen[key]; ok {
			// The same definition in several projects is one entry, started in each of them.
			out[i].projectDirs = mergeDirs(out[i].projectDirs, server.projectDirs)
			out[i].SourceKeys = mergeDirs(out[i].SourceKeys, server.SourceKeys)
			continue
		}
		seen[key] = len(out)
		out = append(out, server)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Runtime == out[j].Runtime {
			if out[i].SourcePathHash == out[j].SourcePathHash {
				if out[i].ServerNameHash == out[j].ServerNameHash {
					return out[i].DefinitionHash < out[j].DefinitionHash
				}
				return out[i].ServerNameHash < out[j].ServerNameHash
			}
			return out[i].SourcePathHash < out[j].SourcePathHash
		}
		return out[i].Runtime < out[j].Runtime
	})
	return out
}

func valueForPath(value, redaction string) string {
	return value
}

func valueForName(value, redaction string) string {
	return value
}

func valuesForEnvKeys(keys []string, redaction string) []string {
	out := make([]string, 0, len(keys))
	for _, key := range keys {
		if safeEnvKey(key) {
			out = append(out, key)
		}
	}
	return out
}

func safeEnvKey(key string) bool {
	return !asymptoteobserve.IsSecretKeyName(key)
}

func mapKeys(raw interface{}) []string {
	values, ok := raw.(map[string]interface{})
	if !ok {
		return nil
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func sliceLen(raw interface{}) int {
	values, ok := raw.([]interface{})
	if !ok {
		return 0
	}
	return len(values)
}

func beaconManaged(item candidate, data []byte) bool {
	text := string(data)
	switch item.runtime {
	case asymptoteobserve.HarnessClaudeCode, asymptoteobserve.HarnessCursor, asymptoteobserve.HarnessAntigravityCLI, asymptoteobserve.HarnessVSCodeCopilot, asymptoteobserve.HarnessCopilotCLI, asymptoteobserve.HarnessFactory, asymptoteobserve.HarnessHermes, asymptoteobserve.HarnessDevinCLI, asymptoteobserve.HarnessDevinDesktop:
		if strings.Contains(text, "BEACON_ENDPOINT_MODE=1") {
			return true
		}
		// Hooks written since the settings moved to --log/--config flags carry no prefix.
		if managed, _ := hooks.ConfigHasEndpointHook(data, ""); managed {
			return true
		}
	case asymptoteobserve.HarnessOpenCode:
		return strings.Contains(text, "beacon-managed-opencode-plugin:v1")
	case asymptoteobserve.HarnessCline:
		return strings.Contains(text, "beacon-managed-cline-plugin:v1")
	// Read from the installer's own constant rather than repeated as a literal here, unlike the
	// markers above. Two spellings of a marker is how discovery comes to report on a file the
	// installer does not write -- the reason hooks.PiManagedExtensionMarker is exported at all.
	case asymptoteobserve.HarnessPiCLI:
		return strings.Contains(text, hooks.PiManagedExtensionMarker)
	// Distinct from Pi's marker, and matched separately, so a file found at either runtime's path
	// is attributed to the runtime that actually loads it rather than to whichever case ran first.
	// An extension an earlier Beacon wrote is still Beacon's.
	case asymptoteobserve.HarnessOMP:
		current, stale := hooks.OmpExtensionMarkers(data)
		return current || stale
	// The plugin entry's marker, read from the installer's own constant for the reason the Pi case
	// gives. The manifests beside it carry no marker because they are identical for every install.
	case asymptoteobserve.HarnessOpenClawGateway:
		return strings.Contains(text, hooks.OpenClawManagedPluginMarker)
	// Third distinct marker in this family, matched separately for the same reason: a file found at
	// any of the three paths is attributed to the runtime that actually loads it rather than to
	// whichever case ran first.
	case asymptoteobserve.HarnessPrimeAgent:
		return strings.Contains(text, hooks.PrimeManagedExtensionMarker)
	// Fourth distinct marker in this family, matched separately for the same reason: a file found
	// at any of the four paths is attributed to the runtime that actually loads it rather than to
	// whichever case ran first.
	case asymptoteobserve.HarnessOMOSenpi:
		return strings.Contains(text, hooks.OmoManagedExtensionMarker)
	case asymptoteobserve.HarnessAmp:
		return strings.Contains(text, hooks.AmpManagedPluginMarker)
	case asymptoteobserve.HarnessKiloCode:
		return strings.Contains(text, hooks.KiloManagedPluginMarker)
	case asymptoteobserve.HarnessGrok:
		return strings.Contains(text, "beacon-managed-grok-hooks:v1")
	// Matched on the hook command rather than on a marker, because Beacon merges into Qwen's own
	// settings.json and has no file of its own there to stamp. `--platform qwen` is what the
	// installer writes and what uninstall keys on, so it is the same string in all three places.
	case asymptoteobserve.HarnessQwenCode:
		return strings.Contains(text, "--platform qwen") || strings.Contains(text, "--platform=qwen")
	// Two files with two different tells, both matched by one case because both are Muse Code's.
	// The managed hooks file carries Beacon's marker, since Beacon owns it outright; settings.json
	// does not, because Beacon edits one key of a file the user also edits, so it is recognized by
	// the path that key names. Matching either is what lets the inventory report a half-install --
	// which on Muse is the failure that looks most like success.
	case asymptoteobserve.HarnessMuseCode:
		return strings.Contains(text, "beacon-managed-muse-hooks:v1") ||
			strings.Contains(text, "beacon-endpoint-hooks.json")
	// Matched on the hook command, like Qwen Code above and for a stronger version of the same
	// reason: OpenHands' hooks.json forbids top-level fields it does not know, so a Beacon marker
	// would not merely be untidy -- it would fail validation and take every hook in the file down.
	// `--platform openhands` is what the installer writes and what uninstall keys on, so it is the
	// same string in all three places.
	case asymptoteobserve.HarnessOpenHands:
		return strings.Contains(text, "--platform openhands") || strings.Contains(text, "--platform=openhands")
	// Matched on the hook command rather than on a marker, even though Beacon owns this whole
	// file. Kiro's v1 schema publishes exactly two top-level keys and says nothing about what it
	// does with a third, so a marker would be a guess about a loader that fails silently -- and
	// the command is stronger evidence anyway: it is what the installer writes, what uninstall
	// keys on, and what survives someone renaming the hooks inside the file.
	case asymptoteobserve.HarnessKiro:
		return strings.Contains(text, "--platform kiro") || strings.Contains(text, "--platform=kiro")
	// Matched on the hook command rather than on a custom marker, because goose's hooks.json
	// follows the Open Plugins schema with no extra top-level keys, and the command is the same
	// evidence the installer and uninstall check.
	case "goose":
		return strings.Contains(text, "--platform goose") || strings.Contains(text, "--platform=goose")
	// Two files with two different tells, both matched by one case because both are DeepSeek
	// Harness's -- the Muse Code shape. The hooks file carries the hook command, since Beacon owns
	// it outright; cordis.patch.yml carries neither a command nor a Beacon marker, because Beacon
	// adds one row to a file the user also writes, so it is recognized by the bridge package its
	// row mounts. Matching either is what lets the inventory report a half-install.
	//
	// The bridge package name is safe to match on here in a way a bare marker would not be: it is
	// the plugin specifier the loader resolves, so it cannot be edited to something else and still
	// work. A user who mounts the bridge themselves would match too -- which is correct, since
	// that is a live route from this runtime into a hooks file.
	//
	// A patch layer that mounts the bridge by path (a Nix store path names no package) is
	// recognized by the hooks file it points the bridge at, which is Beacon's.
	case asymptoteobserve.HarnessDeepSeek:
		return strings.Contains(text, "--platform dsh") || strings.Contains(text, "--platform=dsh") ||
			strings.Contains(text, "@deepseek-ai/dsh-hooks-claude-code") ||
			strings.Contains(text, "beacon-endpoint-hooks.json")
	// Matched on the hook command rather than on the comment Beacon writes above its block, and
	// here that is not a preference between two working options: Kimi Code's legacy migration
	// from `kimi-cli` rewrites this file by serializing the merged config, which keeps the
	// `[[hooks]]` entries and drops every comment in the document. A marker-based tell would
	// report "not managed" on any machine that had been through that upgrade, for an install that
	// is still running.
	case asymptoteobserve.HarnessKimiCode:
		return strings.Contains(text, "--platform kimi") || strings.Contains(text, "--platform=kimi")
	// Cortex Code's hooks.json and project settings.json carry the person's own hooks too; only
	// Beacon's hook command marks them managed.
	case asymptoteobserve.HarnessCortexCode:
		return strings.Contains(text, "--platform cortex") || strings.Contains(text, "--platform=cortex")
	// Auggie's settings.json is the user's whole settings; only Beacon's hook command marks it
	// managed.
	case asymptoteobserve.HarnessAuggie:
		return strings.Contains(text, "--platform auggie") || strings.Contains(text, "--platform=auggie")
	// Vibe's hooks.toml can hold other tools' hooks too; only Beacon's hook command marks it managed.
	case "mistral_vibe":
		return strings.Contains(text, "--platform mistral_vibe") || strings.Contains(text, "--platform=mistral_vibe")
	// Matched on the hook command, as Qwen's and Kimi's are: Beacon merges into Junie's own
	// config.json and has no file of its own there to stamp.
	case asymptoteobserve.HarnessJunieCLI:
		return strings.Contains(text, "--platform junie") || strings.Contains(text, "--platform=junie")
	}
	if item.runtime == asymptoteobserve.HarnessClaudeCode || item.runtime == asymptoteobserve.HarnessCodexCLI {
		if strings.Contains(text, "OTEL_EXPORTER_OTLP_ENDPOINT") && localEndpointText(text) {
			return true
		}
	}
	if item.runtime == asymptoteobserve.HarnessGeminiCLI && strings.Contains(text, "otlpEndpoint") && localEndpointText(text) {
		return true
	}
	if item.runtime == asymptoteobserve.HarnessVSCodeCopilot &&
		(strings.Contains(text, "github.copilot.chat.otel.otlpEndpoint") || strings.Contains(text, "chat.agentHost.otel.otlpEndpoint")) &&
		localEndpointText(text) {
		return true
	}
	if item.runtime == asymptoteobserve.HarnessFactory {
		if ep := shellExportValue(text, "OTEL_TELEMETRY_ENDPOINT"); ep != "" && localEndpointText(ep) {
			return true
		}
	}
	if item.runtime == asymptoteobserve.HarnessCopilotCLI && copilotOTELEnabled(text) {
		return true
	}
	return false
}

func copilotOTELEnabled(text string) bool {
	enabled := shellExportValue(text, "COPILOT_OTEL_ENABLED")
	if !truthyValue(enabled) {
		return false
	}
	endpoint := shellExportValue(text, "COPILOT_OTEL_ENDPOINT")
	if endpoint == "" {
		endpoint = shellExportValue(text, "OTEL_EXPORTER_OTLP_ENDPOINT")
	}
	if endpoint == "" {
		return false
	}
	return localEndpointText(endpoint)
}

func shellExportValue(text, key string) string {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		if !strings.HasPrefix(line, key+"=") {
			continue
		}
		value := strings.TrimSpace(strings.TrimPrefix(line, key+"="))
		return strings.Trim(value, `"'`)
	}
	return ""
}

func truthyValue(value string) bool {
	normalized := strings.ToLower(strings.TrimSpace(value))
	return normalized == "true" || normalized == "1"
}

func localEndpointText(text string) bool {
	return strings.Contains(text, "127.0.0.1") || strings.Contains(text, "localhost")
}

// The three hashes below are correlation identifiers, not credential digests. They exist so two
// snapshots of the same machine can be compared -- did this config file move, is this the same MCP
// server as last run -- without the event carrying the operator's directory layout around with it.
// A password hash has the opposite job: it must survive an attacker who holds the digest, which is
// what makes bcrypt/scrypt/Argon2 and their work factors the right tool there. Nothing here is a
// credential, so a fast hash is the correct one, and deliberately so: these values are recomputed
// for every path, name, and file on every scheduled scan.
//
// Callers are responsible for what they pass. Every input today is a filesystem path, a server or
// command name, a timestamp, or a whole config file's bytes. A secret value must not be hashed
// here -- a digest over one short, low-entropy secret is a lookup table away from the secret
// itself -- so route anything that may hold a secret through redactStructured first, the way
// serverFromDefinition does. Secret-looking keys are stripped by asymptoteobserve.IsSecretKeyName.

func hashString(value string) string {
	if value == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(value))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func hashBytes(value []byte) string {
	sum := sha256.Sum256(value)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func canonicalHash(value interface{}) string {
	data, err := json.Marshal(value)
	if err != nil {
		return hashString(fmt.Sprint(value))
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func errReason(err error) string {
	if err == nil {
		return ""
	}
	if os.IsNotExist(err) {
		return "not found"
	}
	if os.IsPermission(err) {
		return "permission denied"
	}
	return err.Error()
}
