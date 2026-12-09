package mcpconnect

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/claudesession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/codexsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/harness"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/hermessession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/jsonc"
)

// ServerName is the name Beacon registers the Beacon Cloud MCP server under in every harness.
// The local stdio server `beacon mcp serve` is "beacon"; the two names differ so neither entry
// overwrites the other.
const ServerName = "beacon-managed"

// TokenPage is where a person creates a personal Beacon Cloud MCP token.
const TokenPage = "beacon.sh → Dashboard → MCP Access"

// vscodeInputID names the VS Code input variable that holds a token in token mode.
const vscodeInputID = "beacon-managed-token"

// ompMCPSchema is the $schema Oh My Pi writes at the top of every mcp.json it creates or saves.
// A file Beacon creates starts with the same line, so it reads as one Oh My Pi made, and a later
// save by Oh My Pi leaves nothing behind that disconnect would not recognize as Beacon's.
const ompMCPSchema = "https://raw.githubusercontent.com/can1357/oh-my-pi/main/packages/coding-agent/src/config/mcp-schema.json"

// AuthMode is how a harness authenticates to Beacon Cloud MCP.
type AuthMode string

const (
	// AuthOAuth writes only the URL. The harness finds the authorization server from the MCP
	// server's 401 challenge, registers itself, and signs the user in in a browser. Beacon
	// writes no secret.
	AuthOAuth AuthMode = "oauth"
	// AuthTokenEnv writes a reference to an environment variable (or, for VS Code, a prompted
	// input) that holds a personal MCP token. The token value is never written.
	AuthTokenEnv AuthMode = "token-env"
	// AuthToken is an entry that carries a header written outside Beacon, which may hold a
	// token value. Beacon reports the mode and never reads the value out.
	AuthToken AuthMode = "token"
	// AuthManual means Beacon writes nothing and prints the steps instead.
	AuthManual AuthMode = "manual"
)

type configFormat int

const (
	formatJSON configFormat = iota
	formatTOML
)

// Target is one harness Beacon can register the server in, or print the steps for.
type Target struct {
	// Name is the harness's canonical discovery name (internal/endpoint/harness).
	Name        string
	DisplayName string
	// Aliases are the extra spellings --harness accepts, after normalization.
	Aliases []string

	// Automatic targets have a config Beacon writes. The rest are manual.
	Automatic bool

	format    configFormat
	path      func(home string) (string, error)
	container []string // path to the object holding servers, e.g. ["mcpServers"]
	entry     func(url, tokenEnv string) jsonc.Ordered
	// skeleton is the content of a config Beacon creates, besides the server entry.
	skeleton jsonc.Ordered
	// cli names a CLI whose own `mcp add`/`mcp remove` Beacon prefers when it is on PATH.
	cli string
	// vscodeInputs is set for VS Code, whose token mode uses a prompted input.
	vscodeInputs bool
	// strictJSON is set for a harness that parses its config as plain JSON and ignores a file
	// with comments or trailing commas: Beacon neither edits such a file nor writes one.
	strictJSON bool
	// switchable is set for a harness that turns a server off with an `enabled` key inside its
	// entry. That key is the person's: connect keeps its value whenever it writes the entry.
	switchable bool

	oauthNext string
	tokenNext string // may contain %s for the variable name

	// manual renders the steps for a manual target.
	manual func(url string) string
	// manualOwnsIntro is set when manual's text says itself how to authenticate, so ManualSteps
	// does not open it with the token page.
	manualOwnsIntro bool
	// statusPath is set for a manual target whose config `beacon mcp status` may read (never
	// write), so status can say whether the server is configured there.
	statusPath func(home string) (string, error)
	// statusURLKeys are the keys of a manual target's entry that hold its URL, in order.
	statusURLKeys []string
}

// Targets is the catalog: every harness Beacon knows how to connect, automatic first.
func Targets() []Target {
	return []Target{
		{
			Name: "claude_code", DisplayName: "Claude Code", Aliases: []string{"claude", "claude-code"},
			Automatic: true, format: formatJSON, path: claudeConfigPath, container: []string{"mcpServers"},
			cli: "claude",
			entry: func(url, tokenEnv string) jsonc.Ordered {
				e := jsonc.Ordered{{Key: "type", Value: "http"}, {Key: "url", Value: url}}
				if tokenEnv != "" {
					e = append(e, jsonc.Field{Key: "headers", Value: jsonc.Ordered{{Key: "Authorization", Value: "Bearer ${" + tokenEnv + "}"}}})
				}
				return e
			},
			oauthNext: "In Claude Code, run /mcp, choose " + ServerName + ", and sign in.",
			tokenNext: "Set %s in the environment Claude Code starts from.",
		},
		{
			Name: "codex_cli", DisplayName: "Codex CLI", Aliases: []string{"codex", "codex-cli"},
			Automatic: true, format: formatTOML, path: codexConfigPath, container: []string{"mcp_servers"},
			switchable: true,
			entry: func(url, tokenEnv string) jsonc.Ordered {
				e := jsonc.Ordered{{Key: "url", Value: url}}
				if tokenEnv != "" {
					e = append(e, jsonc.Field{Key: "bearer_token_env_var", Value: tokenEnv})
				}
				return e
			},
			oauthNext: "Run `codex mcp login " + ServerName + "`.",
			tokenNext: "Set %s in the environment Codex starts from.",
		},
		{
			Name: "cursor", DisplayName: "Cursor", Aliases: []string{"cursor"},
			Automatic: true, format: formatJSON, path: homePath(".cursor", "mcp.json"), container: []string{"mcpServers"},
			entry: func(url, tokenEnv string) jsonc.Ordered {
				e := jsonc.Ordered{{Key: "url", Value: url}}
				if tokenEnv != "" {
					e = append(e, jsonc.Field{Key: "headers", Value: jsonc.Ordered{{Key: "Authorization", Value: "Bearer ${env:" + tokenEnv + "}"}}})
				}
				return e
			},
			oauthNext: "In Cursor Settings → MCP, find " + ServerName + " (marked \"Needs login\") and sign in.",
			tokenNext: "Set %s in the environment Cursor starts from.",
		},
		{
			Name: "vscode", DisplayName: "VS Code", Aliases: []string{"vscode", "vs-code", "code"},
			Automatic: true, format: formatJSON, path: vscodeMCPPath, container: []string{"servers"},
			vscodeInputs: true,
			entry: func(url, tokenEnv string) jsonc.Ordered {
				e := jsonc.Ordered{{Key: "type", Value: "http"}, {Key: "url", Value: url}}
				if tokenEnv != "" {
					e = append(e, jsonc.Field{Key: "headers", Value: jsonc.Ordered{{Key: "Authorization", Value: "Bearer ${input:" + vscodeInputID + "}"}}})
				}
				return e
			},
			oauthNext: "In VS Code, run \"MCP: List Servers\", start " + ServerName + ", and sign in.",
			tokenNext: "VS Code asks for the token the first time " + ServerName + " starts and keeps it in its secret storage; it does not read %s.",
		},
		{
			Name: "gemini_cli", DisplayName: "Gemini CLI", Aliases: []string{"gemini", "gemini-cli"},
			Automatic: true, format: formatJSON, path: func(home string) (string, error) { return harness.GeminiSettingsPath(home), nil }, container: []string{"mcpServers"},
			entry: func(url, tokenEnv string) jsonc.Ordered {
				e := jsonc.Ordered{{Key: "url", Value: url}, {Key: "type", Value: "http"}}
				if tokenEnv != "" {
					e = append(e, jsonc.Field{Key: "headers", Value: jsonc.Ordered{{Key: "Authorization", Value: "Bearer ${" + tokenEnv + "}"}}})
				}
				return e
			},
			oauthNext: "In Gemini CLI, run /mcp auth " + ServerName + ". Gemini CLI loads MCP servers only in trusted folders.",
			tokenNext: "Set %s in the environment Gemini CLI starts from. Gemini CLI loads MCP servers only in trusted folders.",
		},
		{
			Name: "opencode", DisplayName: "OpenCode", Aliases: []string{"opencode", "open-code"},
			Automatic: true, format: formatJSON, path: opencodeConfigPath, container: []string{"mcp"},
			switchable: true,
			skeleton:   jsonc.Ordered{{Key: "$schema", Value: "https://opencode.ai/config.json"}},
			entry: func(url, tokenEnv string) jsonc.Ordered {
				e := jsonc.Ordered{{Key: "type", Value: "remote"}, {Key: "url", Value: url}, {Key: "enabled", Value: true}}
				if tokenEnv != "" {
					e = append(e, jsonc.Field{Key: "oauth", Value: false}, jsonc.Field{Key: "headers", Value: jsonc.Ordered{{Key: "Authorization", Value: "Bearer {env:" + tokenEnv + "}"}}})
				}
				return e
			},
			oauthNext: "Run `opencode mcp auth " + ServerName + "`.",
			tokenNext: "Set %s in the environment OpenCode starts from.",
		},
		{
			Name: "omp", DisplayName: "Oh My Pi", Aliases: []string{"omp", "oh-my-pi", "ohmypi"},
			Automatic: true, format: formatJSON, path: ompMCPConfigPath, container: []string{"mcpServers"},
			skeleton:   jsonc.Ordered{{Key: "$schema", Value: ompMCPSchema}},
			strictJSON: true, switchable: true,
			entry: func(url, tokenEnv string) jsonc.Ordered {
				e := jsonc.Ordered{{Key: "type", Value: "http"}, {Key: "url", Value: url}}
				if tokenEnv != "" {
					e = append(e, jsonc.Field{Key: "headers", Value: jsonc.Ordered{{Key: "Authorization", Value: "Bearer ${" + tokenEnv + "}"}}})
				}
				return e
			},
			oauthNext: "In Oh My Pi, run /mcp reauth " + ServerName + " and sign in. Until then it reports " + ServerName + " as failing to connect.",
			tokenNext: "Set %s in the environment Oh My Pi starts from.",
		},

		// Manual targets: no MCP OAuth support Beacon has confirmed, so Beacon writes nothing
		// and prints the steps. The snippets follow each runtime's documentation.
		{
			Name: "copilot_cli", DisplayName: "GitHub Copilot CLI", Aliases: []string{"copilot", "copilot-cli", "github-copilot-cli"},
			manual: func(url string) string {
				return "copilot mcp add --transport http " + ServerName + " " + url + " --header \"Authorization: Bearer <token>\""
			},
		},
		{
			Name: "cline", DisplayName: "Cline", Aliases: []string{"cline"},
			manual: func(url string) string {
				return "In Cline → MCP Servers → Configure, add to cline_mcp_settings.json:\n" +
					jsonSnippet("mcpServers", jsonc.Ordered{{Key: "type", Value: "streamableHttp"}, {Key: "url", Value: url}, {Key: "headers", Value: bearerPlaceholder()}})
			},
		},
		{
			Name: "kiro", DisplayName: "Kiro", Aliases: []string{"kiro", "kiro-ide", "kiro-cli"},
			manual: func(url string) string {
				return "Add to ~/.kiro/settings/mcp.json:\n" +
					jsonSnippet("mcpServers", jsonc.Ordered{{Key: "url", Value: url}, {Key: "headers", Value: bearerPlaceholder()}})
			},
		},
		{
			Name: "devin-desktop", DisplayName: "Devin Desktop", Aliases: []string{"devin-desktop", "windsurf"},
			manual: func(url string) string {
				return "Add to ~/.codeium/windsurf/mcp_config.json:\n" +
					jsonSnippet("mcpServers", jsonc.Ordered{{Key: "serverUrl", Value: url}, {Key: "headers", Value: bearerPlaceholder()}})
			},
		},
		{
			Name: "qwen_code", DisplayName: "Qwen Code", Aliases: []string{"qwen", "qwen-code"},
			manual: func(url string) string {
				return "Add to ~/.qwen/settings.json:\n" +
					jsonSnippet("mcpServers", jsonc.Ordered{{Key: "httpUrl", Value: url}, {Key: "headers", Value: bearerPlaceholder()}})
			},
		},
		{
			Name: "factory", DisplayName: "Factory Droid", Aliases: []string{"factory", "droid"},
			manual: func(url string) string {
				return "droid mcp add " + ServerName + " " + url + " --type http --header \"Authorization: Bearer <token>\""
			},
		},
		{
			Name: "hermes", DisplayName: "Hermes Agent", Aliases: []string{"hermes", "hermes-agent"},
			manual: func(url string) string {
				return "Add to " + hermesConfigHint() + ":\n" +
					"mcp_servers:\n  " + ServerName + ":\n    url: " + url + "\n    headers:\n      Authorization: \"Bearer <token>\""
			},
		},
		{
			Name: "kimi_code", DisplayName: "Kimi Code", Aliases: []string{"kimi", "kimi-code"},
			manual: func(url string) string {
				return "kimi mcp add --transport http " + ServerName + " " + url + " --header \"Authorization: Bearer <token>\""
			},
		},
		{
			// Antigravity CLI signs in to a remote MCP server with OAuth (dynamic client
			// registration) from its own /mcp manager, which Beacon cannot drive, so connect writes
			// nothing and status only reads the global config. Source:
			// https://antigravity.google/docs/mcp?tab=cli
			Name: "antigravity_cli", DisplayName: "Antigravity CLI", Aliases: []string{"antigravity", "antigravity-cli"},
			manualOwnsIntro: true,
			manual: func(url string) string {
				return "Add to ~/.gemini/config/mcp_config.json (or a workspace's .agents/mcp_config.json):\n" +
					jsonSnippet("mcpServers", jsonc.Ordered{{Key: "serverUrl", Value: url}}) + "\n" +
					antigravityOAuthNext + "\n" +
					"Without OAuth: create a token at " + TokenPage + " (or with `beacon mcp token create`) and add\n" +
					"\"headers\": {\"Authorization\": \"Bearer <token>\"} to the entry. Antigravity does not expand\n" +
					"variables in this file, so the token is stored in it as written."
			},
			statusPath:    homePath(".gemini", "config", "mcp_config.json"),
			statusURLKeys: []string{"serverUrl", "url"},
			oauthNext:     antigravityOAuthNext,
		},
	}
}

// antigravityOAuthNext is the sign-in Antigravity CLI documents for a remote MCP server.
const antigravityOAuthNext = "Then in Antigravity CLI (agy) run /mcp, select " + ServerName + " (marked [Auth Needed]), choose\n" +
	"Authenticate, finish the sign-in in the browser and paste the authorization code into the terminal."

func bearerPlaceholder() jsonc.Ordered {
	return jsonc.Ordered{{Key: "Authorization", Value: "Bearer <token>"}}
}

func jsonSnippet(container string, entry jsonc.Ordered) string {
	doc := jsonc.Ordered{{Key: container, Value: jsonc.Ordered{{Key: ServerName, Value: entry}}}}
	return strings.TrimRight(jsonc.NewDocument(doc, ""), "\n")
}

// NormalizeKey folds a harness spelling the way `beacon endpoint` target names are folded.
func NormalizeKey(name string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(name)), "_", "-")
}

// Lookup finds a target by its canonical name or an alias.
func Lookup(name string) (Target, bool) {
	key := NormalizeKey(name)
	if key == "" {
		return Target{}, false
	}
	for _, t := range Targets() {
		if NormalizeKey(t.Name) == key {
			return t, true
		}
		for _, alias := range t.Aliases {
			if NormalizeKey(alias) == key {
				return t, true
			}
		}
	}
	return Target{}, false
}

// ConfigPath is the file an automatic target's entry lives in.
func (t Target) ConfigPath(home string) (string, error) {
	if !t.Automatic {
		return "", errors.New("manual target has no config Beacon writes")
	}
	return t.path(home)
}

func homePath(parts ...string) func(string) (string, error) {
	return func(home string) (string, error) {
		return filepath.Join(append([]string{home}, parts...)...), nil
	}
}

// claudeConfigPath is the file `claude mcp add --scope user` writes: claudesession.StateFile, or
// the user's own one from a pane Orca manages (claudesession.InstallStateFile).
func claudeConfigPath(home string) (string, error) {
	path := claudesession.InstallStateFile(home)
	if path == "" {
		return "", errors.New("home directory is empty")
	}
	return path, nil
}

// codexConfigPath resolves CODEX_HOME exactly as Codex and Beacon's session reader do, except that
// a CODEX_HOME Orca injected is passed over for the user's own (codexsession.InstallHomeDir).
func codexConfigPath(home string) (string, error) {
	dir, _, err := codexsession.InstallHomeDir(home)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "config.toml"), nil
}

// hermesConfigHint names the config.yaml a plain `hermes` reads, resolved through HERMES_HOME and
// the active profile as Hermes does. When that fails, it says why instead of naming a file Hermes
// would not read.
func hermesConfigHint() string {
	home, _ := os.UserHomeDir()
	dir, err := hermessession.HomeDir(home)
	if err != nil {
		return "config.yaml in your Hermes home (" + err.Error() + ")"
	}
	return filepath.Join(dir, "config.yaml")
}

// vscodeMCPPath is the user-profile mcp.json, next to the settings.json VS Code discovery uses.
func vscodeMCPPath(string) (string, error) {
	settings, err := harness.VSCodeUserSettingsPath()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(settings), "mcp.json"), nil
}

// opencodeConfigPath picks the global config OpenCode's own `opencode mcp add` writes to: an
// existing opencode.json, else an existing opencode.jsonc, else a new opencode.jsonc. (Checked
// against opencode 1.18: with both files present it writes opencode.json.)
func opencodeConfigPath(home string) (string, error) {
	dir, err := hooks.OpenCodeConfigDir(home)
	if err != nil {
		return "", err
	}
	for _, name := range []string{"opencode.json", "opencode.jsonc"} {
		if info, err := os.Stat(filepath.Join(dir, name)); err == nil && !info.IsDir() {
			return filepath.Join(dir, name), nil
		}
	}
	return filepath.Join(dir, "opencode.jsonc"), nil
}

// ompMCPConfigPath is the user-level mcp.json of the active Oh My Pi profile, the file its own
// `/mcp add` writes at user level.
func ompMCPConfigPath(home string) (string, error) {
	dir, err := hooks.OmpAgentDirForHome(home)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "mcp.json"), nil
}

// NextStep is what the person does after connect for an automatic target.
func (t Target) NextStep(auth AuthMode, tokenEnv string) string {
	if auth == AuthTokenEnv {
		if strings.Contains(t.tokenNext, "%s") {
			return fmt.Sprintf(t.tokenNext, tokenEnv)
		}
		return t.tokenNext
	}
	return t.oauthNext
}

// ManualSteps is what the person does by hand for a manual target.
func (t Target) ManualSteps(url string) string {
	if t.manual == nil {
		return ""
	}
	if t.manualOwnsIntro {
		return t.manual(url)
	}
	return "Create a token at " + TokenPage + ", then:\n" + t.manual(url)
}
