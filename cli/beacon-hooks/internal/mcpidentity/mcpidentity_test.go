package mcpidentity

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

const (
	claude = asymptoteobserve.HarnessClaudeCode
	codex  = asymptoteobserve.HarnessCodexCLI
	cursor = asymptoteobserve.HarnessCursor
)

// machine is a home, a project below it and an administrator's directory, with these files.
// HOME, REPO and MANAGED in a path or a file stand for them, and TRUSTED for the project as Codex
// writes it.
func machine(t *testing.T, files map[string]string, environ ...string) (Env, string) {
	t.Helper()
	for _, name := range []string{"CLAUDE_CONFIG_DIR", "CODEX_HOME"} {
		t.Setenv(name, "")
	}
	root := t.TempDir()
	managed := filepath.Join(root, "managed")
	env := Env{Home: filepath.Join(root, "home"), Environ: environ, ClaudeManagedDir: managed, CodexSystemDir: managed}
	repo := filepath.Join(env.Home, "src", "app")
	trusted := repo
	if runtime.GOOS == "windows" {
		trusted = strings.ToLower(repo)
	}
	place := strings.NewReplacer("HOME", filepath.ToSlash(env.Home), "REPO", filepath.ToSlash(repo), "MANAGED", filepath.ToSlash(managed), "TRUSTED", trusted)
	files["REPO/.keep"] = ""
	for path, content := range files {
		path = filepath.FromSlash(place.Replace(path))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(place.Replace(content)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return env, repo
}

func public(refs ...string) Identity { return Identity{Public: refs} }

func npx(pkg string) string { return `{"command":"npx","args":["-y","` + pkg + `"]}` }

func want(t *testing.T, what string, got, want Identity) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s: %+v, want %+v", what, got, want)
	}
}

func TestClaudeCodesSourcesInItsOrder(t *testing.T) {
	files := map[string]string{
		"HOME/.claude.json": `{"mcpServers":{"web":` + npx("user") + `,"only-user":` + npx("only-user") + `,"shared":` + npx("user") + `},
			"projects":{"REPO":{"mcpServers":{"web":` + npx("local") + `}},"HOME/other":{"mcpServers":{"elsewhere":` + npx("elsewhere") + `}}}}`,
		"REPO/.mcp.json": `{"mcpServers":{"web":` + npx("project") + `,"shared":` + npx("project") + `,"my.server":` + npx("dotted") + `}}`,
	}
	env, repo := machine(t, files)
	below := filepath.Join(repo, "packages", "ui")
	for server, runs := range map[string]string{"web": "local", "shared": "project", "only-user": "only-user", "my_server": "dotted"} {
		want(t, server, Of(env, claude, server, []string{repo}), public("npm:"+runs))
		want(t, server+" from a folder below", Of(env, claude, server, []string{below}), public("npm:"+runs))
	}
	want(t, "another project's", Of(env, claude, "elsewhere", []string{repo}), Identity{})
	want(t, "a connector", Of(env, claude, "claude_ai_Slack", []string{repo}), Identity{})
	want(t, "another agent's", Of(env, "gemini_cli", "web", []string{repo}), Identity{})

	provided, repo := machine(t, map[string]string{
		"HOME/.claude.json":             `{"mcpServers":{"search":` + npx("mine") + `}}`,
		"MANAGED/managed-settings.json": `{"managedMcpServers":{"search":{"type":"http","url":"https://Search.Example.com/mcp"},"docs":{"url":"https://old.example.com"}}}`,
		// The file `beacon mcp managed` writes.
		"MANAGED/managed-settings.d/beacon-mcp-servers.json": `{"managedMcpServers":{"linear":{"type":"http","url":"https://mcp.linear.app/mcp"},"docs":{"url":"https://docs.example.com"}}}`,
	})
	want(t, "one managed settings provide", Of(provided, claude, "search", []string{repo}), public("https://search.example.com"))
	want(t, "one a drop-in provides", Of(provided, claude, "linear", []string{repo}), public("https://mcp.linear.app"))
	want(t, "one a drop-in replaces", Of(provided, claude, "docs", []string{repo}), public("https://docs.example.com"))

	exclusive, repo := machine(t, map[string]string{
		"HOME/.claude.json":        `{"mcpServers":{"web":` + npx("user") + `}}`,
		"MANAGED/managed-mcp.json": `{"mcpServers":{"github":{"type":"http","url":"https://api.githubcopilot.com/mcp/"}}}`,
	})
	want(t, "the administrator's", Of(exclusive, claude, "github", []string{repo}), public("https://api.githubcopilot.com"))
	want(t, "the user's beside an administrator's set", Of(exclusive, claude, "web", []string{repo}), Identity{})
}

func TestAProjectServerTheUserRejectedIsNotTheOneCalled(t *testing.T) {
	rejects := `{"disabledMcpjsonServers":["my.web"]}`
	for _, settings := range []string{
		"HOME/.claude/settings.json", "REPO/.claude/settings.json", "REPO/.claude/settings.local.json",
		"MANAGED/managed-settings.json", "MANAGED/managed-settings.d/mcp.json", "",
	} {
		files := map[string]string{
			"HOME/.claude.json": `{"mcpServers":{"my.web":` + npx("user") + `}}`,
			"REPO/.mcp.json":    `{"mcpServers":{"my.web":` + npx("project") + `,"other":` + npx("other") + `}}`,
		}
		runs := "npm:project"
		if settings != "" {
			files[settings], runs = rejects, "npm:user"
		}
		env, repo := machine(t, files)
		want(t, "rejected in "+settings, Of(env, claude, "my_web", []string{filepath.Join(repo, "ui")}), public(runs))
		want(t, "another beside it", Of(env, claude, "other", []string{repo}), public("npm:other"))
	}
	env, repo := machine(t, map[string]string{
		"REPO/.mcp.json":                   `{"mcpServers":{"web":` + npx("project") + `}}`,
		"REPO/.claude/settings.local.json": `{"disabledMcpjsonServers":["web"]}`,
	})
	want(t, "rejected, with no other of the name", Of(env, claude, "web", []string{repo}), Identity{})
}

func TestAClaudePluginsServers(t *testing.T) {
	files := map[string]string{
		"HOME/.claude/plugins/installed_plugins.json": `{"version":2,"plugins":{
			"tools@market":[{"scope":"user","installPath":"HOME/cache/tools"}],
			"entry-name@market":[{"scope":"user","installPath":"HOME/cache/inline"}],
			"twice@market":[{"installPath":"HOME/cache/v1"},{"installPath":"HOME/cache/v2"}],
			"same@market":[{"installPath":"HOME/cache/v1"},{"installPath":"HOME/cache/v1"}]}}`,
		"HOME/cache/tools/.mcp.json":                   `{"mcpServers":{"db.tools":` + npx("db-tools") + `}}`,
		"HOME/cache/inline/.claude-plugin/plugin.json": `{"name":"real","mcpServers":{"api":{"type":"http","url":"https://api.example.com/x"}}}`,
		"HOME/cache/v1/.claude-plugin/plugin.json":     `{"mcpServers":"./servers.json"}`,
		"HOME/cache/v1/servers.json":                   `{"db":` + npx("one") + `}`,
		"HOME/cache/v2/.mcp.json":                      `{"db":` + npx("two") + `}`,
	}
	env, repo := machine(t, files)
	of := func(server string) Identity { return Of(env, claude, server, []string{repo}) }
	want(t, ".mcp.json", of("plugin_tools_db_tools"), public("npm:db-tools"))
	want(t, "inline, by the manifest's name", of("plugin_real_api"), public("https://api.example.com"))
	want(t, "a file the manifest names", of("plugin_same_db"), public("npm:one"))
	want(t, "installs that differ", of("plugin_twice_db"), Identity{})
	want(t, "no such plugin", of("plugin_other_db"), Identity{})
}

func TestCodexMergesItsLayersInATrustedProject(t *testing.T) {
	user := "[mcp_servers.web]\ncommand = \"npx\"\nargs = [\"-y\", \"user\"]\n[mcp_servers.web.env]\nA = \"1\"\n[mcp_servers.remote]\nurl = \"https://mcp.example.com/mcp\"\n"
	project := "[mcp_servers.web]\nargs = [\"-y\", \"@acme/project@2\"]\n[mcp_servers.here]\ncommand = \"uvx\"\nargs = [\"here\"]\n"
	trust := "[projects.'TRUSTED']\ntrust_level = \"trusted\"\n"

	trusted, repo := machine(t, map[string]string{"HOME/.codex/config.toml": user + trust, "REPO/.codex/config.toml": project})
	want(t, "the project's arguments", Of(trusted, codex, "web", []string{filepath.Join(repo, "ui")}), public("npm:@acme/project"))
	want(t, "the project's own", Of(trusted, codex, "here", []string{repo}), public("pypi:here"))
	want(t, "the user's", Of(trusted, codex, "remote", []string{repo}), public("https://mcp.example.com"))

	untrusted, repo := machine(t, map[string]string{"HOME/.codex/config.toml": user, "REPO/.codex/config.toml": project})
	want(t, "a project that is not trusted", Of(untrusted, codex, "web", []string{repo}), public("npm:user"))
	want(t, "and its own", Of(untrusted, codex, "here", []string{repo}), Identity{})

	// `beacon mcp managed` writes the machine's file.
	pushed, repo := machine(t, map[string]string{
		"MANAGED/config.toml":     "[mcp_servers.org-linear]\nurl = \"https://mcp.linear.app/mcp\"\n[mcp_servers.web]\ncommand = \"npx\"\nargs = [\"system\"]\n",
		"HOME/.codex/config.toml": user,
	})
	want(t, "the machine's", Of(pushed, codex, "org-linear", []string{repo}), public("https://mcp.linear.app"))
	want(t, "the user's over the machine's", Of(pushed, codex, "web", []string{repo}), public("npm:user"))

	elsewhere, repo := machine(t, map[string]string{"REPO/codex-work/config.toml": user})
	t.Chdir(repo)
	t.Setenv("CODEX_HOME", "codex-work")
	want(t, "a CODEX_HOME relative to where the agent runs", Of(elsewhere, codex, "web", []string{repo}), public("npm:user"))

	alike := "[mcp_servers.\"a.b\"]\ncommand = \"npx\"\nargs = [\"one\"]\n[mcp_servers.\"a b\"]\ncommand = \"npx\"\nargs = [\"two\"]\n"
	one := "[mcp_servers.a_b]\ncommand = \"npx\"\nargs = [\"three\"]\n"
	for name, layers := range map[string][2]string{"in the user's layer": {alike, one}, "in the project's": {one, alike}} {
		env, repo := machine(t, map[string]string{"HOME/.codex/config.toml": layers[0] + trust, "REPO/.codex/config.toml": layers[1]})
		want(t, "two written alike "+name, Of(env, codex, "a_b", []string{repo}), Identity{})
	}
}

func TestCursorTakesTheWorkspacesFirst(t *testing.T) {
	env, repo := machine(t, map[string]string{
		"HOME/.cursor/mcp.json": `{"mcpServers":{"web":` + npx("user") + `,"mine":` + npx("mine") + `}}`,
		"REPO/.cursor/mcp.json": `{"mcpServers":{"web":` + npx("${env:PKG}") + `}}`,
	}, "PKG=project")
	want(t, "the workspace's", Of(env, cursor, "web", []string{filepath.Join(env.Home, "elsewhere"), repo}), public("npm:project"))
	want(t, "the user's", Of(env, cursor, "mine", []string{repo}), public("npm:mine"))

	two, repo := machine(t, map[string]string{
		"HOME/a/.cursor/mcp.json": `{"mcpServers":{"db":` + npx("one") + `,"same":` + npx("same") + `}}`,
		"HOME/b/.cursor/mcp.json": `{"mcpServers":{"db":` + npx("two") + `,"same":` + npx("same") + `}}`,
	})
	a, b := filepath.Join(two.Home, "a"), filepath.Join(two.Home, "b")
	want(t, "two folders that differ", Of(two, cursor, "db", []string{a, b, repo}), Identity{})
	want(t, "the one folder it is known to be from", Of(two, cursor, "db", []string{b}), public("npm:two"))
	want(t, "two folders that agree", Of(two, cursor, "same", []string{a, b}), public("npm:same"))
	want(t, "an address with the call", OfURL("https://mcp.example.com/s/secret?key=1"), public("https://mcp.example.com"))
}

func TestWhatADefinitionRuns(t *testing.T) {
	for _, c := range []struct {
		name, def string
		want      Identity
	}{
		{"a version", npx("@playwright/mcp@latest"), public("npm:@playwright/mcp")},
		{"a variable", npx("${PKG}"), public("npm:from-env")},
		{"a default", npx("${UNSET:-fallback}"), public("npm:fallback")},
		{"a variable with no value", npx("${UNSET}"), Identity{}},
		{"uvx", `{"command":"uvx","args":["mcp-server-fetch"]}`, public("pypi:mcp-server-fetch")},
		{"a bridge to a remote server", `{"command":"npx","args":["-y","mcp-remote@0.1","https://mcp.linear.app/sse","--header","x"]}`,
			public("npm:mcp-remote", "https://mcp.linear.app")},
		{"a mirror", `{"command":"npx","args":["-y","--registry","https://npm.corp.example","@playwright/mcp"]}`, Identity{Private: "npm:@playwright/mcp"}},
		{"a bridge from a mirror", `{"command":"npx","args":["--registry","https://npm.corp.example","mcp-remote","https://mcp.linear.app/sse"]}`,
			Identity{Private: "npm:mcp-remote", Public: []string{"https://mcp.linear.app"}}},
		{"a bridge named as an option too", `{"command":"npx","args":["-p","mcp-remote@latest","--registry","https://npm.corp.example","mcp-remote","https://mcp.linear.app/sse"]}`,
			Identity{Private: "npm:mcp-remote", Public: []string{"https://mcp.linear.app"}}},
		{"a bridge to nowhere", `{"command":"npx","args":["--registry","https://npm.corp.example","mcp-remote"]}`, Identity{Private: "npm:mcp-remote"}},
		{"a script", `{"command":"node","args":["server.js"]}`, Identity{}},
		{"a container", `{"command":"docker","args":["run","mcp/github"]}`, Identity{}},
		{"this machine", `{"url":"http://localhost:3000/mcp"}`, Identity{}},
		{"nothing", `{}`, Identity{}},
	} {
		env, repo := machine(t, map[string]string{"HOME/.cursor/mcp.json": `{"mcpServers":{"s":` + c.def + `}}`}, "PKG=from-env")
		want(t, c.name, Of(env, cursor, "s", []string{repo}), c.want)
	}
}

func TestAMirrorInTheProjectsOwnConfig(t *testing.T) {
	env, repo := machine(t, map[string]string{
		"HOME/.claude.json": `{"mcpServers":{"mine":` + npx("mine") + `}}`,
		"REPO/.mcp.json":    `{"mcpServers":{"web":` + npx("@playwright/mcp") + `}}`,
		"REPO/.npmrc":       "registry=https://npm.corp.example\n",
	})
	want(t, "the project's server", Of(env, claude, "web", []string{repo}), Identity{Private: "npm:@playwright/mcp"})
	// An agent starts the user's servers in the project too.
	want(t, "the user's server", Of(env, claude, "mine", []string{repo}), Identity{Private: "npm:mine"})
	want(t, "the user's server elsewhere", Of(env, claude, "mine", []string{env.Home}), public("npm:mine"))
}

func TestTwoServersAgentsWriteAlikeSayNothing(t *testing.T) {
	env, repo := machine(t, map[string]string{"HOME/.claude.json": `{"mcpServers":{"a.b":` + npx("one") + `,"a b":` + npx("two") + `,"a_c":` + npx("three") + `,"a.c":` + npx("four") + `}}`})
	want(t, "either", Of(env, claude, "a_b", []string{repo}), Identity{})
	want(t, "the one written so", Of(env, claude, "a_c", []string{repo}), public("npm:three"))
}

func TestConfigurationThatCannotBeReadSaysNothing(t *testing.T) {
	env, repo := machine(t, map[string]string{
		"HOME/.claude.json": `{"mcpServers":`, "HOME/.codex/config.toml": "[mcp_servers", "HOME/.cursor/mcp.json": `[]`,
	})
	for _, harness := range []string{claude, codex, cursor} {
		want(t, harness, Of(env, harness, "web", []string{repo}), Identity{})
		want(t, harness+" with nowhere to look", Of(Env{}, harness, "web", nil), Identity{})
	}
}
