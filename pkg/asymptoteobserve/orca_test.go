package asymptoteobserve

import (
	"encoding/json"
	"strings"
	"testing"
)

// orcaSecrets are the tokens Orca puts in the environment beside its markers; none may reach an
// event.
var orcaSecrets = map[string]string{
	"ORCA_AGENT_HOOK_TOKEN":          "hook-secret-1",
	"ORCA_AGENT_SESSION_SPAWN_TOKEN": "spawn-secret-2",
	"ORCA_AGENT_SESSION_TOOL_TOKEN":  "tool-secret-3",
	"ORCA_MCP_TOKEN":                 "mcp-secret-4",
	"ORCA_BOT_TOOLS_TOKEN":           "bot-secret-5",
	"ORCA_AGENT_TEAMS_TOKEN":         "teams-secret-6",
	"ORCA_PAIRING_CODE":              "pairing-secret-7",
	"ORCA_REMOTE_PAIRING":            "remote-secret-8",
	"ORCA_AGENT_LAUNCH_TOKEN":        "launch-secret-9",
	"ORCA_PROVIDER_TREE":             "tree-secret-10",
}

func TestOrcaUserAgent(t *testing.T) {
	for name, tc := range map[string]struct {
		env  map[string]string
		want *UserAgentInfo
	}{
		"outside Orca":       {map[string]string{"TERM_PROGRAM": "iTerm.app", "TERM_PROGRAM_VERSION": "3.5"}, nil},
		"Orca tokens alone":  {map[string]string{"ORCA_MCP_TOKEN": "x"}, nil},
		"another entrypoint": {map[string]string{"CLAUDE_CODE_ENTRYPOINT": "cli"}, nil},
		"terminal pane":      {map[string]string{"TERM_PROGRAM": "Orca", "TERM_PROGRAM_VERSION": "1.4.2"}, &UserAgentInfo{Name: "Orca", Version: "1.4.2"}},
		"terminal, any case": {map[string]string{"TERM_PROGRAM": " orca "}, &UserAgentInfo{Name: "Orca"}},
		"app version wins":   {map[string]string{"TERM_PROGRAM": "Orca", "TERM_PROGRAM_VERSION": "1.4.2", "ORCA_APP_VERSION": "1.5.0"}, &UserAgentInfo{Name: "Orca", Version: "1.5.0"}},
		"WSL pane":           {map[string]string{"ORCA_PANE_KEY": "pane-1", "ORCA_APP_VERSION": "1.5.0"}, &UserAgentInfo{Name: "Orca", Version: "1.5.0"}},
		"agent teams pane":   {map[string]string{"ORCA_AGENT_PANE": "pane-1"}, &UserAgentInfo{Name: "Orca"}},
		// Pane keys a process merely inherited: another program hosts the agent now.
		"editor opened from a pane": {map[string]string{"ORCA_PANE_KEY": "pane-1", "TERM_PROGRAM": "vscode"}, nil},
		"tmux started in a pane":    {map[string]string{"ORCA_AGENT_PANE": "pane-1", "TERM_PROGRAM": "tmux"}, nil},
		"native chat":               {map[string]string{"ORCA_STRUCTURED_SESSION": "1", "ORCA_APP_VERSION": "1.5.0"}, &UserAgentInfo{Name: "Orca", Version: "1.5.0"}},
		"Claude native chat":        {map[string]string{"CLAUDE_CODE_ENTRYPOINT": "ORCA"}, &UserAgentInfo{Name: "Orca"}},
		"another terminal version":  {map[string]string{"ORCA_STRUCTURED_SESSION": "1", "TERM_PROGRAM": "vscode", "TERM_PROGRAM_VERSION": "1.99"}, &UserAgentInfo{Name: "Orca"}},
		"version bounded":           {map[string]string{"ORCA_STRUCTURED_SESSION": "1", "ORCA_APP_VERSION": strings.Repeat("9", 200)}, &UserAgentInfo{Name: "Orca", Version: strings.Repeat("9", orcaVersionLimit-15) + truncatedMark}},
	} {
		t.Run(name, func(t *testing.T) {
			env := map[string]string{}
			for key, value := range orcaSecrets {
				env[key] = value
			}
			for key, value := range tc.env {
				env[key] = value
			}
			got := OrcaUserAgent(func(key string) string { return env[key] })
			if (got == nil) != (tc.want == nil) || got != nil && *got != *tc.want {
				t.Fatalf("OrcaUserAgent = %#v, want %#v", got, tc.want)
			}
			encoded, _ := json.Marshal(got)
			for _, secret := range orcaSecrets {
				if strings.Contains(string(encoded), secret) {
					t.Fatalf("OrcaUserAgent = %s carries a token from the environment", encoded)
				}
			}
		})
	}
}

func TestIsOrcaCodexOriginator(t *testing.T) {
	for originator, want := range map[string]bool{
		"orca_desktop": true, "Orca_Desktop": true, " orca_desktop ": true,
		"Codex_Desktop": false, "codex-tui": false, "orca": false, "": false,
	} {
		if got := IsOrcaCodexOriginator(originator); got != want {
			t.Errorf("IsOrcaCodexOriginator(%q) = %t, want %t", originator, got, want)
		}
	}
}
