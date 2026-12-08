package asymptoteobserve

import "strings"

// OrcaUserAgentName is the user_agent.name of an event recorded while Orca (stablyai/orca, an
// agent IDE) ran the agent, in one of its terminal panes or as one of its native chats. Orca hosts
// a runtime rather than being one, so harness.name stays the agent's own.
const OrcaUserAgentName = "Orca"

// orcaVersionLimit bounds the version taken from Orca's environment.
const orcaVersionLimit = 64

// OrcaUserAgent returns Orca as the user agent when getenv reads an environment Orca set up, and
// nil otherwise. Orca's terminal panes set TERM_PROGRAM=Orca and ORCA_PANE_KEY with its alias
// ORCA_AGENT_PANE (a WSL pane, or a Claude Agent Teams pane, has those without TERM_PROGRAM); a
// native chat sets ORCA_STRUCTURED_SESSION, and CLAUDE_CODE_ENTRYPOINT=orca for Claude. The version
// is ORCA_APP_VERSION, else TERM_PROGRAM_VERSION when TERM_PROGRAM names Orca.
//
// Only these variables are read: Orca's environment also holds tokens (ORCA_AGENT_HOOK_TOKEN,
// ORCA_MCP_TOKEN and others), which must never reach an event.
func OrcaUserAgent(getenv func(string) string) *UserAgentInfo {
	value := func(key string) string { return strings.TrimSpace(getenv(key)) }
	terminal := strings.EqualFold(value("TERM_PROGRAM"), OrcaUserAgentName)
	if !terminal && value("ORCA_STRUCTURED_SESSION") == "" && value("ORCA_AGENT_PANE") == "" &&
		value("ORCA_PANE_KEY") == "" && !strings.EqualFold(value("CLAUDE_CODE_ENTRYPOINT"), "orca") {
		return nil
	}
	version := value("ORCA_APP_VERSION")
	if version == "" && terminal {
		version = value("TERM_PROGRAM_VERSION")
	}
	return &UserAgentInfo{Name: OrcaUserAgentName, Version: CleanString(version, orcaVersionLimit, true)}
}

// IsOrcaCodexOriginator reports whether a Codex originator is Orca's: its native Codex chats run
// codex app-server with the client name "orca_desktop", which Codex reports as the originator,
// verbatim in a rollout and unchanged as an OTLP tag.
func IsOrcaCodexOriginator(originator string) bool {
	return strings.EqualFold(strings.TrimSpace(originator), "orca_desktop")
}
