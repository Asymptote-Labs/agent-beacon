// Package pisession describes Pi to the shared Pi-format collector (piformat): where Pi keeps its
// transcripts and how its events are named.
package pisession

import "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/piformat"

const Harness = "pi_cli"

// Runtime is Pi. Its agent directory is ~/.pi/agent, or PI_CODING_AGENT_DIR, and it keeps every
// transcript under sessions.
var Runtime = piformat.Runtime{
	Harness: Harness,
	Name:    "Pi",
	RawKey:  "pi",
	IDNamespace: [16]byte{
		0x30, 0xa5, 0xe5, 0x5d, 0x8e, 0x20, 0x49, 0x24,
		0x9f, 0x81, 0x15, 0xb7, 0x59, 0x2a, 0x4f, 0x0d,
	},
	StateFile:   "pi.json",
	AgentDirEnv: "PI_CODING_AGENT_DIR",
	HomeDir:     ".pi",
}
