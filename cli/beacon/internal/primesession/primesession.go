// Package primesession describes Prime Agent, a Pi fork, to the shared Pi-format collector
// (piformat): where it keeps its transcripts and how its events are named.
package primesession

import (
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/piformat"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

const Harness = asymptoteobserve.HarnessPrimeAgent

// Runtime is Prime Agent. Its agent directory is ~/.prime/agent, or PRIME_AGENT_CODING_AGENT_DIR,
// and it keeps the transcripts of the subagents it spawns under session-artifacts, beside its
// sessions.
var Runtime = piformat.Runtime{
	Harness: Harness,
	Name:    asymptoteobserve.HarnessDisplayName(Harness),
	RawKey:  "prime",
	IDNamespace: [16]byte{
		0x8f, 0x89, 0x37, 0x12, 0xbb, 0x46, 0x46, 0xce,
		0xb5, 0xe2, 0x17, 0x96, 0xed, 0x3c, 0xab, 0x11,
	},
	State:           sessionsync.StateLocation{File: "prime.json", SystemFile: "prime-state.json"},
	AgentDirEnv:     "PRIME_AGENT_CODING_AGENT_DIR",
	HomeDir:         ".prime",
	ArtifactsSubdir: "session-artifacts",
}
