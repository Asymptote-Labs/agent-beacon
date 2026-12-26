package copilotsession

import (
	"encoding/json"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
)

const (
	Harness       = asymptoteobserve.HarnessCopilotCLI
	StateVersion  = 1
	MaxLineBytes  = 8 * 1024 * 1024
	EventsFile    = "events.jsonl"
	WorkspaceFile = "workspace.yaml"
)

type SessionRef struct {
	ID            string
	Path          string
	Dir           string
	CopilotDir    string
	ModTimeUnixMS int64
	SizeBytes     int64
	Meta          *WorkspaceMeta
}

type WorkspaceMeta struct {
	ID           string `yaml:"id"`
	CWD          string `yaml:"cwd"`
	GitRoot      string `yaml:"git_root"`
	Repository   string `yaml:"repository"`
	Branch       string `yaml:"branch"`
	Name         string `yaml:"name"`
	CreatedAt    string `yaml:"created_at"`
	UpdatedAt    string `yaml:"updated_at"`
	SummaryCount int    `yaml:"summary_count"`
	// ClientName is the program that created the session: "github/cli" for Copilot CLI itself.
	ClientName string `yaml:"client_name"`
}

// vscodeAgentHostClient is the ClientName of VS Code's Agent Host, which runs its chats on the
// Copilot runtime and so keeps them in Copilot CLI's store.
const vscodeAgentHostClient = "vscode-agent-host"

type Record struct {
	Line     int
	ID       string                 `json:"id"`
	ParentID string                 `json:"parentId,omitempty"`
	AgentID  string                 `json:"agentId,omitempty"`
	Time     interface{}            `json:"timestamp,omitempty"`
	Type     string                 `json:"type"`
	Data     map[string]interface{} `json:"data,omitempty"`
	// Checkpoint marks a record of a replay checkpoint "rather than original session history":
	// a journal Copilot continues in a new file opens with a link to its predecessor and a
	// contiguous prefix of checkpoint records restating the session, whose history the
	// predecessor holds as it happened.
	Checkpoint bool `json:"checkpoint,omitempty"`
	// OccurredAt is when an event recorded elsewhere and copied into this session happened, such
	// as a sub-agent's event forwarded to its parent; the envelope timestamp is when the copy was
	// written.
	OccurredAt string          `json:"occurredAt,omitempty"`
	Raw        json.RawMessage `json:"-"`
}

type Stats struct {
	Lines       int
	Decoded     int
	Malformed   int
	PartialTail bool
	FirstError  error
}

type MappedEvent struct {
	DedupID    string
	SourceLine int
	Event      schema.Event
}

type MapOptions struct {
	MinLine            int
	SkipSessionStarted bool
}
