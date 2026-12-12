// Package claudesession reads Claude Code's local session transcripts and turns them into
// Beacon endpoint telemetry.
//
// This is an after-the-fact collection path. Claude has already committed the JSONL row before
// Beacon sees it, so every mapped event carries harness.collection_method=poll. That is
// deliberately different from the Claude hook adapter, which observes hooks as they fire and can
// participate in the optional policy seam.
package claudesession

import (
	"encoding/json"
	"fmt"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

const Harness = asymptoteobserve.HarnessClaudeCode

type Entry struct {
	ParentUUID  string `json:"parentUuid,omitempty"`
	IsSidechain bool   `json:"isSidechain,omitempty"`
	PromptID    string `json:"promptId,omitempty"`
	Type        string `json:"type"`
	Subtype     string `json:"subtype,omitempty"`
	UUID        string `json:"uuid,omitempty"`
	Timestamp   string `json:"timestamp,omitempty"`
	UserType    string `json:"userType,omitempty"`
	Entrypoint  string `json:"entrypoint,omitempty"`
	CWD         string `json:"cwd,omitempty"`
	SessionID   string `json:"sessionId,omitempty"`
	Version     string `json:"version,omitempty"`
	GitBranch   string `json:"gitBranch,omitempty"`
	IsMeta      bool   `json:"isMeta,omitempty"`
	// IsCompactSummary marks the user record Claude Code writes after compacting a conversation:
	// the summary the session continues from, which nobody typed.
	IsCompactSummary bool                   `json:"isCompactSummary,omitempty"`
	SourceToolUseID  string                 `json:"sourceToolUseID,omitempty"`
	Message          map[string]interface{} `json:"message,omitempty"`
	Attachment       map[string]interface{} `json:"attachment,omitempty"`
	// ToolUseResult is what Claude Code writes beside message on the user entry carrying a
	// tool_result: the tool's structured result, which for Write says whether it created or
	// updated the file ({"type":"create"|"update",...}).
	ToolUseResult    interface{} `json:"toolUseResult,omitempty"`
	RequestID        string      `json:"requestId,omitempty"`
	AttributionAgent string      `json:"attributionAgent,omitempty"`
	AgentID          string      `json:"agentId,omitempty"`
	// RequestSessionID is set on a record replayed from another session: the session the record
	// was first written in, followed back through every fork. A fork (--fork-session) sets it on
	// the assistant records it copies; /branch on every record.
	RequestSessionID string `json:"requestSessionId,omitempty"`
	// ForkedFrom is set by /branch on every record it copies: the session it was branched from.
	ForkedFrom *ForkOrigin `json:"forkedFrom,omitempty"`
}

// ForkOrigin is where a /branch copy of a record came from.
type ForkOrigin struct {
	SessionID   string `json:"sessionId,omitempty"`
	MessageUUID string `json:"messageUuid,omitempty"`
}

type Record struct {
	Line  int
	Entry Entry
}

type SubagentMeta struct {
	AgentType   string `json:"agentType,omitempty"`
	Description string `json:"description,omitempty"`
	ToolUseID   string `json:"toolUseId,omitempty"`
}

type SessionIndex struct {
	Version      int          `json:"version"`
	Entries      []IndexEntry `json:"entries"`
	OriginalPath string       `json:"originalPath"`
}

type IndexEntry struct {
	SessionID    string `json:"sessionId"`
	FullPath     string `json:"fullPath"`
	FileMtime    int64  `json:"fileMtime"`
	FirstPrompt  string `json:"firstPrompt"`
	Summary      string `json:"summary"`
	MessageCount int    `json:"messageCount"`
	Created      string `json:"created"`
	Modified     string `json:"modified"`
	GitBranch    string `json:"gitBranch"`
	ProjectPath  string `json:"projectPath"`
	IsSidechain  bool   `json:"isSidechain"`
}

func decodeEntry(line []byte) (*Entry, error) {
	var entry Entry
	if err := json.Unmarshal(line, &entry); err != nil {
		return nil, fmt.Errorf("claude session entry: %w", err)
	}
	if entry.Type == "" {
		return nil, fmt.Errorf("claude session entry: missing type")
	}
	return &entry, nil
}
