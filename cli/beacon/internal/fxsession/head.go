package fxsession

import (
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// Head is what the start of a session's events log records about it.
type Head struct {
	Workspace   string
	FirstPrompt string
}

// ReadHead reads where an fx session started and its first prompt from the start of its events
// log. fx commits a whole turn, prompt included, as one line, so the first prompt is near the top;
// a line up to MaxFrameBytes is read whole.
func ReadHead(path string) Head {
	var head Head
	sessionsync.ScanHeadFile(path, MaxFrameBytes, func(line []byte) bool {
		event, err := DecodeEnvelope(line)
		if err != nil {
			return false
		}
		if started := event.SessionStarted; started != nil && head.Workspace == "" {
			head.Workspace = asymptoteobserve.FirstNonEmpty(started.WorkspaceRoot.String(), started.OriginWorkspaceRoot.String())
		}
		if turn := event.TurnCommitted; turn != nil && turn.Turn.User != nil {
			head.FirstPrompt = turn.Turn.User.Text.String()
		}
		return head.FirstPrompt != ""
	})
	return head
}
