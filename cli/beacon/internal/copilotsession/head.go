package copilotsession

import (
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/jsonmap"
)

// Head is what the start of a session log records about its session.
type Head struct {
	CWD         string
	Branch      string
	FirstPrompt string
}

// ReadHead reads where a session started, its git branch and its first prompt from the start of
// its events.jsonl, through the decoders the collector maps the log with, so a listing and the
// synced events agree on them. A missing or unreadable file yields an empty Head.
func ReadHead(path string) Head {
	var head Head
	sessionsync.ScanHeadFile(path, sessionsync.HeadLineBytes, func(line []byte) bool {
		record, err := decodeRecord(line, 0)
		if err != nil {
			return false
		}
		switch record.Type {
		case "session.start":
			ctx := jsonmap.FirstMap(record.Data, "context")
			head.CWD = asymptoteobserve.FirstNonEmpty(head.CWD, jsonmap.FirstText(ctx, "cwd", "workingDirectory", "git_root"))
			head.Branch = asymptoteobserve.FirstNonEmpty(head.Branch, jsonmap.FirstText(ctx, "branch"))
		case "user.message":
			head.FirstPrompt = asymptoteobserve.FirstNonBlank(head.FirstPrompt, strings.TrimSpace(jsonmap.FirstTextRaw(record.Data, "content", "transformedContent")))
		}
		return head.FirstPrompt != ""
	})
	return head
}
