package groksession

import (
	"encoding/json"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
)

// ReadFirstPrompt returns the first thing a person typed in a chat_history.jsonl, read from its
// head through the decoders the collector maps it with: the first user message Grok did not
// synthesize.
func ReadFirstPrompt(path string) string {
	var prompt string
	sessionsync.ScanHeadFile(path, sessionsync.HeadLineBytes, func(line []byte) bool {
		var msg ChatMessage
		if json.Unmarshal(line, &msg) != nil || msg.Type != "user" || msg.SyntheticReason != "" {
			return false
		}
		prompt = strings.TrimSpace(contentText(msg.Content))
		return prompt != ""
	})
	return prompt
}
