package piformat

import (
	"encoding/json"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
)

// ReadFirstPrompt returns the first thing a person typed in a transcript, read from its head
// through the decoders the collector maps it with: the first text of the first user message.
func ReadFirstPrompt(path string) string {
	var prompt string
	sessionsync.ScanHeadFile(path, sessionsync.HeadLineBytes, func(line []byte) bool {
		var entry map[string]interface{}
		if json.Unmarshal(line, &entry) != nil || stringValue(entry["type"]) != "message" {
			return false
		}
		message, _ := entry["message"].(map[string]interface{})
		if strings.ToLower(stringValue(message["role"])) != "user" {
			return false
		}
		if found := texts(message["content"]); len(found) > 0 {
			prompt = strings.TrimSpace(found[0])
		}
		return prompt != ""
	})
	return prompt
}
