package asymptoteobserve

import (
	"strings"
	"testing"
)

// Text is sent when it is a label under a key known to hold one, or an id or a number under a key
// that names one. The key alone is not enough: content under an id's or a measurement's key, or a
// long or many-lined value under a label's, is not sent, and neither is anything under a key Beacon
// does not know.
func TestOTLPLabel(t *testing.T) {
	for _, tc := range []struct {
		key, text string
		want      bool
	}{
		{"model", "claude-sonnet-5", true},
		{"Tool_Name", "mcp__github__get_issue", true},
		{"terminal.type", "codex-tui/0.164.0 (Mac OS 15.6.1; arm64) iTerm.app/3.6.5", true},
		{"vcs.repository.url.full", "https://github.com/example-org/example-repo", true},
		{"model", strings.Repeat("a", maxOTLPLabel+1), false},
		{"model", "one\ntwo", false},

		{"conversation.id", "019a17e0-efe2-7ae3-b558-d333b8e7ce96", true},
		{"an_id_from_next_year.id", "msg_01a299ac", true},
		{"plugin_id", "review@official", true},
		{"some_id", "deploy the build", false},
		{"some_id", "/repo/.env", false},

		{"duration_ms", "52", true},
		{"cost_usd", "0.0213", true},
		{"input_token_count", "1200", true},
		{"num_non_blocking_error", "2", true},
		{"num_non_blocking_error", "two", false},
		{"duration_ms", "4821 is the door code", false},
		{"output", "4821", false},
		{"prompt", "42", false},

		{"success", "true", true},
		{"prompt", "", true},
		{"prompt", "yes", false},
		{"error", "ENOENT", false},
		{"file_path", "main.go", false},
		{"id_card", "x", false},
	} {
		if got := OTLPLabel(tc.key, tc.text); got != tc.want {
			t.Errorf("OTLPLabel(%q, %.40q) = %v, want %v", tc.key, tc.text, got, tc.want)
		}
	}
}

// A name is written with identifier bytes alone. Text without a space is not a name for that: a
// sentence in a language that writes none, a path, a URL and JSON are all redacted.
func TestOTLPName(t *testing.T) {
	for text, want := range map[string]bool{
		"": true, "claude_code.tool": true, "tool.output": true, "PreToolUse:Write": true, "2.1.340": true, "INFO": true,
		"use the key": false, "部署到生产环境": false, "déployer": false, "/home/u/.aws/credentials": false,
		"https://example.com/?q=x": false, `{"prompt":"x"}`: false, "a\u00a0b": false, "a\nb": false,
		strings.Repeat("a", maxOTLPLabel+1): false,
	} {
		if got := OTLPName(text); got != want {
			t.Errorf("OTLPName(%.40q) = %v, want %v", text, got, want)
		}
	}
}
