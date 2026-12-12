package asymptoteobserve

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestContentMarkerDescribesTheOriginalText(t *testing.T) {
	text := "the quick brown fox"
	sum := sha256.Sum256([]byte(text))

	info := ContentMarker(text)
	if info == nil {
		t.Fatal("ContentMarker returned nil for non-empty text")
	}
	if info.Retention != ContentRetentionFull || !info.Included {
		t.Fatalf("marker = %#v, want full/included", info)
	}
	if info.Hash != hex.EncodeToString(sum[:]) {
		t.Fatalf("hash = %q, want %q", info.Hash, hex.EncodeToString(sum[:]))
	}
	if info.Bytes != len(text) {
		t.Fatalf("bytes = %d, want %d", info.Bytes, len(text))
	}
	if info.Truncated || info.Redacted {
		t.Fatalf("short clean text should be neither truncated nor redacted: %#v", info)
	}
	// An event that retained nothing must not claim it retained the empty string.
	if info := ContentMarker(""); info != nil {
		t.Fatalf("ContentMarker(\"\") = %#v, want nil", info)
	}
}

// secretBearingText holds a GitHub token and an assigned password, both of which
// RedactString replaces; secretBearingStored is what every writer stores for it.
const (
	secretBearingText   = "deploy with ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8 and password=hunter2"
	secretBearingStored = "deploy with ghp_[REDACTED] and password=[REDACTED]"
)

func sha256Hex(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func TestRetainedContentHashesTheRedactedText(t *testing.T) {
	// The hash leaves the machine where the text does not (Metadata-only keeps it),
	// so a hash of the text before redaction confirms a guessed secret offline.
	if stored := CleanString(secretBearingText, DefaultStringLimit, true); stored != secretBearingStored {
		t.Fatalf("stored text = %q, want %q", stored, secretBearingStored)
	}
	info := ContentMarker(secretBearingText)
	if info.Hash != sha256Hex(secretBearingStored) || info.Bytes != len(secretBearingText) {
		t.Fatalf("marker = %#v, want the hash of the stored redacted text %s and the original size %d", info, sha256Hex(secretBearingStored), len(secretBearingText))
	}
	if info.Hash == sha256Hex(secretBearingText) {
		t.Fatal("hash is of the text before redaction; it confirms the secret")
	}
	if !info.Redacted || info.Truncated {
		t.Fatalf("marker = %#v, want redacted and not truncated", info)
	}

	content, diffHash, diffBytes := DiffMarker(secretBearingText)
	if !reflect.DeepEqual(content, info) || diffHash != info.Hash || diffBytes != info.Bytes {
		t.Fatalf("DiffMarker = %#v %q %d, want the ContentMarker marker and its hash and size", content, diffHash, diffBytes)
	}
	if content, diffHash, diffBytes := DiffMarker(""); content != nil || diffHash != "" || diffBytes != 0 {
		t.Fatalf("DiffMarker(\"\") = %#v %q %d, want nothing", content, diffHash, diffBytes)
	}
}

func TestRetainedContentHashOfTextWithoutSecretsIsUnchanged(t *testing.T) {
	// Pinned from before hashes were taken after redaction: ordinary events keep
	// the content.hash and file.diff_hash they always had.
	const want = "9ecb36561341d18eb65484e833efea61edc74b84cf5e6ae1b81c63533e25fc8f"
	if info := ContentMarker("the quick brown fox"); info.Hash != want || info.Bytes != 19 || info.Redacted {
		t.Fatalf("marker = %#v, want hash %s over 19 bytes", info, want)
	}
	if _, diffHash, diffBytes := DiffMarker("the quick brown fox"); diffHash != want || diffBytes != 19 {
		t.Fatalf("diff = %q %d, want %s over 19 bytes", diffHash, diffBytes, want)
	}
}

func TestContentMarkerAnswersAgainstTheContentLimit(t *testing.T) {
	// Every content field is cut at DefaultStringLimit, so a longer text is marked truncated
	// whichever writer built the marker: a writer that once passed no limit left a cut text
	// reading as stored whole.
	long := strings.Repeat("a", DefaultStringLimit+1)
	if info := ContentMarker(long); !info.Truncated || info.Bytes != len(long) {
		t.Fatalf("marker = %#v, want truncated over %d bytes", info, len(long))
	}
	if info := ContentMarker(long[:DefaultStringLimit]); info.Truncated {
		t.Fatalf("text at the limit should not be marked truncated: %#v", info)
	}
	if retainedContent(long, 0).Truncated {
		t.Fatal("limit 0 means no truncation claim")
	}
}

func TestContentFieldsMatchTheTypedMarker(t *testing.T) {
	// The map form is what a map-built event writes and the typed form is what the
	// collector writes. They are the same object or a reader has to know which
	// writer produced an event before it can read the marker.
	text := strings.Repeat("b", DefaultStringLimit+1) + " password=abcdefghij"
	fields := contentFields(ContentMarker(text))

	data, err := json.Marshal(ContentMarker(text))
	if err != nil {
		t.Fatalf("marshal typed marker: %v", err)
	}
	var want map[string]interface{}
	if err := json.Unmarshal(data, &want); err != nil {
		t.Fatalf("decode typed marker: %v", err)
	}
	gotJSON, _ := json.Marshal(fields)
	wantJSON, _ := json.Marshal(want)
	if string(gotJSON) != string(wantJSON) {
		t.Fatalf("map marker = %s, want %s", gotJSON, wantJSON)
	}
	if fields["truncated"] != true || fields["redacted"] != true {
		t.Fatalf("map marker lost its flags: %#v", fields)
	}
	if contentFields(ContentMarker("")) != nil {
		t.Fatal("empty text should yield no map marker")
	}
}

func TestGenAIMessagesUseTheSemconvShape(t *testing.T) {
	for _, tc := range []struct {
		name     string
		messages []interface{}
		wantRole string
		wantType string
	}{
		{"output", TextOutputMessages("said"), RoleAssistant, GenAIPartTypeText},
		{"input", TextInputMessages("asked"), RoleUser, GenAIPartTypeText},
		{"reasoning", ReasoningOutputMessages("thought"), RoleAssistant, GenAIPartTypeReasoning},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if len(tc.messages) != 1 {
				t.Fatalf("messages = %#v, want one message", tc.messages)
			}
			message := tc.messages[0].(map[string]interface{})
			if message["role"] != tc.wantRole {
				t.Fatalf("role = %v, want %s", message["role"], tc.wantRole)
			}
			parts := message["parts"].([]interface{})
			if len(parts) != 1 {
				t.Fatalf("parts = %#v, want one part", parts)
			}
			part := parts[0].(map[string]interface{})
			if part["type"] != tc.wantType {
				t.Fatalf("part type = %v, want %s", part["type"], tc.wantType)
			}
			if part["content"] == "" {
				t.Fatalf("part carries no content: %#v", part)
			}
		})
	}
}

func TestSanitizeEventCleansRetainedDiffAndCommandOutput(t *testing.T) {
	// Both fields were written to the log by the hook adapter long before this
	// struct declared them, which meant SanitizeEvent never saw them: a
	// credential printed by a command reached the typed path unredacted.
	longDiff := strings.Repeat("c", DefaultStringLimit+100)
	event := Event{
		Vendor:        Vendor,
		Product:       Product,
		SchemaVersion: SchemaVersion,
		Event:         EventInfo{Kind: "agent_runtime", Action: "command.executed"},
		Severity:      SeverityInfo,
		Endpoint:      EndpointInfo{OS: "linux"},
		Harness:       HarnessInfo{Name: "claude_code"},
		Command:       &CommandInfo{Command: "printenv", Output: "GITHUB_TOKEN=ghp_wJalrXUtnFEMI"},
		File:          &FileInfo{Path: "/tmp/x.go", Diff: longDiff},
	}

	out := SanitizeEvent(event, DefaultMaxEventBytes)
	if strings.Contains(out.Command.Output, "ghp_wJalrXUtnFEMI") {
		t.Fatalf("command output kept its secret: %q", out.Command.Output)
	}
	if len(out.File.Diff) > DefaultStringLimit {
		t.Fatalf("diff length = %d, want <= %d", len(out.File.Diff), DefaultStringLimit)
	}
}

func TestRetainedContentFieldsSurviveTheTypedRoundTrip(t *testing.T) {
	// The regression these two fields exist to fix: the hook adapter assembles
	// events as maps, so file.diff and command.output reached the log while every
	// reader that decodes into Event -- the dashboard, beacon scan, the rules
	// engine -- dropped them on parse.
	line := []byte(`{"vendor":"beacon","product":"endpoint-agent","schema_version":"1.0",` +
		`"event":{"kind":"agent_runtime","action":"file.modified"},"severity":"info",` +
		`"endpoint":{"os":"darwin"},"harness":{"name":"cursor"},` +
		`"file":{"path":"/repo/main.go","diff":"@@ -1 +1 @@\n-a\n+b\n"},` +
		`"command":{"command":"go test","output":"ok\n"}}`)

	var event Event
	if err := json.Unmarshal(line, &event); err != nil {
		t.Fatalf("decode endpoint line: %v", err)
	}
	if event.File == nil || event.File.Diff == "" {
		t.Fatalf("file.diff did not survive decoding: %#v", event.File)
	}
	if event.Command == nil || event.Command.Output != "ok\n" {
		t.Fatalf("command.output did not survive decoding: %#v", event.Command)
	}
}
