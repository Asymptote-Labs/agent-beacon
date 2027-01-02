package codexsession

import (
	"bufio"
	"io"
	"os"
	"strings"
	"testing"
)

const (
	previewMeta  = `{"type":"session_meta","payload":{"id":"t","cwd":"/w","source":"exec"}}`
	previewOther = `{"type":"response_item","payload":{"type":"message","role":"developer","content":[]}}`
	previewUser  = `{"type":"event_msg","payload":{"type":"item_completed","thread_id":"t","turn_id":"u","item":{"type":"UserMessage","id":"m","content":[{"type":"text","text":"the prompt"}]}}}`
)

func rollout(lines ...string) string { return strings.Join(lines, "\n") + "\n" }

func repeat(line string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = line
	}
	return out
}

// Codex reads ten lines, and two hundred more once it has read the session_meta line
// (read_head_summary with HEAD_RECORD_LIMIT and USER_EVENT_SCAN_LIMIT).
func TestReadPreviewScansAsCodexDoes(t *testing.T) {
	cases := []struct {
		name  string
		lines []string
		want  string
	}{
		{"meta then prompt", []string{previewMeta, previewUser}, "the prompt"},
		{"prompt is the 210th line", append(append([]string{previewMeta}, repeat(previewOther, 208)...), previewUser), "the prompt"},
		{"prompt is the 211th line", append(append([]string{previewMeta}, repeat(previewOther, 209)...), previewUser), ""},
		{"no meta, prompt is the 10th line", append(repeat(previewOther, 9), previewUser), "the prompt"},
		{"no meta, prompt is the 11th line", append(repeat(previewOther, 10), previewUser), ""},
		{"blank lines are not counted", append(append([]string{previewMeta}, repeat("", 300)...), previewUser), "the prompt"},
		{"blank lines longer than a line's head are not counted", append(append([]string{previewMeta}, repeat(strings.Repeat(" ", 2*lineHeadBytes), 300)...), previewUser), "the prompt"},
		{"CRLF line endings", []string{previewMeta + "\r", previewOther + "\r", previewUser + "\r"}, "the prompt"},
		{"a line longer than the read buffer", []string{previewMeta,
			`{"type":"event_msg","payload":{"type":"user_message","message":"` + strings.Repeat("x", 200*1024) + `"}}`}, strings.Repeat("x", 200*1024)},
		{"a skipped line longer than the read buffer", []string{previewMeta,
			`{"type":"response_item","payload":{"content":"` + strings.Repeat("x", 200*1024) + `"}}`, previewUser}, "the prompt"},
		{"an unreadable line is counted and skipped", []string{previewMeta, `{"type":"event_msg",`, previewUser}, "the prompt"},
		{"no prompt", []string{previewMeta, previewOther}, ""},
		{"an agent message is no preview", []string{previewMeta,
			`{"type":"event_msg","payload":{"type":"item_completed","item":{"type":"AgentMessage","content":[{"type":"Text","text":"hi"}]}}}`}, ""},
		{"text inputs are joined", []string{previewMeta,
			`{"type":"event_msg","payload":{"type":"item_completed","item":{"type":"UserMessage","content":[{"type":"text","text":"  fix "},{"type":"local_image","path":"/a.png"},{"type":"text","text":"this "}]}}}`}, "fix this"},
		{"audio only", []string{previewMeta,
			`{"type":"event_msg","payload":{"type":"user_message","message":"  ","audio":["data:audio/wav;base64,AA"]}}`}, "[Audio]"},
		{"only the first session_meta decides guardian", []string{previewMeta,
			`{"type":"session_meta","payload":{"id":"g","source":{"subagent":{"other":"guardian"}}}}`, previewUser}, "the prompt"},
		{"a review subagent is not guardian", []string{
			`{"type":"session_meta","payload":{"id":"r","source":{"subagent":"review"}}}`, previewUser}, "the prompt"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := readPreview(strings.NewReader(rollout(tc.lines...))); got != tc.want {
				t.Fatalf("readPreview = %q, want %q", got, tc.want)
			}
		})
	}
}

// A line is too long by its content, whatever ends it.
func TestReadLineLimitIgnoresTheLineEnding(t *testing.T) {
	for _, ending := range []string{"\n", "\r\n", ""} {
		for _, n := range []int{10, 11} {
			input := strings.Repeat("x", n) + ending
			if ending != "" {
				input += "next\n"
			}
			line, tooLong, last := readLine(bufio.NewReaderSize(strings.NewReader(input), 16), 10)
			if tooLong != (n > 10) {
				t.Errorf("%q, %d bytes: tooLong = %v", ending, n, tooLong)
			}
			if !tooLong && len(line) != n {
				t.Errorf("%q, %d bytes: line = %q", ending, n, line)
			}
			if last != (ending == "") {
				t.Errorf("%q, %d bytes: last = %v", ending, n, last)
			}
		}
	}
}

func TestReadLineCountsABareCarriageReturn(t *testing.T) {
	if _, tooLong, _ := readLine(bufio.NewReader(strings.NewReader("1234567890\r")), 10); !tooLong {
		t.Fatal("an 11-byte line ending in a bare CR passed a limit of 10")
	}
}

// errAfter returns its data together with err, as a reader may.
type errAfter struct {
	data string
	err  error
}

func (r *errAfter) Read(p []byte) (int, error) {
	if r.data == "" {
		return 0, io.EOF
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, r.err
}

func TestReadPreviewStopsAtAReadError(t *testing.T) {
	r := &errAfter{data: rollout(previewMeta, previewUser), err: io.ErrUnexpectedEOF}
	if got := readPreview(r); got != "" {
		t.Fatalf("readPreview after a read error = %q", got)
	}
}

func TestReadPreviewOfAMissingFile(t *testing.T) {
	if got := ReadPreview(t.TempDir() + "/missing.jsonl"); got != "" {
		t.Fatalf("ReadPreview = %q", got)
	}
}

// A title read stops at previewMaxBytes, so a first prompt behind more inline image data than that
// leaves the thread untitled instead of reading the whole rollout.
func TestReadPreviewStopsAtItsByteBudget(t *testing.T) {
	image := `{"type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_image","image_url":"data:image/png;base64,` + strings.Repeat("A", previewMaxBytes) + `"}]}}`
	path := t.TempDir() + "/rollout.jsonl"
	if err := os.WriteFile(path, []byte(rollout(previewMeta, image, previewUser)), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := ReadPreview(path); got != "" {
		t.Fatalf("ReadPreview past the byte budget = %q", got)
	}
	small := t.TempDir() + "/rollout.jsonl"
	if err := os.WriteFile(small, []byte(rollout(previewMeta, previewUser)), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := ReadPreview(small); got != "the prompt" {
		t.Fatalf("ReadPreview = %q, want the prompt", got)
	}
}
