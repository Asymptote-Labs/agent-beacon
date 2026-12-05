package feedback

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

// Any draft ParseDraft accepts prepares into a report whose every answer is within its limit and
// shown in the review exactly as the wire sends it.
func FuzzDraftToWire(f *testing.F) {
	f.Add([]byte(bugDraft), "/home/ann")
	f.Add([]byte(`{"kind":"general","feedback":"token=abc\n/home/ann/x","area":"share"}`), "/home/ann")
	f.Add([]byte(`{"kind":"general","feedback":"`+"```"+`"}`), "")
	f.Add([]byte(`{"kind":"general","feedback":"a\u001bb\rc\u202e"}`), "")
	f.Add([]byte(`{"kind":"bug","summary":"a","trying":"b","expected":"c","actual":"d","context":"Authorization: Bearer x"}`), "C:\\Users\\ann")
	f.Fuzz(func(t *testing.T, data []byte, home string) {
		draft, err := ParseDraft(data)
		if err != nil {
			return
		}
		report, err := Prepare(draft, PrepareOptions{Home: home, ID: "0b4f2f4e-7a40-4d55-9a3a-2a7f0a0e5c11"})
		if err != nil {
			if keyOf(err) == "" || !strings.Contains(err.Error(), "once secrets are redacted") {
				t.Fatalf("a parsed draft failed to prepare: %v", err)
			}
			return
		}
		wire, err := report.Wire()
		if err != nil {
			t.Fatal(err)
		}
		var body struct {
			Answers map[string]string `json:"answers"`
		}
		if err := json.Unmarshal(wire, &body); err != nil {
			t.Fatal(err)
		}
		fields, _ := Fields(report.Kind)
		review := report.Review()
		if i := strings.IndexFunc(review, hidesText); i >= 0 {
			t.Fatalf("the review holds a character that hides text at %d: %q", i, review)
		}
		for name, text := range body.Answers {
			field, ok := fieldNamed(fields, name)
			if !ok || strings.TrimSpace(text) == "" || utf8.RuneCountInString(text) > field.MaxRunes || (field.SingleLine && strings.ContainsAny(text, "\r\n")) {
				t.Fatalf("answer %q = %q breaks its field", name, text)
			}
			var indented []string
			for _, line := range strings.Split(text, "\n") {
				indented = append(indented, "  "+line)
			}
			if !strings.Contains(review, "("+name+"):\n"+strings.Join(indented, "\n")+"\n") {
				t.Fatalf("answer %q not reviewed verbatim", name)
			}
		}
	})
}
