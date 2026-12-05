package feedback

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"
	"unicode"
)

const bugDraft = `{
  "kind": "bug",
  "summary": "beacon share --current picked a Codex session",
  "trying": "Share the Claude Code session I was in.",
  "expected": "The Claude Code session.",
  "actual": "It uploaded a Codex session from the same directory."
}`

func mustParse(t *testing.T, data string) Draft {
	t.Helper()
	draft, err := ParseDraft([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	return draft
}

func TestParseDraftReadsEachKind(t *testing.T) {
	draft := mustParse(t, bugDraft)
	if draft.Kind != KindBug || len(draft.Answers) != 4 || draft.Answers["summary"] == "" {
		t.Fatalf("draft = %+v", draft)
	}
	draft = mustParse(t, `{"kind":"general","feedback":"The trace view is great.\nMore of that.\tTabs are fine.","area":"dashboard"}`)
	if draft.Kind != KindGeneral || draft.Answers["area"] != "dashboard" {
		t.Fatalf("draft = %+v", draft)
	}
}

// Every refusal names the key at fault, so the agent can fix the draft rather than send a report
// the person did not approve.
func TestParseDraftRefusesAndNamesTheKey(t *testing.T) {
	cases := []struct {
		name, draft, key, want string
	}{
		{"not json", `kind: bug`, "", "not a JSON object"},
		{"array", `["bug"]`, "", "not a JSON object"},
		{"null", `null`, "", "not a JSON object"},
		{"two values", `{"kind":"general","feedback":"a"} {}`, "", "more than one"},
		{"no kind", `{"summary":"x"}`, "kind", `needs "kind"`},
		{"kind not a string", `{"kind":1}`, "kind", "must be a string"},
		{"unknown kind", `{"kind":"rule"}`, "kind", `"kind" is "rule"`},
		{"other kind's answer", `{"kind":"general","feedback":"a","summary":"b"}`, "summary", "belongs to a bug report"},
		{"unknown answer", `{"kind":"general","feedback":"a","severity":"high"}`, "severity", `takes "feedback", "area"`},
		{"survey key", `{"kind":"general","feedback":"a","$survey_id":"x"}`, "$survey_id", "is not an answer"},
		{"missing required", `{"kind":"bug","summary":"a","trying":"b","expected":"c"}`, "actual", `needs "actual"`},
		{"blank answer", `{"kind":"general","feedback":"a","area":"  "}`, "area", "leave an answer out"},
		{"empty answer", `{"kind":"general","feedback":""}`, "feedback", "is empty"},
		{"answer not a string", `{"kind":"general","feedback":["a"]}`, "feedback", "must be a string"},
		{"number answer", `{"kind":"general","feedback":12}`, "feedback", "must be a string"},
		{"multi-line summary", `{"kind":"bug","summary":"a\nb","trying":"b","expected":"c","actual":"d"}`, "summary", "one line"},
		{"too long", `{"kind":"general","feedback":"a","area":"` + strings.Repeat("é", 201) + `"}`, "area", "201 characters; the limit is 200"},
		{"nul", `{"kind":"general","feedback":"a\u0000b"}`, "feedback", "not valid text"},
		{"carriage return", `{"kind":"general","feedback":"I like it\rI hate it"}`, "feedback", "U+000D"},
		{"escape sequence", `{"kind":"general","feedback":"ok\u001b[2K\u001b[1Ahidden"}`, "feedback", "U+001B"},
		{"bidi override", `{"kind":"general","feedback":"abc\u202edef"}`, "feedback", "U+202E"},
		{"bidi isolate", `{"kind":"general","feedback":"abc\u2066def"}`, "feedback", "U+2066"},
		{"c1 control", `{"kind":"general","feedback":"a\u009bb"}`, "feedback", "U+009B"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseDraft([]byte(tc.draft))
			var draftErr *DraftError
			if !errors.As(err, &draftErr) || !strings.Contains(err.Error(), tc.want) || draftErr.Key != tc.key {
				t.Fatalf("err = %v (key %q), want key %q and %q", err, keyOf(err), tc.key, tc.want)
			}
		})
	}
}

func keyOf(err error) string {
	var draftErr *DraftError
	if errors.As(err, &draftErr) {
		return draftErr.Key
	}
	return ""
}

func TestPrepareRedactsSecretsAndHome(t *testing.T) {
	draft := mustParse(t, `{"kind":"bug","summary":"hook failed","trying":"ran /home/ann/work/app/run.sh",
		"expected":"events in /home/ann/.beacon/endpoint/logs/runtime.jsonl","actual":"nothing; /home/anna/x is someone else",
		"context":"export GITHUB_TOKEN=ghp_0123456789abcdefghijklmnopqrstuvwxyzAB was set, and home is /home/ann"}`)
	report, err := Prepare(draft, PrepareOptions{Home: "/home/ann/", ID: "0b4f2f4e-7a40-4d55-9a3a-2a7f0a0e5c11"})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, a := range report.Answers {
		got[a.Name] = a.Text
	}
	if got["trying"] != "ran ~/work/app/run.sh" || got["expected"] != "events in ~/.beacon/endpoint/logs/runtime.jsonl" {
		t.Errorf("home not scrubbed: %q / %q", got["trying"], got["expected"])
	}
	if got["actual"] != "nothing; /home/anna/x is someone else" {
		t.Errorf("a longer name that begins with home was changed: %q", got["actual"])
	}
	if strings.Contains(got["context"], "ghp_0123") || !strings.Contains(got["context"], "[REDACTED]") || !strings.HasSuffix(got["context"], "home is ~") {
		t.Errorf("context = %q", got["context"])
	}
	wire, err := report.Wire()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(wire), "ghp_0123") || strings.Contains(string(wire), "/home/ann/") {
		t.Errorf("wire leaks: %s", wire)
	}
}

func TestPrepareRefusesAnAnswerRedactionPushesPastItsLimit(t *testing.T) {
	// 191 + len(" token=abc") = 200 characters as drafted; "abc" becomes "[REDACTED]".
	summary := strings.Repeat("a", 190) + " token=abc"
	draft := mustParse(t, `{"kind":"bug","summary":"`+summary+`","trying":"b","expected":"c","actual":"d"}`)
	_, err := Prepare(draft, PrepareOptions{})
	if keyOf(err) != "summary" || !strings.Contains(err.Error(), "207 characters once secrets are redacted") {
		t.Fatalf("err = %v", err)
	}
}

func TestPrepareRefusesWhatParseDraftWould(t *testing.T) {
	// A Draft built by hand is held to the same schema.
	if _, err := Prepare(Draft{Kind: KindGeneral, Answers: map[string]string{"feedback": "a", "summary": "b"}}, PrepareOptions{}); keyOf(err) != "summary" {
		t.Fatalf("err = %v", err)
	}
	if _, err := Prepare(Draft{Kind: KindGeneral, Answers: map[string]string{"feedback": " "}}, PrepareOptions{}); keyOf(err) != "feedback" {
		t.Fatalf("err = %v", err)
	}
	if _, err := Prepare(Draft{Kind: "rule"}, PrepareOptions{}); err == nil {
		t.Fatal("unknown kind prepared")
	}
}

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestNewReportIDIsALowercaseV4UUID(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		id, err := NewReportID()
		if err != nil {
			t.Fatal(err)
		}
		if !uuidPattern.MatchString(id) || seen[id] {
			t.Fatalf("id %q (seen before: %v)", id, seen[id])
		}
		seen[id] = true
	}
	report, err := Prepare(mustParse(t, bugDraft), PrepareOptions{})
	if err != nil || !uuidPattern.MatchString(report.ID) {
		t.Fatalf("prepared id %q (%v)", report.ID, err)
	}
}

func TestWireIsTheV1Body(t *testing.T) {
	report, err := Prepare(mustParse(t, bugDraft), PrepareOptions{ID: "0b4f2f4e-7a40-4d55-9a3a-2a7f0a0e5c11",
		Environment: Environment{BeaconVersion: "1.4.0", OS: "darwin"}})
	if err != nil {
		t.Fatal(err)
	}
	report.SharedTraceExternalID = "claude_code:abc"
	report.SharedTraceURL = "https://beacon.sh/s/xyz"
	wire, err := report.Wire()
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := json.Unmarshal(wire, &body); err != nil {
		t.Fatal(err)
	}
	if body["schema"] != SchemaVersion || body["report_id"] != report.ID || body["kind"] != "bug" ||
		len(body["answers"].(map[string]any)) != 4 || body["environment"].(map[string]any)["os"] != "darwin" ||
		body["shared_trace"].(map[string]any)["external_id"] != "claude_code:abc" {
		t.Fatalf("body = %s", wire)
	}
	if strings.Contains(string(wire), "beacon.sh/s/xyz") {
		t.Errorf("the trace link is sent: %s", wire)
	}
	// The keys are exactly the v1 schema's: beacon-cloud refuses any other.
	for key := range body {
		switch key {
		case "schema", "report_id", "kind", "answers", "environment", "shared_trace":
		default:
			t.Errorf("unexpected key %q", key)
		}
	}
	report.SharedTraceExternalID = ""
	wire, _ = report.Wire()
	if strings.Contains(string(wire), "shared_trace") {
		t.Errorf("empty trace sent: %s", wire)
	}
}

// What the person reviews is what is sent: every sent answer and environment value appears in the
// review verbatim, and the review holds nothing else but labels.
func TestReviewShowsExactlyWhatIsSent(t *testing.T) {
	draft := mustParse(t, `{"kind":"bug","summary":"crash","trying":"line one\n  indented two\n\nafter a blank",
		"expected":"ok","actual":"token=abcdef0123456789abcdef0123456789 leaked?","context":"c"}`)
	report, err := Prepare(draft, PrepareOptions{Environment: Environment{BeaconVersion: "1.4.0", Harnesses: []string{"codex", "claude_code"}}})
	if err != nil {
		t.Fatal(err)
	}
	report.SharedTraceExternalID = "claude_code:abc"
	review := report.Review()
	wire, _ := report.Wire()
	var body struct {
		Answers     map[string]string `json:"answers"`
		Environment map[string]string `json:"environment"`
	}
	if err := json.Unmarshal(wire, &body); err != nil {
		t.Fatal(err)
	}
	for name, text := range body.Answers {
		var indented []string
		for _, line := range strings.Split(text, "\n") {
			indented = append(indented, "  "+line)
		}
		if !strings.Contains(review, "("+name+"):\n"+strings.Join(indented, "\n")+"\n") {
			t.Errorf("answer %q not shown verbatim:\n%s", name, review)
		}
	}
	for key, value := range body.Environment {
		if !strings.Contains(review, "  "+key+": "+value+"\n") {
			t.Errorf("environment %q not shown", key)
		}
	}
	if strings.Contains(review, "abcdef0123456789abcdef") {
		t.Errorf("review shows a secret the wire does not carry:\n%s", review)
	}
	if !strings.Contains(review, "Attached shared trace: claude_code:abc") || body.Environment["harnesses"] != "claude_code,codex" {
		t.Errorf("review = %s, harnesses = %q", review, body.Environment["harnesses"])
	}
	// Answers appear in the schema's order, not the draft's or the map's.
	order := []string{"(summary)", "(trying)", "(expected)", "(actual)", "(context)"}
	last := -1
	for _, label := range order {
		at := strings.Index(review, label)
		if at < last {
			t.Fatalf("answers out of order:\n%s", review)
		}
		last = at
	}
}

func TestEnvironmentValuesAreTokensOnly(t *testing.T) {
	entries := Environment{
		BeaconVersion: "1.4.0-rc.1+abc",
		OS:            "darwin\nInjected: yes",
		InstallMethod: "/Users/ann/bin/beacon",
		Edition:       "",
		Harnesses:     []string{"claude_code", "cursor"},
		InvokingAgent: strings.Repeat("x", 500),
	}.Entries()
	got := map[string]string{}
	keys := []string{}
	for _, e := range entries {
		got[e.Key] = e.Value
		keys = append(keys, e.Key)
	}
	if got["beacon_version"] != "1.4.0-rc.1+abc" || got["harnesses"] != "claude_code,cursor" {
		t.Errorf("values = %v", got)
	}
	// A value that is not a token is left out whole, never filtered down to its letters.
	for _, key := range []string{"os", "install_method", "invoking_agent"} {
		if value, ok := got[key]; ok {
			t.Errorf("%s = %q was sent", key, value)
		}
	}
	if _, ok := got["edition"]; ok {
		t.Error("an empty value is sent")
	}
	for i := 1; i < len(keys); i++ {
		if keys[i-1] > keys[i] {
			t.Fatalf("keys out of order: %v", keys)
		}
	}
	if len(Environment{}.Entries()) != 0 {
		t.Error("an empty environment has entries")
	}
}

// The field list is a contract with beacon-cloud (feedbackKinds). This pins the parts the server
// checks, so a change here is made knowingly, there too.
func TestFieldsMatchTheServerContract(t *testing.T) {
	want := map[string]string{
		"bug":     "summary:req:200:line trying:req:4000 expected:req:4000 actual:req:4000 context:opt:8000",
		"general": "feedback:req:8000 area:opt:200:line",
	}
	for _, kind := range Kinds {
		fields, err := Fields(kind)
		if err != nil {
			t.Fatal(err)
		}
		var parts []string
		for _, f := range fields {
			part := f.Name + ":"
			if f.Required {
				part += "req"
			} else {
				part += "opt"
			}
			part += ":" + itoa(f.MaxRunes)
			if f.SingleLine {
				part += ":line"
			}
			if f.Label == "" || f.Help == "" {
				t.Errorf("%s.%s has no label or help", kind, f.Name)
			}
			parts = append(parts, part)
		}
		if got := strings.Join(parts, " "); got != want[kind] {
			t.Errorf("%s fields = %s, want %s", kind, got, want[kind])
		}
	}
	if _, err := Fields("rule"); err == nil {
		t.Error("unknown kind has fields")
	}
	// Fields returns a copy.
	fields, _ := Fields(KindBug)
	fields[0].Name = "changed"
	if again, _ := Fields(KindBug); again[0].Name != "summary" {
		t.Error("Fields exposes the shared list")
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// Nothing a terminal draws as nothing may reach an answer: the person approves what they see.
func TestDraftRefusesInvisibleCharacters(t *testing.T) {
	invisible := []rune{0x200B, 0x200C, 0x200D, 0x2060, 0x2061, 0x2064, 0xFEFF, 0x00AD, 0xE0001, 0xE0020, 0xE0041, 0xE007F,
		0xE0100, 0xE01EF, 0x3164, 0x115F, 0x2800, 0x202E, 0x2066, 0x061C}
	// Every format character, default-ignorable character and variation selector, whichever block
	// it is in, except the emoji presentation selectors checked below.
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if r == 0xFE0E || r == 0xFE0F {
			continue
		}
		if unicode.In(r, unicode.Cf, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector) {
			invisible = append(invisible, r)
		}
	}
	for _, r := range invisible {
		answer := "looks fine" + string(r) + "but is not"
		data, _ := json.Marshal(map[string]string{"kind": "general", "feedback": answer})
		if _, err := ParseDraft(data); err == nil || keyOf(err) != "feedback" {
			t.Errorf("%U was accepted (err %v)", r, err)
		}
	}
	// Presentation selectors: one straight after a symbol is fine; one after a letter, a run of
	// them, one with nothing to style, or any other variation selector smuggles text.
	for answer, ok := range map[string]bool{
		"love it \u2764\uFE0F":          true,
		"text form \u2764\uFE0E":        true,
		"\uFE0Fhidden":                  false,
		"ok \uFE0F":                     false,
		"a\uFE0F\uFE01\uFE02 smuggled":  false,
		"line\n\uFE0Fsmuggled":          false,
		"h\uFE0Fe\uFE0El\uFE0Fl\uFE0Eo": false,
		"\u2764\uFE0F\uFE0F":            false,
		"\u2764\uFE00 other selector":   false,
		"grapheme\u034Fjoiner":          false,
		"mongolian\u180Bselector":       false,
		"khmer\u17B4vowel":              false,
	} {
		data, _ := json.Marshal(map[string]string{"kind": "general", "feedback": answer})
		if _, err := ParseDraft(data); (err == nil) != ok {
			t.Errorf("%q: err = %v, want accepted %v", answer, err, ok)
		}
	}
}

func TestScrubHomeWholePathsOnly(t *testing.T) {
	cases := []struct{ home, in, want string }{
		{"/home/ann", "files under /home/ann.", "files under ~."},
		{"/home/ann", "see /home/ann. Then", "see ~. Then"},
		{"/home/ann", "my config lives in /home/ann...", "my config lives in ~..."},
		{"/home/ann", "home is /home/ann..", "home is ~.."},
		{"/home/ann", "(/home/ann/x)", "(~/x)"},
		{"/home/ann", `"/home/ann"`, `"~"`},
		{"/home/ann", "file:///home/ann/x", "file://~/x"},
		{"/home/ann", "/home/ann.bak/x", "/home/ann.bak/x"},
		{"/home/ann", "/home/anna/x", "/home/anna/x"},
		{"/home/ann", "/mnt/backup/home/ann/app", "/mnt/backup/home/ann/app"},
		{"/home/ann", "/home/Ann/x", "/home/Ann/x"},
		{`C:\Users\Ann`, `C:\Users\Ann\.beacon`, `~\.beacon`},
		{`C:\Users\Ann`, `C:/Users/Ann/.beacon/endpoint/config.json`, `~/.beacon/endpoint/config.json`},
		{`C:\Users\Ann`, `c:\users\ann\x`, `~\x`},
		{`C:\Users\Ann`, `{"path":"C:\\Users\\Ann\\x"}`, `{"path":"~\\x"}`},
		{`C:\Users\Ann`, `cd /c/Users/Ann/src`, `cd ~/src`},
		{`C:\Users\Ann`, `/mnt/c/Users/Ann/src`, `~/src`},
		{`C:\Users\Ann`, `/cygdrive/c/Users/Ann`, `~`},
		{`C:\Users\Ann`, `C:\Users\Annie\x`, `C:\Users\Annie\x`},
	}
	for _, c := range cases {
		if got := scrubHome(c.in, c.home); got != c.want {
			t.Errorf("scrubHome(%q, %q) = %q, want %q", c.in, c.home, got, c.want)
		}
	}
}

func TestReportIDForCoversWhatIsSentAndTheKey(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	base := Report{Kind: KindGeneral, Answers: []Answer{{Name: "feedback", Text: "nice"}, {Name: "area", Text: "share"}},
		Environment: []EnvironmentEntry{{Key: "os", Value: "linux"}}}
	id := ReportIDFor(key, base)
	if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(id) {
		t.Fatalf("id %q is not a version 5 style UUID", id)
	}
	if ReportIDFor(key, base) != id {
		t.Fatal("the same report got two ids")
	}
	withID := base
	withID.ID, withID.SharedTraceURL = "ignored", "https://beacon.sh/t/x"
	if ReportIDFor(key, withID) != id {
		t.Fatal("the id depends on what is not sent")
	}
	change := func(f func(*Report)) Report {
		r := base
		r.Answers = append([]Answer(nil), base.Answers...)
		r.Environment = append([]EnvironmentEntry(nil), base.Environment...)
		f(&r)
		return r
	}
	for name, other := range map[string]Report{
		"answer":      change(func(r *Report) { r.Answers[0].Text = "nice!" }),
		"answer name": change(func(r *Report) { r.Answers[1].Name = "areas" }),
		"kind":        change(func(r *Report) { r.Kind = KindBug }),
		"environment": change(func(r *Report) { r.Environment[0].Value = "darwin" }),
		"trace":       change(func(r *Report) { r.SharedTraceExternalID = "claude_code:abc" }),
		// Length prefixes keep text from moving between parts unnoticed.
		"boundary": change(func(r *Report) { r.Answers[0].Text, r.Answers[1].Name = "nice5:area", "" }),
	} {
		if ReportIDFor(key, other) == id {
			t.Errorf("a different %s got the same id", name)
		}
	}
	if ReportIDFor([]byte("another key, another machine...."), base) == id {
		t.Fatal("two keys gave one id")
	}
}
