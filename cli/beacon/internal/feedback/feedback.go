// Package feedback builds the bug reports and feedback `beacon feedback send` posts to Beacon
// Cloud (POST /v1/feedback on the Beacon API host) on a person's behalf.
//
// A coding agent drafts the answers from the session it is in and writes them to a file of plain
// keys (`{"kind": "bug", "summary": "...", ...}`). ParseDraft holds the draft to the schema: an
// unknown key, a key that belongs to the other kind, or an answer left blank is an error naming it,
// never something dropped, because the person approves exactly what is sent. Prepare then redacts
// secrets and the home directory from every answer and adds the environment block, values the CLI
// reads from its own state that the agent never writes. Report.Review is the text the person is
// shown and Report.Wire the body sent; both are made from the same Report after redaction, so what
// is shown is what is sent.
//
// beacon-cloud holds the same field list (feedbackKinds in backend/internal/app/feedback.go) and
// refuses a report that does not match it. A change to a field here is a change there, and a field
// removed or made required needs a new SchemaVersion.
package feedback

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// SchemaVersion names the body Report.Wire writes.
const SchemaVersion = "beacon.feedback.v1"

// The kinds of report.
const (
	KindBug     = "bug"
	KindGeneral = "general"
)

// Kinds lists the kinds of report in the order help text shows them.
var Kinds = []string{KindBug, KindGeneral}

// Field is one answer of a kind.
type Field struct {
	// Name is the draft key and the key sent.
	Name string `json:"name"`
	// Label is the heading the review shows the answer under.
	Label string `json:"label"`
	// Help says what the answer is for, for the agent drafting it.
	Help     string `json:"help"`
	Required bool   `json:"required"`
	// MaxRunes bounds the answer, counted in characters.
	MaxRunes int `json:"max_characters"`
	// SingleLine refuses line breaks.
	SingleLine bool `json:"single_line,omitempty"`
}

var kinds = map[string][]Field{
	KindBug: {
		{Name: "summary", Label: "Summary", Help: "One line naming the defect.", Required: true, MaxRunes: 200, SingleLine: true},
		{Name: "trying", Label: "What I was trying to do", Help: "The task and the Beacon command or feature in use.", Required: true, MaxRunes: 4000},
		{Name: "expected", Label: "What I expected", Help: "What should have happened.", Required: true, MaxRunes: 4000},
		{Name: "actual", Label: "What happened", Help: "What did happen, as observed: output, errors, missing events. No guesses at the cause.", Required: true, MaxRunes: 4000},
		{Name: "context", Label: "Context", Help: "Optional. Steps to reproduce, and any theory about the cause, labelled as a theory.", MaxRunes: 8000},
	},
	KindGeneral: {
		{Name: "feedback", Label: "Feedback", Help: "The feedback, in the person's words where they gave them.", Required: true, MaxRunes: 8000},
		{Name: "area", Label: "Area", Help: "Optional. The part of Beacon it is about, such as share, dashboard, install or a runtime.", MaxRunes: 200, SingleLine: true},
	},
}

// Fields returns the answers a kind takes, in review order.
func Fields(kind string) ([]Field, error) {
	fields, ok := kinds[kind]
	if !ok {
		return nil, fmt.Errorf("kind must be %s", strings.Join(Kinds, " or "))
	}
	return append([]Field(nil), fields...), nil
}

// Draft is an agent's draft of a report, read by ParseDraft.
type Draft struct {
	Kind    string
	Answers map[string]string
}

// DraftError is a draft the schema refuses. Key names the draft key at fault, when one is.
type DraftError struct {
	Key     string
	Message string
}

func (e *DraftError) Error() string { return e.Message }

func draftErrorf(key, format string, args ...any) error {
	return &DraftError{Key: key, Message: fmt.Sprintf(format, args...)}
}

// ParseDraft reads a draft: one JSON object holding "kind" and the kind's answers as strings, by
// their plain names. Every answer it returns is within its field's limits.
func ParseDraft(data []byte) (Draft, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var raw map[string]any
	if err := decoder.Decode(&raw); err != nil {
		return Draft{}, draftErrorf("", "the draft is not a JSON object: %v", err)
	}
	if decoder.More() {
		return Draft{}, draftErrorf("", "the draft holds more than one JSON value")
	}
	if raw == nil {
		return Draft{}, draftErrorf("", "the draft is not a JSON object")
	}
	kindValue, ok := raw["kind"]
	if !ok {
		return Draft{}, draftErrorf("kind", `the draft needs "kind": %s`, quotedKinds())
	}
	kind, ok := kindValue.(string)
	if !ok {
		return Draft{}, draftErrorf("kind", `"kind" must be a string: %s`, quotedKinds())
	}
	fields, ok := kinds[kind]
	if !ok {
		return Draft{}, draftErrorf("kind", `"kind" is %q; it must be %s`, kind, quotedKinds())
	}
	draft := Draft{Kind: kind, Answers: map[string]string{}}
	for _, key := range sortedKeys(raw) {
		if key == "kind" {
			continue
		}
		field, known := fieldNamed(fields, key)
		if !known {
			if other := kindWithField(key); other != "" {
				return Draft{}, draftErrorf(key, "%q belongs to a %s report, not a %s report", key, other, kind)
			}
			return Draft{}, draftErrorf(key, "%q is not an answer of a %s report; it takes %s", key, kind, fieldList(fields))
		}
		value, ok := raw[key].(string)
		if !ok {
			return Draft{}, draftErrorf(key, "%q must be a string", key)
		}
		if err := checkAnswer(field, value); err != nil {
			return Draft{}, err
		}
		draft.Answers[key] = value
	}
	for _, field := range fields {
		if field.Required {
			if _, ok := draft.Answers[field.Name]; !ok {
				return Draft{}, draftErrorf(field.Name, "a %s report needs %q: %s", kind, field.Name, field.Help)
			}
		}
	}
	return draft, nil
}

func checkAnswer(field Field, value string) error {
	if strings.TrimSpace(value) == "" {
		return draftErrorf(field.Name, "%q is empty: leave an answer out instead of sending it blank", field.Name)
	}
	if !utf8.ValidString(value) || strings.IndexByte(value, 0) >= 0 {
		return draftErrorf(field.Name, "%q is not valid text", field.Name)
	}
	// The person approves the report from how a terminal shows it, so nothing in an answer may
	// change what the terminal shows: no carriage return or escape sequence that overwrites text,
	// and no bidirectional override that reorders it.
	if i := strings.IndexFunc(value, hidesText); i >= 0 {
		r, _ := utf8.DecodeRuneInString(value[i:])
		return draftErrorf(field.Name, "%q contains the control character %U, which could hide text from the review", field.Name, r)
	}
	if field.SingleLine && strings.ContainsAny(value, "\r\n") {
		return draftErrorf(field.Name, "%q must be one line", field.Name)
	}
	if n := utf8.RuneCountInString(value); n > field.MaxRunes {
		return draftErrorf(field.Name, "%q is %d characters; the limit is %d", field.Name, n, field.MaxRunes)
	}
	return nil
}

// hidesText reports characters a terminal does not show as themselves: control characters other
// than newline and tab, and the bidirectional embedding, override and isolate characters.
func hidesText(r rune) bool {
	switch {
	case r == '\n' || r == '\t':
		return false
	case unicode.IsControl(r):
		return true
	case r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069, r == 0x200E, r == 0x200F, r == 0x061C:
		return true
	}
	return false
}

func fieldNamed(fields []Field, name string) (Field, bool) {
	for _, field := range fields {
		if field.Name == name {
			return field, true
		}
	}
	return Field{}, false
}

func kindWithField(name string) string {
	for _, kind := range Kinds {
		if _, ok := fieldNamed(kinds[kind], name); ok {
			return kind
		}
	}
	return ""
}

func fieldList(fields []Field) string {
	names := make([]string, len(fields))
	for i, field := range fields {
		names[i] = fmt.Sprintf("%q", field.Name)
	}
	return strings.Join(names, ", ")
}

func quotedKinds() string {
	quoted := make([]string, len(Kinds))
	for i, kind := range Kinds {
		quoted[i] = fmt.Sprintf("%q", kind)
	}
	return strings.Join(quoted, " or ")
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// Answer is one answer of a prepared report.
type Answer struct {
	Name  string
	Label string
	Text  string
}

// Report is a prepared report: redacted, with its environment, ready to review and send.
type Report struct {
	// ID is the report's own id, sent as report_id so a resend is not stored twice.
	ID   string
	Kind string
	// Answers are in review order.
	Answers []Answer
	// Environment is in key order.
	Environment []EnvironmentEntry
	// SharedTraceExternalID names a trace this person shared, to attach; empty for none.
	SharedTraceExternalID string
	// SharedTraceURL is that trace's link, shown in the review and not sent.
	SharedTraceURL string
}

// PrepareOptions are what Prepare needs beyond the draft.
type PrepareOptions struct {
	// Home is the person's home directory, written as ~ wherever an answer names it. Empty leaves
	// answers as they are.
	Home        string
	Environment Environment
	// ID is the report id; empty makes a new one.
	ID string
}

// Prepare turns a parsed draft into a report: every answer redacted of secrets, the home directory
// written as ~, and the environment added.
func Prepare(draft Draft, opts PrepareOptions) (Report, error) {
	fields, err := Fields(draft.Kind)
	if err != nil {
		return Report{}, err
	}
	id := opts.ID
	if id == "" {
		id, err = NewReportID()
		if err != nil {
			return Report{}, err
		}
	}
	report := Report{ID: id, Kind: draft.Kind, Environment: opts.Environment.Entries()}
	for _, field := range fields {
		value, ok := draft.Answers[field.Name]
		if !ok {
			continue
		}
		if err := checkAnswer(field, value); err != nil {
			return Report{}, err
		}
		cleaned := cleanAnswer(value, opts.Home)
		// The redaction marker can be longer than a short secret it replaces.
		if n := utf8.RuneCountInString(cleaned); n > field.MaxRunes {
			return Report{}, draftErrorf(field.Name, "%q is %d characters once secrets are redacted; the limit is %d", field.Name, n, field.MaxRunes)
		}
		report.Answers = append(report.Answers, Answer{Name: field.Name, Label: field.Label, Text: cleaned})
	}
	for name := range draft.Answers {
		if _, ok := fieldNamed(fields, name); !ok {
			return Report{}, draftErrorf(name, "%q is not an answer of a %s report", name, draft.Kind)
		}
	}
	return report, nil
}

// cleanAnswer redacts secrets and writes the home directory as ~.
func cleanAnswer(value, home string) string {
	value = asymptoteobserve.RedactString(value)
	return scrubHome(value, home)
}

// scrubHome writes home as ~ where it starts a path: followed by a separator, or by the end of a
// path-like word. A longer name that merely begins with it (/Users/ann and /Users/anna) is left.
func scrubHome(value, home string) string {
	home = strings.TrimRight(home, `/\`)
	if len(home) < 2 {
		return value
	}
	var b strings.Builder
	for {
		i := strings.Index(value, home)
		if i < 0 {
			b.WriteString(value)
			return b.String()
		}
		end := i + len(home)
		next, _ := utf8.DecodeRuneInString(value[end:])
		if end == len(value) || next == '/' || next == '\\' || !(unicode.IsLetter(next) || unicode.IsDigit(next) || next == '_' || next == '-' || next == '.') {
			b.WriteString(value[:i])
			b.WriteString("~")
		} else {
			b.WriteString(value[:end])
		}
		value = value[end:]
	}
}

// NewReportID returns a random (version 4) UUID in lowercase.
func NewReportID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("make a report id: %w", err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// ReportIDFor derives a report id from a draft's kind and answers: a version 5 style UUID over
// their SHA-256. The same draft always gets the same id, so `beacon feedback send --print` shows
// the id the send will use, and a send that is repeated after a lost answer is stored once.
func ReportIDFor(draft Draft) string {
	h := sha256.New()
	h.Write([]byte(SchemaVersion))
	h.Write([]byte{0})
	h.Write([]byte(draft.Kind))
	for _, name := range sortedKeys(draft.Answers) {
		h.Write([]byte{0})
		h.Write([]byte(name))
		h.Write([]byte{0})
		h.Write([]byte(draft.Answers[name]))
	}
	b := h.Sum(nil)[:16]
	b[6] = b[6]&0x0f | 0x50
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// Wire is the body sent to POST /v1/feedback, beacon.feedback.v1.
func (r Report) Wire() ([]byte, error) {
	body := wireReport{
		Schema:      SchemaVersion,
		ReportID:    r.ID,
		Kind:        r.Kind,
		Answers:     map[string]string{},
		Environment: map[string]string{},
	}
	for _, answer := range r.Answers {
		body.Answers[answer.Name] = answer.Text
	}
	for _, entry := range r.Environment {
		body.Environment[entry.Key] = entry.Value
	}
	if r.SharedTraceExternalID != "" {
		body.SharedTrace = &wireSharedTrace{ExternalID: r.SharedTraceExternalID}
	}
	return json.Marshal(body)
}

type wireReport struct {
	Schema      string            `json:"schema"`
	ReportID    string            `json:"report_id"`
	Kind        string            `json:"kind"`
	Answers     map[string]string `json:"answers"`
	Environment map[string]string `json:"environment"`
	SharedTrace *wireSharedTrace  `json:"shared_trace,omitempty"`
}

type wireSharedTrace struct {
	ExternalID string `json:"external_id"`
}

// Review is the report as the person reviews it before saying yes: every answer in full under its
// label, then the environment and the attached trace, exactly as they will be sent.
func (r Report) Review() string {
	var b strings.Builder
	title := "Bug report"
	if r.Kind == KindGeneral {
		title = "Feedback"
	}
	fmt.Fprintf(&b, "%s for the Beacon team\n", title)
	for _, answer := range r.Answers {
		fmt.Fprintf(&b, "\n%s (%s):\n", answer.Label, answer.Name)
		for _, line := range strings.Split(answer.Text, "\n") {
			fmt.Fprintf(&b, "  %s\n", line)
		}
	}
	if len(r.Environment) > 0 {
		b.WriteString("\nEnvironment (added by the Beacon CLI):\n")
		for _, entry := range r.Environment {
			fmt.Fprintf(&b, "  %s: %s\n", entry.Key, entry.Value)
		}
	}
	if r.SharedTraceExternalID != "" {
		fmt.Fprintf(&b, "\nAttached shared trace: %s", r.SharedTraceExternalID)
		if r.SharedTraceURL != "" {
			fmt.Fprintf(&b, " (%s)", r.SharedTraceURL)
		}
		b.WriteString("\n")
	}
	return b.String()
}
