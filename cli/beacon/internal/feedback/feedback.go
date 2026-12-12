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
	"crypto/hmac"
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
	if i := hiddenTextAt(value); i >= 0 {
		r, _ := utf8.DecodeRuneInString(value[i:])
		return draftErrorf(field.Name, "%q contains the invisible character %U, which could hide text from the review", field.Name, r)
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
// than newline and tab; every format character (Unicode category Cf: the bidirectional marks,
// zero-width spaces and joiners, word joiners, the byte order mark and the tag characters, which
// can spell out a whole hidden message); every other default-ignorable character (the combining
// grapheme joiner, Hangul fillers, Khmer inherent vowels, the reserved tag-plane code points); every
// variation selector except the two emoji presentation selectors, which hiddenTextAt allows in their
// one place; and the braille blank, which terminals draw as nothing. A zero-width joiner inside an
// emoji sequence is refused too: an answer can say the same in words.
func hidesText(r rune) bool {
	switch {
	case r == '\n' || r == '\t':
		return false
	case isPresentationSelector(r):
		return false
	case unicode.IsControl(r), unicode.Is(unicode.Cf, r):
		return true
	case unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r), unicode.Is(unicode.Variation_Selector, r):
		return true
	case r == 0x2800:
		return true
	}
	return false
}

// isPresentationSelector reports U+FE0E and U+FE0F, which ask for the text or emoji form of the
// symbol before them and are invisible themselves.
func isPresentationSelector(r rune) bool { return r == 0xFE0E || r == 0xFE0F }

// HiddenTextAt is hiddenTextAt for other text a person approves from how a terminal shows it,
// such as a memory before it is approved or installed as an Agent Skill.
func HiddenTextAt(value string) int { return hiddenTextAt(value) }

// hiddenTextAt returns the byte offset of the first character in value that a terminal would not
// show, or -1. A presentation selector is allowed only straight after a symbol (category So, which
// every emoji that takes one is), so it can carry no message: anywhere else, including after
// another selector or after a letter, it would be an invisible bit of one.
func hiddenTextAt(value string) int {
	prev := rune(-1)
	for i, r := range value {
		if hidesText(r) {
			return i
		}
		if isPresentationSelector(r) && (prev < 0 || !unicode.Is(unicode.So, prev)) {
			return i
		}
		prev = r
	}
	return -1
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

// scrubHome writes home as ~ wherever an answer names it as a whole path: not as the tail of a
// longer path (/mnt/backup/home/ann), and not as the start of a longer name (/home/anna), though a
// sentence may end straight after it (/home/ann.). Every spelling an agent is likely to write is
// looked for (homeSpellings): on Windows that is both separators, JSON's doubled backslash, the
// Git Bash and WSL forms, and any letter case, since Windows paths are not case-sensitive.
func scrubHome(value, home string) string {
	spellings, fold := homeSpellings(home)
	if len(spellings) == 0 {
		return value
	}
	haystack := value
	if fold {
		haystack = asciiLower(value)
	}
	var b strings.Builder
	last := 0
	for i := 0; i < len(value); {
		matched := 0
		for _, spelling := range spellings {
			if len(spelling) > matched && strings.HasPrefix(haystack[i:], spelling) && homeBoundaries(value, i, i+len(spelling)) {
				matched = len(spelling)
			}
		}
		if matched == 0 {
			_, size := utf8.DecodeRuneInString(value[i:])
			i += size
			continue
		}
		b.WriteString(value[last:i])
		b.WriteString("~")
		i += matched
		last = i
	}
	b.WriteString(value[last:])
	return b.String()
}

// homeSpellings lists the ways an answer may write home, longest first, and whether to compare
// them without regard to (ASCII) letter case.
func homeSpellings(home string) ([]string, bool) {
	home = strings.TrimRight(home, `/\`)
	if len(home) < 2 {
		return nil, false
	}
	windows := len(home) >= 2 && home[1] == ':' && ('a' <= home[0]|0x20 && home[0]|0x20 <= 'z')
	if !windows && !strings.Contains(home, `\`) {
		return []string{home}, false
	}
	home = asciiLower(home)
	forward := strings.ReplaceAll(home, `\`, "/")
	set := map[string]bool{
		home:                                true,
		forward:                             true,
		strings.ReplaceAll(home, `\`, `\\`): true,
	}
	if windows {
		rest := forward[2:]
		set["/"+forward[:1]+rest] = true          // Git Bash, MSYS: /c/Users/ann
		set["/mnt/"+forward[:1]+rest] = true      // WSL: /mnt/c/Users/ann
		set["/cygdrive/"+forward[:1]+rest] = true // Cygwin
	}
	spellings := make([]string, 0, len(set))
	for spelling := range set {
		spellings = append(spellings, spelling)
	}
	sort.Slice(spellings, func(i, j int) bool { return len(spellings[i]) > len(spellings[j]) })
	return spellings, true
}

// homeBoundaries reports whether value[start:end] stands as a whole path: nothing that continues a
// path name before it, and after it the end, a separator, or anything but a name character. A full
// stop continues the name only when a name character follows it.
func homeBoundaries(value string, start, end int) bool {
	if start > 0 {
		before, _ := utf8.DecodeLastRuneInString(value[:start])
		if isNameRune(before) || before == '.' {
			return false
		}
	}
	if end == len(value) {
		return true
	}
	next, size := utf8.DecodeRuneInString(value[end:])
	switch {
	case next == '/' || next == '\\':
		return true
	case next == '.':
		after, _ := utf8.DecodeRuneInString(value[end+size:])
		return end+size == len(value) || !isNameRune(after)
	}
	return !isNameRune(next)
}

func isNameRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-'
}

// asciiLower lowers ASCII letters only, so byte offsets stay the same.
func asciiLower(value string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, value)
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

// ReportIDFor derives a prepared report's id from exactly what it sends (the kind, the redacted
// answers, the environment and the attached trace), keyed with a secret that never leaves the
// machine: an HMAC-SHA256, written as a version 5 style UUID. So the same report from the same
// machine always gets the same id (`beacon feedback send --print` shows the id the send will use,
// and a send repeated after a lost answer is stored once), two people who write the same words get
// different ids, adding a trace to a report already sent makes a new report, and the id says
// nothing about text redaction took out, which never reaches the hash.
func ReportIDFor(key []byte, r Report) string {
	h := hmac.New(sha256.New, key)
	field := func(parts ...string) {
		for _, part := range parts {
			// Every part is length-prefixed, so no two different reports hash the same bytes.
			fmt.Fprintf(h, "%d:%s", len(part), part)
		}
	}
	field(SchemaVersion, r.Kind)
	for _, answer := range r.Answers {
		field("answer", answer.Name, answer.Text)
	}
	for _, entry := range r.Environment {
		field("environment", entry.Key, entry.Value)
	}
	field("shared_trace", r.SharedTraceExternalID)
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
