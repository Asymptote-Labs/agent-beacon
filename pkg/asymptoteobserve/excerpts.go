package asymptoteobserve

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/textscan"
)

// A writer keeps the first DefaultStringLimit bytes of a prompt, of a tool description and of a
// command's output, and cuts every string of a tool result, and the threat rules read only what it
// kept. Before it cuts one of those texts, a writer with an Excerpter keeps beside the event, in
// its content marker, the excerpts of the whole redacted text that the active rules would match
// on past the cut (textscan.Finder): one around each match a rule needs, only when that rule's
// whole condition holds of the whole text. The engine reads each field as its text followed by
// its excerpts.
//
// The excerpts and their scan are found once, by the writer that has the whole text: the scan is
// what says the event's texts were cut, so a writer records it whenever it cuts one, even when its
// plan has no rule on the field. An event written again (a spool's drain, the collector reading a
// hook's line, a re-sanitize) holds only what was kept, so a writer keeps the excerpts and scan an
// event carries, cleaned (cleanExcerpts), and never searches what is left of its texts as if they
// were whole: a Read result's strings each cut to the limit still join past what rules read, and
// searching that would replace what the first writer found and say the search was complete. Only
// the caller knows it is writing again a line that was already written, and says so
// (DecodeWrittenEvent, ExcerptWrittenEventMap); a fresh event's texts are always searched, so
// nothing in them can stop the search. A written line with no scan comes from a writer that kept
// no excerpts: where its cut shows (cutByWriter), it gets a scan that is not complete, and no
// search.

// The budgets a writer reads a cut text with, past what it keeps (Excerpter.Budget). The hooks
// and the gateway answer while an agent waits, and read less; session sync and the collector work
// after the fact. A text longer than its budget is searched as far as the budget reaches, and the
// event says the search was not complete.
const (
	InlineExcerptBudget     = 256 << 10
	BackgroundExcerptBudget = 1 << 20
)

// Excerpter finds the excerpts of the texts a writer cuts, with the excerpt plan at PlanPath
// (textscan.PlanPath of the rules store), or with the plan of the rules embedded in this Beacon
// when PlanPath is empty, or names a plan it cannot use. A store's PlanPath that does not exist
// yet, as after an upgrade from a Beacon that wrote only the plan of textscan.CompatFields, is
// read as the store's compat plan when that one exists (textscan.CompatPlanFor), so the store's
// rules keep their excerpts on those fields until install, repair or `beacon rules` writes the
// whole plan. The plan is read only when a text is cut (or Load is called), and read again when
// the file changes. It is safe for concurrent use.
//
// A plan it cannot use is never passed over in silence: Load returns why, for the writer that was
// given PlanPath to refuse it where it is configured, and ReportPlanErrors tells a long-lived
// writer when a plan it was using changes into one it cannot. Each event's excerpt_scan.plan
// names the plan it was searched with.
type Excerpter struct {
	PlanPath string
	Budget   int

	mu      sync.Mutex
	finder  *textscan.Finder
	stamp   planStamp
	planErr error
	reports map[*func(error)]struct{}
}

// planStamp is what says the plan file changed: which file was read (PlanPath or its compat
// plan), and its state.
type planStamp struct {
	ok      bool
	path    string
	modTime time.Time
	size    int64
	mode    os.FileMode
}

var (
	excerpters    sync.Map // excerpterKey -> *Excerpter
	baselineScans = sync.OnceValue(func() *textscan.Finder {
		f, err := textscan.NewFinder(textscan.BaselinePlan())
		if err != nil {
			panic("asymptoteobserve: the embedded excerpt plan: " + err.Error())
		}
		return f
	})
)

type excerpterKey struct {
	path   string
	budget int
}

// ExcerptsFor returns the process's Excerpter for a plan path and budget, so a long-lived writer
// reads its plan once and again only when it changes.
func ExcerptsFor(planPath string, budget int) *Excerpter {
	key := excerpterKey{planPath, budget}
	if x, ok := excerpters.Load(key); ok {
		return x.(*Excerpter)
	}
	x, _ := excerpters.LoadOrStore(key, &Excerpter{PlanPath: planPath, Budget: budget})
	return x.(*Excerpter)
}

// scans returns the finder of the current plan.
func (x *Excerpter) scans() *textscan.Finder {
	f, _ := x.load()
	return f
}

// Load reads the plan at PlanPath, or its store's compat plan when PlanPath does not exist and that
// one does, unless it was read and has not changed since, and returns why the Excerpter cannot
// search with it, if it cannot: neither file exists (the error matches fs.ErrNotExist), it is
// refused (textscan.ReadPlanFile) or it is not a plan this Beacon searches with. The Excerpter
// then searches with the plan of the rules embedded in Beacon until the file changes. An empty
// PlanPath is that plan, and no error.
func (x *Excerpter) Load() error {
	_, err := x.load()
	return err
}

// ReportPlanErrors calls report with why the Excerpter cannot use the plan at PlanPath: at once,
// when the plan it last read is one it cannot use, then each time a search or Load finds that the
// file changed into one it cannot, once a change, until stop is called. A long-lived writer that
// calls it and then Load hears of every plan it cannot use, once.
func (x *Excerpter) ReportPlanErrors(report func(error)) (stop func()) {
	key := &report
	x.mu.Lock()
	if x.reports == nil {
		x.reports = map[*func(error)]struct{}{}
	}
	x.reports[key] = struct{}{}
	current := x.planErr
	x.mu.Unlock()
	if current != nil {
		report(current)
	}
	return func() {
		x.mu.Lock()
		delete(x.reports, key)
		x.mu.Unlock()
	}
}

// load returns the finder of the current plan and the error Load returns.
func (x *Excerpter) load() (*textscan.Finder, error) {
	var stamp planStamp
	var statErr error
	if x.PlanPath != "" {
		path := x.PlanPath
		info, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			if compat := textscan.CompatPlanFor(path); compat != "" {
				if compatInfo, compatErr := os.Lstat(compat); compatErr == nil {
					path, info, err = compat, compatInfo, nil
				}
			}
		}
		if err == nil {
			stamp = planStamp{ok: true, path: path, modTime: info.ModTime(), size: info.Size(), mode: info.Mode()}
		} else {
			statErr = fmt.Errorf("excerpt plan: %w", err)
		}
	}
	x.mu.Lock()
	if x.finder != nil && stamp == x.stamp {
		f, err := x.finder, x.planErr
		x.mu.Unlock()
		return f, err
	}
	f, err := baselineScans(), statErr
	if stamp.ok {
		f, err = readScans(stamp.path)
	}
	x.finder, x.stamp, x.planErr = f, stamp, err
	var reports []func(error)
	if err != nil {
		for report := range x.reports {
			reports = append(reports, *report)
		}
	}
	x.mu.Unlock()
	for _, report := range reports {
		report(err)
	}
	return f, err
}

// readScans is the finder of the plan at path, or the baseline's and why that plan cannot be used.
func readScans(path string) (*textscan.Finder, error) {
	plan, err := textscan.ReadPlanFile(path)
	if err != nil {
		return baselineScans(), err
	}
	f, err := textscan.NewFinder(plan)
	if err != nil {
		return baselineScans(), fmt.Errorf("excerpt plan %s: %w", path, err)
	}
	return f, nil
}

// cutText is one text a writer cut: the field, the whole text as it was, its redaction when a
// marker already computed it, and the text the writer kept (head), as rules read it.
type cutText struct {
	field, whole, redacted, head string
}

// excerptsOf searches the cut texts and returns the excerpts and scan the marker records: a scan
// whenever there is a cut text, even when the plan has no rule on its field (see above). Each text
// is searched first as it was, and redacted only when a rule's condition holds of it: redaction is
// what costs, and most long texts are no finding. It is then redacted only as far as the search
// reads it (textscan.Reach), which is the whole text's redaction that far, so a writer that
// answers while an agent waits does work bounded by its budget however long the text. The
// excerpts kept are always of the redacted text. (Redaction can shorten a gap a bounded pattern
// spans, so a match it makes possible is not seen; the head has the same limit.)
func (x *Excerpter) excerptsOf(texts []cutText, redact bool) ([]ContentExcerpt, *ExcerptScanInfo) {
	if len(texts) == 0 {
		return nil, nil
	}
	f := x.scans()
	var excerpts []ContentExcerpt
	scan := &ExcerptScanInfo{Plan: f.Plan(), Complete: true}
	room := textscan.MaxExcerptBytes
	for _, t := range texts {
		if !f.Reads(t.field) {
			continue
		}
		full := t.redacted
		if full == "" {
			full = t.whole
		}
		res, _ := f.Find(t.field, t.head, full, x.Budget, room)
		if t.redacted == "" && redact && res.Matched {
			res, _ = f.Find(t.field, t.head, redactBeforeCut(t.whole, textscan.Reach(t.head, x.Budget)), x.Budget, room)
		}
		scan.Scanned += res.Scanned
		scan.Complete = scan.Complete && res.Complete
		scan.Candidates += res.Candidates
		if t.redacted == "" && redact && !res.Matched {
			continue // the excerpts of a text not redacted are never kept
		}
		for _, e := range res.Excerpts {
			room -= textscan.EscapedLen(e.Text)
			excerpts = append(excerpts, ContentExcerpt{Field: e.Field, Offset: e.Offset, Text: e.Text, Folded: e.Folded})
		}
	}
	return excerpts, scan
}

// ExcerptsOf searches one text a writer cuts itself, already redacted whole (redacted), past what it
// keeps of it (head, as rules read it), and returns the excerpts and scan the event's content
// marker records: none when it is not cut. A nil Excerpter finds none. It is
// for a writer that cuts a text before the event is built (the collector's Claude Code API body
// policy), where Excerpt has no whole text left to search.
func (x *Excerpter) ExcerptsOf(field, head, redacted string) ([]ContentExcerpt, *ExcerptScanInfo) {
	if x == nil || len(redacted) <= len(head) {
		return nil, nil
	}
	return x.excerptsOf([]cutText{{field: field, whole: redacted, redacted: redacted, head: head}}, true)
}

// ExcerptCut is what an Excerpter needs of an event's texts before a writer cuts them: each text
// a rule reads that is longer than the writer keeps, whole, or whether an earlier writer already
// cut them (precut). The zero value holds none.
type ExcerptCut struct {
	prompt, description, result, output string
	precut                              bool
}

// Size is how many bytes of text the cut holds.
func (c ExcerptCut) Size() int {
	return len(c.prompt) + len(c.description) + len(c.result) + len(c.output)
}

// Cut records an event's texts a rule reads that its writer is about to cut, for Excerpt to search
// once the event is sanitized. A nil Excerpter, an event whose content is not retained, or one an
// earlier writer already cut, whose marker records its scan, records none: what the event holds of
// its texts is no longer whole, and it keeps the excerpts that writer found. An event decoded from
// a line a writer wrote without a scan (DecodeWrittenEvent), whose texts show that writer's cut,
// records that it was cut, and Excerpt says its scan is not complete: the text past that cut is
// gone.
func (x *Excerpter) Cut(event *Event) ExcerptCut {
	var c ExcerptCut
	if x == nil || event.Content != nil && (!event.Content.Included || event.Content.Retention == ContentRetentionMetadata || event.Content.ExcerptScan != nil) {
		return c
	}
	g := event.GenAI
	var tool *GenAIToolInfo
	if g != nil {
		tool = g.Tool
	}
	ingested := tool != nil && tool.Call != nil && tool.Call.Result != nil && IngestedToolResult(*event)
	if event.written && (event.Prompt != nil && cutByWriter(event.Prompt.Text) || tool != nil && cutByWriter(tool.Description) || ingested && anyCutByWriter(tool.Call.Result) ||
		event.Command != nil && cutByWriter(event.Command.Output)) {
		c.precut = true
		return c
	}
	if event.Prompt != nil && len(event.Prompt.Text) > DefaultStringLimit {
		c.prompt = event.Prompt.Text
	}
	if event.Command != nil && len(event.Command.Output) > DefaultStringLimit {
		c.output = event.Command.Output
	}
	if tool != nil {
		if len(tool.Description) > DefaultStringLimit {
			c.description = tool.Description
		}
		if ingested {
			if whole := ToolResultPlainText(tool.Call.Result); len(whole) > DefaultStringLimit {
				c.result = whole
			}
		}
	}
	return c
}

// DecodeWrittenEvent decodes an event from a line a writer already wrote (a line staged in a
// workspace spool), so that the writer that writes it again knows what its texts are: what that
// writer kept, not whole (Cut). A fresh event is never decoded this way.
func DecodeWrittenEvent(line []byte) (Event, error) {
	var event Event
	if err := json.Unmarshal(line, &event); err != nil {
		return Event{}, err
	}
	event.written = true
	return event, nil
}

// cutByWriter reports whether text, of a line a writer wrote, is what that writer's cut at
// DefaultStringLimit left of a longer one: it ends with the mark TruncateString leaves, at the
// length that cut leaves. It is asked only of a written line that carries no scan, which says
// whether that writer cut anything; never of a fresh event, whose text is whatever its source
// sent, and could end so on purpose to look already cut.
func cutByWriter(text string) bool {
	n := len(text)
	return n <= DefaultStringLimit && n >= DefaultStringLimit-len(truncatedMark)-utf8.UTFMax && strings.HasSuffix(text, truncatedMark)
}

// anyCutByWriter reports whether a string in v, a tool result as JSON decodes one, is cutByWriter.
func anyCutByWriter(v interface{}) bool {
	switch t := v.(type) {
	case string:
		return cutByWriter(t)
	case map[string]interface{}:
		for _, item := range t {
			if anyCutByWriter(item) {
				return true
			}
		}
	case []interface{}:
		for _, item := range t {
			if anyCutByWriter(item) {
				return true
			}
		}
	}
	return false
}

// precutScan is the scan of an event an earlier writer cut without searching it: this writer's
// plan, nothing read, and not complete.
func (x *Excerpter) precutScan() *ExcerptScanInfo {
	return &ExcerptScanInfo{Plan: x.scans().Plan()}
}

// Excerpt adds to event, as its writer sanitized it, the excerpts of what the cut c recorded
// removed, and their scan, reusing the redaction the event's content marker computed of the same
// text. It then lets go of that redaction, which the marker holds only for this: an event a writer
// keeps in memory after it is written (the gateway's queued records) must not keep a whole text
// alive. A nil Excerpter keeps no excerpts.
func (x *Excerpter) Excerpt(event *Event, c ExcerptCut, redact bool) {
	var texts []cutText
	if c.prompt != "" && event.Prompt != nil {
		texts = append(texts, textCut(event, textscan.FieldPromptText, c.prompt, event.Prompt.Text))
	}
	if c.result != "" && event.GenAI != nil && event.GenAI.Tool != nil && event.GenAI.Tool.Call != nil {
		head := CleanString(ToolResultPlainText(event.GenAI.Tool.Call.Result), DefaultStringLimit, true)
		texts = append(texts, textCut(event, textscan.FieldToolResultText, c.result, head))
	}
	if c.description != "" && event.GenAI != nil && event.GenAI.Tool != nil {
		texts = append(texts, textCut(event, textscan.FieldToolDescription, c.description, event.GenAI.Tool.Description))
	}
	if c.output != "" && event.Command != nil {
		texts = append(texts, textCut(event, textscan.FieldCommandOutput, c.output, event.Command.Output))
	}
	var excerpts []ContentExcerpt
	var scan *ExcerptScanInfo
	if x != nil {
		if c.precut {
			scan = x.precutScan()
		} else {
			excerpts, scan = x.excerptsOf(texts, redact)
		}
	}
	if scan == nil && (event.Content == nil || event.Content.redaction == nil) {
		return
	}
	content := ContentInfo{Retention: ContentRetentionFull, Included: true}
	if event.Content != nil {
		content = *event.Content
	}
	content.redaction = nil
	if scan != nil {
		content.Excerpts, content.ExcerptScan = excerpts, scan
	}
	event.Content = &content
}

// textCut is the cutText of field, with the redaction of whole the event's content marker holds.
func textCut(event *Event, field, whole, head string) cutText {
	redacted, _ := event.Content.redactionOf(whole)
	return cutText{field: field, whole: whole, redacted: redacted, head: head}
}

// ExcerptEventMap is SanitizeEventWith's excerpts for an event in the map form the hook adapter
// assembles, before it sanitizes the map: the texts are read as they are, the heads are what the
// sanitizer will keep, and the excerpts and scan go in the event's content marker, made when the
// event has none, exactly as the typed marker writes them. An event whose marker already records
// a scan keeps it and its excerpts, cleaned as SanitizeEventWith cleans them, and is not searched
// again (see above).
func (x *Excerpter) ExcerptEventMap(event map[string]interface{}) {
	x.excerptEventMap(event, false)
}

// ExcerptWrittenEventMap is ExcerptEventMap for an event decoded from a line a writer already wrote
// (a line staged in a workspace spool), as DecodeWrittenEvent is for the typed writers.
func (x *Excerpter) ExcerptWrittenEventMap(event map[string]interface{}) {
	x.excerptEventMap(event, true)
}

func (x *Excerpter) excerptEventMap(event map[string]interface{}, written bool) {
	content, _ := event["content"].(map[string]interface{})
	if content != nil {
		if content["excerpts"] != nil || content["excerpt_scan"] != nil {
			cleanExcerptFields(content)
		}
		if content["excerpt_scan"] != nil {
			return
		}
		if retention, _ := content["retention"].(string); retention == ContentRetentionMetadata {
			return
		}
		if included, ok := content["included"].(bool); ok && !included {
			return
		}
	}
	child := func(m map[string]interface{}, key string) map[string]interface{} {
		v, _ := m[key].(map[string]interface{})
		return v
	}
	str := func(m map[string]interface{}, key string) string {
		v, _ := m[key].(string)
		return v
	}
	if ingested := ingestedToolResultOfMap(event); written && (cutByWriter(str(child(event, "prompt"), "text")) || cutByWriter(str(child(child(event, "gen_ai"), "tool"), "description")) ||
		ingested && anyCutByWriter(child(child(child(event, "gen_ai"), "tool"), "call")["result"]) || cutByWriter(str(child(event, "command"), "output"))) {
		if content == nil {
			content = map[string]interface{}{"retention": ContentRetentionFull, "included": true}
			event["content"] = content
		}
		setExcerptFields(content, nil, x.precutScan())
		return
	}
	var texts []cutText
	if text := str(child(event, "prompt"), "text"); len(text) > DefaultStringLimit {
		texts = append(texts, cutText{field: textscan.FieldPromptText, whole: text, head: CleanString(text, DefaultStringLimit, true)})
	}
	genAI := child(event, "gen_ai")
	tool := child(genAI, "tool")
	if result, ok := child(tool, "call")["result"]; ok && result != nil && ingestedToolResultOfMap(event) {
		if whole := ToolResultPlainText(result); len(whole) > DefaultStringLimit {
			cut := SanitizeSlice([]interface{}{result}, PrivacyOptions{RedactSecrets: true, StringLimit: DefaultStringLimit})[0]
			head := CleanString(ToolResultPlainText(cut), DefaultStringLimit, true)
			texts = append(texts, cutText{field: textscan.FieldToolResultText, whole: whole, head: head})
		}
	}
	if text := str(tool, "description"); len(text) > DefaultStringLimit {
		texts = append(texts, cutText{field: textscan.FieldToolDescription, whole: text, head: CleanString(text, DefaultStringLimit, true)})
	}
	if text := str(child(event, "command"), "output"); len(text) > DefaultStringLimit {
		texts = append(texts, cutText{field: textscan.FieldCommandOutput, whole: text, head: CleanString(text, DefaultStringLimit, true)})
	}
	excerpts, scan := x.excerptsOf(texts, true)
	if scan == nil {
		return
	}
	if content == nil {
		content = map[string]interface{}{"retention": ContentRetentionFull, "included": true}
		event["content"] = content
	}
	delete(content, "excerpts")
	setExcerptFields(content, excerpts, scan)
}

// ingestedToolResultOfMap is IngestedToolResult of an event in map form.
func ingestedToolResultOfMap(event map[string]interface{}) bool {
	str := func(v interface{}, keys ...string) string {
		for _, key := range keys {
			m, _ := v.(map[string]interface{})
			v = m[key]
		}
		s, _ := v.(string)
		return s
	}
	return IngestedToolResult(Event{
		Event: EventInfo{Action: str(event, "event", "action")},
		MCP:   &MCPInfo{Server: str(event, "mcp", "server"), Tool: str(event, "mcp", "tool")},
		Tool:  &ToolInfo{Name: str(event, "tool", "name"), Path: str(event, "tool", "path")},
		GenAI: &GenAIInfo{Tool: &GenAIToolInfo{Name: str(event, "gen_ai", "tool", "name")}},
	})
}

// cleanExcerpts sanitizes excerpts an event already carries, as an event read back from a log or a
// spool and written again does: only the fields excerpts extend, each text redacted and cut, at
// most textscan.MaxExcerpts a field and textscan.MaxExcerptBytes in all. What is dropped leaves
// the scan not complete.
func cleanExcerpts(content *ContentInfo, redact bool) {
	if len(content.Excerpts) == 0 {
		return
	}
	kept := make([]ContentExcerpt, 0, len(content.Excerpts))
	perField := map[string]int{}
	room := textscan.MaxExcerptBytes
	dropped := false
	for _, x := range content.Excerpts {
		x.Text = CleanString(x.Text, textscan.MaxExcerptText, redact)
		size := textscan.EscapedLen(x.Text)
		if !textscan.IsField(x.Field) || perField[x.Field] >= textscan.MaxExcerpts || size > room {
			dropped = true
			continue
		}
		perField[x.Field]++
		room -= size
		kept = append(kept, x)
	}
	content.Excerpts = kept
	if dropped && content.ExcerptScan != nil {
		scan := *content.ExcerptScan
		scan.Complete = false
		content.ExcerptScan = &scan
	}
}

// cleanExcerptFields is cleanExcerpts for a content marker of the map form: its excerpts and scan
// are read as the typed marker decodes them, cleaned, and written back as setExcerptFields writes
// them. Excerpts that do not decode are dropped, leaving the scan not complete; a scan that does
// not decode is dropped.
func cleanExcerptFields(content map[string]interface{}) {
	var carried ContentInfo
	if decodeAs(content["excerpt_scan"], &carried.ExcerptScan) != nil {
		carried.ExcerptScan = nil
	}
	if decodeAs(content["excerpts"], &carried.Excerpts) != nil {
		carried.Excerpts = nil
		if carried.ExcerptScan != nil {
			carried.ExcerptScan.Complete = false
		}
	}
	cleanExcerpts(&carried, true)
	delete(content, "excerpts")
	delete(content, "excerpt_scan")
	setExcerptFields(content, carried.Excerpts, carried.ExcerptScan)
}

// decodeAs reads v, a value of the map form, into out as encoding/json decodes its encoding.
func decodeAs(v, out interface{}) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, out)
}
