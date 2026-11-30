package beaconevent

import (
	"go.opentelemetry.io/collector/pdata/pcommon"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// The Claude Code API body policy cuts a fetched page and each MCP tool description before any
// exporter sees the record, so it is the one that holds the whole text to find the excerpts past
// the cut in (asymptoteobserve.Excerpter.ExcerptsOf). It carries them beside the text it kept, as
// attributes that beaconjson reads back into the event's content marker.

// putExcerpts writes excerpts and their scan in m under excerptsKey and scanKey; nothing without
// a scan.
func putExcerpts(m pcommon.Map, excerptsKey, scanKey string, excerpts []asymptoteobserve.ContentExcerpt, scan *asymptoteobserve.ExcerptScanInfo) {
	if scan == nil {
		return
	}
	if len(excerpts) > 0 {
		list := m.PutEmptySlice(excerptsKey)
		for _, x := range excerpts {
			entry := list.AppendEmpty().SetEmptyMap()
			entry.PutInt("offset", int64(x.Offset))
			entry.PutStr("text", x.Text)
			if x.Folded {
				entry.PutBool("folded", true)
			}
		}
	}
	s := m.PutEmptyMap(scanKey)
	s.PutStr("plan", scan.Plan)
	s.PutInt("scanned", int64(scan.Scanned))
	s.PutBool("complete", scan.Complete)
	if scan.Candidates > 0 {
		s.PutInt("candidates", int64(scan.Candidates))
	}
}

// excerptsFromAttrs reads back what putExcerpts wrote, as excerpts of field.
func excerptsFromAttrs(attrs map[string]interface{}, excerptsKey, scanKey, field string) ([]asymptoteobserve.ContentExcerpt, *asymptoteobserve.ExcerptScanInfo) {
	fields, ok := attrs[scanKey].(map[string]interface{})
	if !ok {
		return nil, nil
	}
	scan := &asymptoteobserve.ExcerptScanInfo{Plan: FirstString(fields, "plan")}
	scan.Scanned, _ = IntAttr(fields, "scanned")
	scan.Complete, _ = BoolAttr(fields, "complete")
	scan.Candidates, _ = IntAttr(fields, "candidates")
	entries, _ := attrs[excerptsKey].([]interface{})
	var excerpts []asymptoteobserve.ContentExcerpt
	for _, entry := range entries {
		fields, _ := entry.(map[string]interface{})
		text, _ := fields["text"].(string)
		if text == "" {
			continue
		}
		x := asymptoteobserve.ContentExcerpt{Field: field, Text: text}
		x.Offset, _ = IntAttr(fields, "offset")
		x.Folded, _ = BoolAttr(fields, "folded")
		excerpts = append(excerpts, x)
	}
	return excerpts, scan
}

// withExcerpts sets a content marker's excerpts and scan, which describe the whole text the marker
// is computed over only a head of.
func withExcerpts(content *asymptoteobserve.ContentInfo, excerpts []asymptoteobserve.ContentExcerpt, scan *asymptoteobserve.ExcerptScanInfo) {
	if scan != nil {
		content.Excerpts, content.ExcerptScan = excerpts, scan
	}
}
