package beaconevent

import (
	"go.opentelemetry.io/collector/pdata/pcommon"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// The Claude Code API body policy cuts a fetched page and each MCP tool description before any
// exporter sees the record, so it is the one that holds the whole text. It computes the content
// marker of the whole text there (asymptoteobserve.CutContent, with the excerpts past the cut from
// Excerpter.ExcerptsOf) and carries that marker beside the copy it kept, as attributes beaconjson
// reads back as the event's marker. Nothing after the cut computes a marker over the copy: that
// would hash and size a head, so two texts differing only past the cut would carry one
// content.hash, and the listings keyed on it would take a changed description for a repeat.

// contentAttrs names the attributes a content marker travels in.
type contentAttrs struct{ truncated, redacted, hash, bytes, excerpts, scan string }

// keys lists every attribute the marker can occupy.
func (k contentAttrs) keys() []string {
	return []string{k.truncated, k.redacted, k.hash, k.bytes, k.excerpts, k.scan}
}

// putContent writes content in m under keys; nothing for no marker.
func putContent(m pcommon.Map, keys contentAttrs, content *asymptoteobserve.ContentInfo) {
	if content == nil {
		return
	}
	if content.Truncated {
		m.PutBool(keys.truncated, true)
	}
	if content.Redacted {
		m.PutBool(keys.redacted, true)
	}
	m.PutStr(keys.hash, content.Hash)
	m.PutInt(keys.bytes, int64(content.Bytes))
	putExcerpts(m, keys.excerpts, keys.scan, content.Excerpts, content.ExcerptScan)
}

// contentFromAttrs reads back the marker putContent wrote, its excerpts as excerpts of field.
func contentFromAttrs(attrs map[string]interface{}, keys contentAttrs, field string) *asymptoteobserve.ContentInfo {
	content := &asymptoteobserve.ContentInfo{
		Retention: asymptoteobserve.ContentRetentionFull,
		Included:  true,
		Hash:      FirstString(attrs, keys.hash),
	}
	content.Bytes, _ = IntAttr(attrs, keys.bytes)
	content.Truncated, _ = BoolAttr(attrs, keys.truncated)
	content.Redacted, _ = BoolAttr(attrs, keys.redacted)
	content.Excerpts, content.ExcerptScan = excerptsFromAttrs(attrs, keys.excerpts, keys.scan, field)
	return content
}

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
