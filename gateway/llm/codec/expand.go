package codec

import (
	"bytes"
	"fmt"
	"unsafe"

	"github.com/asymptote-labs/agent-beacon/gateway/llm"
)

// Expand decodes the elided messages of a skimmed request from index from on, and, before it,
// every elided message holding a call that a tool result among them answers, so that analysis
// reads those messages as it reads what the skim decoded. A skim decodes what is new since the
// model's last turn; a caller that finds more of the history new (history it cannot match to what
// it saw before) expands the request from there. r.Elided keeps the volume of what stays elided.
// A message no element holds, and a request a full decode produced, are left as they are.
//
// An element that does not decode as its skim read it is left elided, whole, and the rest are
// still decoded: the error, the first such element's, does not cost the caller the messages
// that did decode. A caller tells the ones that did not by Message.Elided.
func Expand(p llm.Protocol, r *llm.Request, from int) error {
	c, ok := For(p)
	if !ok {
		return fmt.Errorf("codec: unknown protocol %q", p)
	}
	sc := c.(skimCodec)
	msgs := r.Messages
	var vol volumes
	for ch, v := range r.Elided {
		x := &vol[channelIndex(ch)]
		x.Items += v.Items
		x.Bytes += v.Bytes
	}
	changed := false
	var failed error
	// decode decodes the element holding message i, and returns the index after it: an element
	// that fails is decoded once, not once for each message it holds.
	decode := func(i int) int {
		if !msgs[i].Elided || msgs[i].Raw == nil {
			return i + 1
		}
		lo, hi := i, i+1
		for lo > 0 && sameRaw(&msgs[lo-1], &msgs[i]) {
			lo--
		}
		for hi < len(msgs) && sameRaw(&msgs[hi], &msgs[i]) {
			hi++
		}
		decoded, _, _, err := sc.decode(msgs[i].Raw, nil)
		if err == nil && len(decoded) != hi-lo {
			err = fmt.Errorf("codec: expand: an element decodes to %d messages, skimmed %d", len(decoded), hi-lo)
		}
		for k := 0; err == nil && k < len(decoded); k++ {
			if decoded[k].Role != msgs[lo+k].Role {
				err = fmt.Errorf("codec: expand: an element decodes to role %s, skimmed %s", decoded[k].Role, msgs[lo+k].Role)
			}
		}
		if err != nil {
			if failed == nil {
				failed = err
			}
			return hi
		}
		for k := range decoded {
			m := &msgs[lo+k]
			m.Parts, m.Elided = decoded[k].Parts, false
			vol.addParts(m.Role, m.Parts, -1)
		}
		changed = true
		return hi
	}
	from = max(from, 0)
	for i := from; i < len(msgs); {
		i = decode(i)
	}
	if p == llm.GeminiGenerateContent {
		// Gemini results usually name a call rather than carrying its ID, and Gemini CLI gives a
		// result a client-generated ID that may not identify the model call. Decode the immediately
		// preceding assistant element when a result has no ID or its explicit ID matches no visible
		// call, then run the same name-and-order binding as a full request decode.
		for i := from; i < len(msgs); i++ {
			unresolved := false
			var calls []llm.ToolCall
			if i > 0 && msgs[i-1].Role == llm.RoleAssistant && !msgs[i-1].Elided {
				calls = llm.ToolCalls(msgs[i-1].Parts)
			}
			for _, part := range msgs[i].Parts {
				if part.Kind != llm.PartToolResult {
					continue
				}
				if part.Result.CallID == "" {
					unresolved = true
				} else {
					matched := false
					for _, call := range calls {
						matched = matched || call.ID == part.Result.CallID
					}
					unresolved = unresolved || !matched
				}
			}
			if unresolved && i > 0 && msgs[i-1].Role == llm.RoleAssistant {
				decode(i - 1)
			}
		}
		start := max(from-1, 0)
		indexGeminiRequestCalls(msgs, nil, start)
		bindGeminiResults(msgs[start:], nil)
	}
	// The calls the expanded tool results answer, when no decoded message holds them.
	var want map[string]bool
	for i := from; i < len(msgs); i++ {
		for _, p := range msgs[i].Parts {
			if p.Kind == llm.PartToolResult && p.Result.CallID != "" {
				if want == nil {
					want = map[string]bool{}
				}
				want[p.Result.CallID] = true
			}
		}
	}
	for i := range msgs {
		for _, p := range msgs[i].Parts {
			if p.Kind == llm.PartToolCall {
				delete(want, p.Call.ID)
			}
		}
	}
	// A call ID appears verbatim in the element holding the call: only those are decoded.
	for i := from - 1; i >= 0 && len(want) > 0; i-- {
		m := &msgs[i]
		if !m.Elided || m.Raw == nil || !holdsAny(m.Raw, want) {
			continue
		}
		if decode(i); m.Elided {
			for i > 0 && sameRaw(&msgs[i-1], m) {
				i--
			}
			continue
		}
		for _, p := range m.Parts {
			if p.Kind == llm.PartToolCall {
				delete(want, p.Call.ID)
			}
		}
	}
	if changed {
		r.Elided = vol.inventory()
	}
	return failed
}

// sameRaw reports that two messages come from the same element.
func sameRaw(a, b *llm.Message) bool {
	return unsafe.SliceData(a.Raw) == unsafe.SliceData(b.Raw) && len(a.Raw) == len(b.Raw)
}

func holdsAny(raw []byte, ids map[string]bool) bool {
	for id := range ids {
		if bytes.Contains(raw, unsafe.Slice(unsafe.StringData(id), len(id))) {
			return true
		}
	}
	return false
}
