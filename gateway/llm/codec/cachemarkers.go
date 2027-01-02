package codec

import (
	"bytes"

	"github.com/asymptote-labs/agent-beacon/gateway/internal/jsonscan"
)

// cacheMarker is the member a client adds to a message or content part to place a prompt-cache
// breakpoint. It changes what the provider caches, never what the model is shown.
var cacheMarker = []byte(`"cache_control"`)

// WithoutCacheMarkers returns raw, one element of a request's message array, without the
// cache_control members of the message, of its content parts, and of the parts a part's own
// content holds (a tool result's), which is where clients put them; it returns raw itself when it
// has none, and when raw is not an object it can walk.
//
// Clients move their breakpoints to the newest turns on every call: Claude Code marks the last
// message and, with telemetry on, the last assistant message too. A message it resends then
// differs from what it sent only by the marker it lost, member for member, so the history chain
// (llm.Message.ChainHash) hashes messages without them. A member named cache_control anywhere
// else, such as in a tool call's input, is content and stays.
func WithoutCacheMarkers(raw []byte) []byte {
	if !bytes.Contains(raw, cacheMarker) {
		return raw
	}
	i := skipWS(raw, 0)
	if i >= len(raw) || raw[i] != '{' {
		return raw
	}
	var spans []markerSpan
	if _, ok := objectMarkers(raw, i, 2, &spans); !ok || len(spans) == 0 {
		return raw
	}
	out := make([]byte, 0, len(raw))
	prev := 0
	for _, s := range spans {
		out = append(out, raw[prev:s.lo]...)
		prev = s.hi
	}
	return append(out, raw[prev:]...)
}

// markerSpan is the bytes of b a cache_control member takes, with one comma beside it.
type markerSpan struct{ lo, hi int }

// objectMarkers finds the cache_control member of the object at b[i] and, when depth > 0, of the
// objects in its content array, a level less deep. It returns the offset just past the object.
func objectMarkers(b []byte, i, depth int, spans *[]markerSpan) (int, bool) {
	j := skipWS(b, i+1)
	if j < len(b) && b[j] == '}' {
		return j + 1, true
	}
	prevEnd := -1 // end of the last member once at least one member has been kept
	for {
		if j >= len(b) || b[j] != '"' {
			return 0, false
		}
		nameEnd, err := jsonscan.ValueEnd(b, j)
		if err != nil {
			return 0, false
		}
		colon := skipWS(b, nameEnd)
		if colon >= len(b) || b[colon] != ':' {
			return 0, false
		}
		v := skipWS(b, colon+1)
		if v >= len(b) {
			return 0, false
		}
		name := b[j:nameEnd]
		var vEnd int
		if depth > 0 && string(name) == `"content"` && b[v] == '[' {
			var ok bool
			if vEnd, ok = arrayMarkers(b, v, depth-1, spans); !ok {
				return 0, false
			}
		} else {
			vEnd, err = jsonscan.ValueEnd(b, v)
			if err != nil {
				return 0, false
			}
		}
		next := skipWS(b, vEnd)
		if next >= len(b) {
			return 0, false
		}
		if string(name) == `"cache_control"` {
			switch {
			case prevEnd >= 0: // the comma before it
				*spans = append(*spans, markerSpan{prevEnd, vEnd})
				prevEnd = vEnd
			case b[next] == ',': // the first member: the comma after it
				*spans = append(*spans, markerSpan{j, skipWS(b, next+1)})
			default: // the only member
				*spans = append(*spans, markerSpan{j, vEnd})
			}
		} else {
			prevEnd = vEnd
		}
		switch b[next] {
		case ',':
			j = skipWS(b, next+1)
		case '}':
			return next + 1, true
		default:
			return 0, false
		}
	}
}

// arrayMarkers finds the markers of the objects in the array at b[i] (objectMarkers) and returns
// the offset just past the array.
func arrayMarkers(b []byte, i, depth int, spans *[]markerSpan) (int, bool) {
	j := skipWS(b, i+1)
	if j < len(b) && b[j] == ']' {
		return j + 1, true
	}
	for {
		if j >= len(b) {
			return 0, false
		}
		var end int
		if b[j] == '{' {
			e, ok := objectMarkers(b, j, depth, spans)
			if !ok {
				return 0, false
			}
			end = e
		} else {
			e, err := jsonscan.ValueEnd(b, j)
			if err != nil {
				return 0, false
			}
			end = e
		}
		k := skipWS(b, end)
		if k >= len(b) {
			return 0, false
		}
		switch b[k] {
		case ',':
			j = skipWS(b, k+1)
		case ']':
			return k + 1, true
		default:
			return 0, false
		}
	}
}
