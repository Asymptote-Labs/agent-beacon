package perplexity

import (
	"strconv"
	"strings"
)

// patch is one RFC 6902 operation. Perplexity sends add, replace and remove; any other is ignored.
type patch struct {
	op, path string
	value    any
}

func patchOf(v any) (patch, bool) {
	m, _ := v.(map[string]any)
	op, okOp := m["op"].(string)
	path, okPath := m["path"].(string)
	if !okOp || !okPath {
		return patch{}, false
	}
	return patch{op: op, path: path, value: m["value"]}, true
}

// applyPatch applies p to doc and returns the document, which is new only when the path is "". A
// path that does not resolve leaves the document as it was. The values come from one decoded
// message each, so nothing they hold is shared with another document.
func applyPatch(doc any, p patch) any {
	if p.path == "" {
		if p.op == "remove" {
			return map[string]any{}
		}
		return p.value
	}
	if !strings.HasPrefix(p.path, "/") {
		return doc
	}
	keys := strings.Split(p.path[1:], "/")
	for i, k := range keys {
		keys[i] = strings.ReplaceAll(strings.ReplaceAll(k, "~1", "/"), "~0", "~")
	}
	// Walk to the parent of the last key, keeping the slot that holds each array, since an array
	// that grows or shrinks is a new slice its parent must be given.
	var setParent func(any)
	target := doc
	setParent = func(v any) { doc = v }
	for _, k := range keys[:len(keys)-1] {
		switch t := target.(type) {
		case map[string]any:
			child, ok := t[k]
			if !ok {
				return doc
			}
			key := k
			setParent = func(v any) { t[key] = v }
			target = child
		case []any:
			i, err := strconv.Atoi(k)
			if err != nil || i < 0 || i >= len(t) {
				return doc
			}
			idx := i
			setParent = func(v any) { t[idx] = v }
			target = t[i]
		default:
			return doc
		}
	}
	last := keys[len(keys)-1]
	switch t := target.(type) {
	case map[string]any:
		switch p.op {
		case "add", "replace":
			t[last] = p.value
		case "remove":
			delete(t, last)
		}
	case []any:
		i := len(t)
		if last != "-" {
			n, err := strconv.Atoi(last)
			if err != nil || n < 0 || n > len(t) {
				return doc
			}
			i = n
		}
		switch {
		case p.op == "add":
			t = append(t, nil)
			copy(t[i+1:], t[i:])
			t[i] = p.value
			setParent(t)
		case p.op == "replace" && i < len(t):
			t[i] = p.value
		case p.op == "remove" && i < len(t):
			setParent(append(t[:i:i], t[i+1:]...))
		}
	}
	return doc
}
