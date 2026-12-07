package asymptoteobserve

import (
	"bytes"
	"encoding/json"
	"strings"
)

// DecodeToolArguments returns a tool call's arguments as a capture path keeps them: JSON text the
// model wrote decoded into the value it holds, anything else as it came. A capture path calls it
// before the event is sanitized, because sanitizing cuts each string to a limit
// (DefaultRawStringLimit): on a decoded object that is a cut of each value, and on JSON text kept
// as one string it is a cut of the whole document, which leaves text that no longer decodes and
// loses every member past the cut. Text that is not JSON, such as a free-form tool's input, is
// kept, trimmed; empty text and JSON null are no arguments.
func DecodeToolArguments(args interface{}) interface{} {
	text, ok := args.(string)
	if !ok {
		return args
	}
	text = strings.TrimSpace(text)
	if text == "" {
		return nil
	}
	var decoded interface{}
	if json.Unmarshal([]byte(text), &decoded) == nil {
		return decoded
	}
	return text
}

// CanonicalToolArguments renders a tool call's arguments as one text whatever form a capture path
// recorded them in, so the same call reads the same to a rule from every path.
//
// The arguments are read by DecodeToolArguments, and a value that is not a string is encoded and
// decoded once more, so numbers read as JSON decodes them into float64 however the value held them
// (json.Number, an integer type). Each string value, never a member name, is then passed through
// value when it is not nil, and the result encoded compactly, with object keys in sorted order and
// no HTML escaping, so `>` and `&` stay as written. Arguments that are one string, decoded or not
// JSON at all, are that string through value, trimmed.
func CanonicalToolArguments(args interface{}, value func(string) string) string {
	decoded := DecodeToolArguments(args)
	if decoded == nil {
		return ""
	}
	if _, text := args.(string); !text {
		encoded, err := json.Marshal(decoded)
		if err != nil || json.Unmarshal(encoded, &decoded) != nil || decoded == nil {
			return ""
		}
	}
	if value != nil {
		decoded = mapStringValues(decoded, value)
	}
	if s, ok := decoded.(string); ok {
		return strings.TrimSpace(s)
	}
	var b bytes.Buffer
	encoder := json.NewEncoder(&b)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(decoded); err != nil {
		return ""
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// mapStringValues returns v, as JSON decodes into interface{}, with each string value replaced by
// f of it, copying the maps and lists on the way so v itself is not changed.
func mapStringValues(v interface{}, f func(string) string) interface{} {
	switch x := v.(type) {
	case string:
		return f(x)
	case map[string]interface{}:
		out := make(map[string]interface{}, len(x))
		for k, item := range x {
			out[k] = mapStringValues(item, f)
		}
		return out
	case []interface{}:
		out := make([]interface{}, len(x))
		for i, item := range x {
			out[i] = mapStringValues(item, f)
		}
		return out
	}
	return v
}
