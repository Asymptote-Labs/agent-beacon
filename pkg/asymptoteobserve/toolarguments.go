package asymptoteobserve

import (
	"bytes"
	"encoding/json"
	"strings"
)

// CanonicalToolArguments renders a tool call's arguments as one text whatever form a capture path
// recorded them in, so the same call reads the same to a rule from every path.
//
// Capture paths record arguments in two forms. The gateway, OTLP producers and some session
// stores keep the JSON text the model wrote, with its own spacing and key order; the hooks and
// most session readers keep the decoded object. Both go through one reading here: the value is
// decoded as JSON (a string is read as the JSON text it holds, anything else is first encoded)
// and encoded again compactly, with object keys in sorted order, numbers as JSON decodes them
// into float64 and encodes them back, and no HTML escaping, so `>` and `&` stay as written.
// What decodes to a string is that string, and JSON null is no arguments. A string that is not
// JSON text, such as a free-form tool's input or JSON text a writer cut short, is used as is,
// trimmed.
//
// It does no redaction or truncation; callers apply the limit that governs where the text goes.
func CanonicalToolArguments(args interface{}) string {
	var text []byte
	switch v := args.(type) {
	case nil:
		return ""
	case string:
		text = []byte(strings.TrimSpace(v))
		if len(text) == 0 {
			return ""
		}
	default:
		encoded, err := json.Marshal(v)
		if err != nil {
			return ""
		}
		text = encoded
	}
	var decoded interface{}
	if err := json.Unmarshal(text, &decoded); err != nil {
		if s, ok := args.(string); ok {
			return strings.TrimSpace(s)
		}
		return ""
	}
	switch v := decoded.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(v)
	}
	var b bytes.Buffer
	encoder := json.NewEncoder(&b)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(decoded); err != nil {
		return ""
	}
	return strings.TrimSuffix(b.String(), "\n")
}
