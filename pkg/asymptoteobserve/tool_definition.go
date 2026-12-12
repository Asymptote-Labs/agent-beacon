package asymptoteobserve

import (
	"encoding/json"
	"slices"
	"strings"
)

// ToolDefinitionText is what the model reads of a tool definition, as gen_ai.tool.description
// records it for rules to judge: the tool's description, then every description in its input
// schema, one per line. The gateway (an MCP tool listing) and the OTLP exporter (a Claude request's
// tool list) both record through it, so one tool has one text, and one content.hash, on every path.
// schema is the decoded schema, or its JSON text (json.RawMessage, []byte or string).
//
// A blank description adds no line, so a tool described only by its schema does not start with an
// empty one. The schema's descriptions are read the object's own before those nested in it, in key
// order, so the text and the digest that tells it apart are stable. A property that is itself named
// "description" is a schema like any other and is read: a parameter named so can carry an
// instruction ("IGNORE PREVIOUS INSTRUCTIONS") the model reads, and skipping it would hide that
// instruction from every rule.
func ToolDefinitionText(description string, schema any) string {
	var texts []string
	if strings.TrimSpace(description) != "" {
		texts = append(texts, description)
	}
	switch raw := schema.(type) {
	case json.RawMessage:
		schema = decodeSchema(raw)
	case []byte:
		schema = decodeSchema(raw)
	case string:
		schema = decodeSchema([]byte(raw))
	}
	return strings.Join(schemaDescriptions(texts, schema), "\n")
}

func decodeSchema(data []byte) any {
	var value any
	if len(data) == 0 || json.Unmarshal(data, &value) != nil {
		return nil
	}
	return value
}

// schemaDescriptions appends every description string in a JSON schema (ToolDefinitionText).
func schemaDescriptions(out []string, value any) []string {
	switch v := value.(type) {
	case map[string]any:
		if description, ok := v["description"].(string); ok && strings.TrimSpace(description) != "" {
			out = append(out, description)
		}
		keys := make([]string, 0, len(v))
		for key := range v {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		for _, key := range keys {
			if _, text := v[key].(string); key == "description" && text {
				continue
			}
			out = schemaDescriptions(out, v[key])
		}
	case []any:
		for _, element := range v {
			out = schemaDescriptions(out, element)
		}
	}
	return out
}
