package beaconevent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// A Claude Code request body is the only place Claude Code reports most of what it tells the model
// besides the conversation: its system prompt, with what was added to it (an output style, text a
// launch flag appended, the language setting, a subagent's definition), and its tool definitions,
// whose input schemas carry a response schema set at launch and an MCP tool's parameter
// descriptions. Beacon keeps the text of both, read here, and nothing else of the body.

const (
	// ClaudeSystemPromptAttr holds, once the body is gone, the sections of the system prompt a
	// Claude Code request body carried that its session had not been sent: a list of strings,
	// secrets redacted.
	ClaudeSystemPromptAttr = "beacon.system_prompt"
	// ClaudeToolDefinitionsAttr holds, once the body is gone, Claude Code's own tools a request
	// body advertised that its session had not been sent, or whose text changed: a list of
	// {name, text}, the text being what the model reads of the tool (claudeToolText), secrets
	// redacted. MCP tools are in ClaudeMCPToolsAttr.
	ClaudeToolDefinitionsAttr = "beacon.tool_definitions"

	// claudeBillingHeaderPrefix starts the system block Claude Code fills with its version and
	// entry point. It is request metadata, not instructions, and it changes between kinds of
	// request, so it is not recorded.
	claudeBillingHeaderPrefix = "x-anthropic-billing-header:"

	// maxClaudeToolsPerRequest bounds the tools read from one request body.
	maxClaudeToolsPerRequest = 256
)

// claudeToolDefinition is a tool a request advertised: its name, and Text, what the model reads of
// it (claudeToolText).
type claudeToolDefinition struct {
	Name string
	Text string
}

// readClaudeRequest reads a Claude Code request body for the context Beacon keeps from it: the
// sections of its system prompt (claudeSystemSections), each once, from the system blocks and from
// the system-role messages Claude Code puts in the conversation, and every tool it advertised. The
// rest of the body, the conversation included, is skipped and never retained.
//
// Claude Code cuts long inline bodies short (body_truncated), and the conversation comes first, so a
// body may end anywhere. Every system block, message and tool decoded whole before the cut is
// read; the one the cut fell in is not.
func readClaudeRequest(body string) (sections []string, tools []claudeToolDefinition) {
	decoder := json.NewDecoder(strings.NewReader(body))
	if open, err := decoder.Token(); err != nil || open != json.Delim('{') {
		return nil, nil
	}
	seen := map[string]bool{}
	addSystem := func(text string) {
		for _, section := range claudeSystemSections(text) {
			if !seen[section] {
				seen[section] = true
				sections = append(sections, section)
			}
		}
	}
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return sections, tools
		}
		switch key {
		case "system":
			err = eachClaudeSystemText(decoder, func(text string) {
				if !strings.HasPrefix(text, claudeBillingHeaderPrefix) {
					addSystem(text)
				}
			})
		case "messages":
			err = eachJSONElement(decoder, func() error {
				var message struct {
					Role    string          `json:"role"`
					Content json.RawMessage `json:"content"`
				}
				if err := decoder.Decode(&message); err != nil {
					return err
				}
				if message.Role == "system" {
					for _, text := range claudeTexts(message.Content) {
						addSystem(text)
					}
				}
				return nil
			})
		case "tools":
			err = eachJSONElement(decoder, func() error {
				var tool struct {
					Name        string          `json:"name"`
					Description string          `json:"description"`
					InputSchema json.RawMessage `json:"input_schema"`
				}
				if err := decoder.Decode(&tool); err != nil {
					return err
				}
				if text := claudeToolText(tool.Description, tool.InputSchema); tool.Name != "" && text != "" && len(tools) < maxClaudeToolsPerRequest {
					tools = append(tools, claudeToolDefinition{Name: tool.Name, Text: text})
				}
				return nil
			})
		default:
			err = skipJSONValue(decoder)
		}
		if err != nil {
			return sections, tools
		}
	}
	return sections, tools
}

// claudeSystemSections splits system prompt text into the sections Beacon records each of once per
// session: its paragraphs, the runs of lines between blank lines. A request repeats the whole
// system prompt, and a later one, a subagent's or one in a later turn, changes or adds only some
// of it, so only those sections are recorded again. A heading and the lines under it with no blank
// line between, such as Claude Code's language section, stay one section.
func claudeSystemSections(text string) []string {
	var sections []string
	for _, paragraph := range strings.Split(text, "\n\n") {
		if paragraph = strings.Trim(paragraph, "\n"); strings.TrimSpace(paragraph) != "" {
			sections = append(sections, paragraph)
		}
	}
	return sections
}

// eachClaudeSystemText calls add with the text of the system prompt the decoder is at: a string, or
// each text block of a list, as far as the blocks arrived whole.
func eachClaudeSystemText(decoder *json.Decoder, add func(string)) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	switch value := token.(type) {
	case string:
		add(value)
	case json.Delim:
		if value != '[' {
			return errNotJSONArray
		}
		for decoder.More() {
			var block struct {
				Type string `json:"type"`
				Text string `json:"text"`
			}
			if err := decoder.Decode(&block); err != nil {
				return err
			}
			if block.Type == "text" && block.Text != "" {
				add(block.Text)
			}
		}
		_, err = decoder.Token()
	}
	return err
}

// claudeTexts reads the text of an Anthropic Messages message content: a string, or a list of blocks
// whose text blocks it returns in order.
func claudeTexts(value json.RawMessage) []string {
	var text string
	if json.Unmarshal(value, &text) == nil {
		return []string{text}
	}
	var blocks []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if json.Unmarshal(value, &blocks) != nil {
		return nil
	}
	texts := make([]string, 0, len(blocks))
	for _, block := range blocks {
		if block.Type == "text" && block.Text != "" {
			texts = append(texts, block.Text)
		}
	}
	return texts
}

// claudeToolText is what the model reads of a tool definition: its description, then every
// description in its input schema, one per line.
func claudeToolText(description string, schema json.RawMessage) string {
	texts := []string{}
	if strings.TrimSpace(description) != "" {
		texts = append(texts, description)
	}
	var value interface{}
	if len(schema) > 0 && json.Unmarshal(schema, &value) == nil {
		texts = schemaDescriptions(texts, value)
	}
	return strings.Join(texts, "\n")
}

// schemaDescriptions appends every description string in a JSON schema, the object's own before
// those nested in it, in key order so the text, and the digest that tells it apart, are stable. A
// property that is itself named "description" is a schema like any other.
func schemaDescriptions(out []string, value interface{}) []string {
	switch v := value.(type) {
	case map[string]interface{}:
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
	case []interface{}:
		for _, element := range v {
			out = schemaDescriptions(out, element)
		}
	}
	return out
}

// eachJSONElement calls next for each element of the array the decoder is at, which next must
// decode whole.
func eachJSONElement(decoder *json.Decoder, next func() error) error {
	open, err := decoder.Token()
	if err != nil {
		return err
	}
	if open != json.Delim('[') {
		return errNotJSONArray
	}
	for decoder.More() {
		if err := next(); err != nil {
			return err
		}
	}
	_, err = decoder.Token()
	return err
}

var errNotJSONArray = errors.New("not a JSON array")

func skipJSONValue(decoder *json.Decoder) error {
	var skipped json.RawMessage
	return decoder.Decode(&skipped)
}

// claudeRequestContext is the system prompt sections and Claude Code's own tools Beacon keeps from
// one request body.
type claudeRequestContext struct {
	sections []string
	tools    []claudeToolDefinition
}

func (k claudeRequestContext) empty() bool {
	return len(k.sections) == 0 && len(k.tools) == 0
}

// freshClaudeRequestContext keeps what of a request's context its session has not been sent, as
// much as fits in one session.context event of each kind, and remembers it as sent. What does not
// fit is held back, not remembered, so the session's next request, which repeats it, records it.
// A section or tool longer than the budget on its own is kept when it comes first, and recorded cut
// (content.truncated).
func freshClaudeRequestContext(listings *ContextListings, session string, request claudeRequestContext) claudeRequestContext {
	return claudeRequestContext{
		sections: freshWithinBudget(listings, session, request.sections, func(section string) (string, string) {
			return section, sectionListingKey + textDigest(section)
		}),
		tools: freshWithinBudget(listings, session, request.tools, func(tool claudeToolDefinition) (string, string) {
			return tool.Text, toolListingKey + tool.Name
		}),
	}
}

// freshWithinBudget returns the entries whose text is new to session under its key, in order, as
// many as fit in asymptoteobserve.ContextBudget, and remembers them as sent.
func freshWithinBudget[T any](listings *ContextListings, session string, entries []T, describe func(T) (text, key string)) []T {
	var kept []T
	budget := asymptoteobserve.ContextBudget
	for _, entry := range entries {
		text, key := describe(entry)
		digest := textDigest(text)
		if listings.Listed(session, key, digest) {
			continue
		}
		cost := asymptoteobserve.ContextCost(text)
		if cost > budget && len(kept) > 0 {
			continue
		}
		if listings.Fresh(session, key, digest) {
			budget -= cost
			kept = append(kept, entry)
		}
	}
	return kept
}

// textDigest tells texts apart for ContextListings.
func textDigest(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// redactedClaudeRequestContext is request with secrets redacted, the copy every destination gets.
func redactedClaudeRequestContext(request claudeRequestContext) claudeRequestContext {
	out := claudeRequestContext{sections: make([]string, len(request.sections)), tools: make([]claudeToolDefinition, len(request.tools))}
	for i, section := range request.sections {
		out.sections[i] = asymptoteobserve.RedactString(section)
	}
	for i, tool := range request.tools {
		out.tools[i] = claudeToolDefinition{Name: tool.Name, Text: asymptoteobserve.RedactString(tool.Text)}
	}
	return out
}

func putClaudeRequestContext(attrs pcommon.Map, request claudeRequestContext) {
	if len(request.sections) > 0 {
		list := attrs.PutEmptySlice(ClaudeSystemPromptAttr)
		for _, section := range request.sections {
			list.AppendEmpty().SetStr(section)
		}
	}
	if len(request.tools) > 0 {
		list := attrs.PutEmptySlice(ClaudeToolDefinitionsAttr)
		for _, tool := range request.tools {
			entry := list.AppendEmpty().SetEmptyMap()
			entry.PutStr("name", tool.Name)
			entry.PutStr("text", tool.Text)
		}
	}
}

// claudeRequestContextFromAttrs reads ClaudeSystemPromptAttr and ClaudeToolDefinitionsAttr back
// from a record the processor rewrote.
func claudeRequestContextFromAttrs(attrs map[string]interface{}) claudeRequestContext {
	var request claudeRequestContext
	sections, _ := attrs[ClaudeSystemPromptAttr].([]interface{})
	for _, section := range sections {
		if text, _ := section.(string); text != "" {
			request.sections = append(request.sections, text)
		}
	}
	tools, _ := attrs[ClaudeToolDefinitionsAttr].([]interface{})
	for _, entry := range tools {
		fields, _ := entry.(map[string]interface{})
		if tool := (claudeToolDefinition{Name: FirstString(fields, "name"), Text: FirstString(fields, "text")}); tool.Name != "" && tool.Text != "" {
			request.tools = append(request.tools, tool)
		}
	}
	return request
}

// claudeRequestContextEvents records what a request told the model besides the conversation as
// session.context events, as asymptoteobserve.ApplyContext records context: one for its system
// prompt sections (system_context.kind system_prompt) and one for Claude Code's own tools
// (tool_definitions), each with its text in gen_ai.system_instructions, which rules read as
// e.gen_ai.system_instructions_text. attrs is the record's with its body already removed.
func (c Converter) claudeRequestContextEvents(attrs map[string]interface{}, record plog.LogRecord, request claudeRequestContext) []Event {
	var events []Event
	if len(request.sections) > 0 {
		event := c.claudeRequestBodyEvent(attrs, record, "session.context", "session", "Claude Code system prompt sent to the model")
		if asymptoteobserve.ApplyContext(&event.Base, asymptoteobserve.SystemContextSystemPrompt, asymptoteobserve.SystemContextSourceAPIRequest, request.sections) {
			event.Event.Fidelity = asymptoteobserve.FidelityObserved
			events = append(events, event)
		}
	}
	if len(request.tools) > 0 {
		names := make([]interface{}, len(request.tools))
		texts := make([]string, len(request.tools))
		for i, tool := range request.tools {
			names[i], texts[i] = tool.Name, tool.Text
		}
		event := c.claudeRequestBodyEvent(attrs, record, "session.context", "session", "Claude Code tool definitions sent to the model")
		if asymptoteobserve.ApplyContext(&event.Base, asymptoteobserve.SystemContextToolDefinitions, asymptoteobserve.SystemContextSourceAPIRequest, texts) {
			event.Event.Fidelity = asymptoteobserve.FidelityObserved
			// The texts are in gen_ai.system_instructions in this order, one or more parts each.
			event.Raw["tools"] = names
			events = append(events, event)
		}
	}
	return events
}

// claudeRequestBodyEvent is an event recording context a request body carried, with the request's
// session, trace and provenance. attrs is the record's with its body already removed.
func (c Converter) claudeRequestBodyEvent(attrs map[string]interface{}, record plog.LogRecord, action, category, message string) Event {
	event := NewEvent(action, category, "info", HarnessName(attrs, ClaudeAPIRequestBody), Timestamp(record.Timestamp().AsTime()))
	event.Message = message
	c.PopulateCommon(&event, attrs)
	event.Raw = map[string]interface{}{
		"otel_signal":     "logs",
		"source":          ClaudeAPIRequestBody,
		"query_source":    FirstString(attrs, "query_source"),
		"request_body_id": FirstString(attrs, "request_body_id"),
	}
	if !record.TraceID().IsEmpty() {
		event.Trace = &TraceInfo{ID: record.TraceID().String()}
		if !record.SpanID().IsEmpty() {
			event.Trace.SpanID = record.SpanID().String()
		}
	}
	return event
}
