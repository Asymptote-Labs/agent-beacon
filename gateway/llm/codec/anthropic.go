package codec

import (
	"bytes"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/asymptote-labs/agent-beacon/gateway/llm"
)

// anthropic decodes Anthropic Messages.
type anthropic struct{}

func (anthropic) Protocol() llm.Protocol { return llm.AnthropicMessages }

func (anthropic) ErrorBody(status int, message string) []byte {
	return anthropicErrorBody(status, message)
}

// anthropicRequestFields are the top-level request fields the codec maps, plus the scalar knobs
// it ignores because they shape sampling or billing, not what the model reads.
var anthropicRequestFields = set(
	"model", "stream", "system", "messages", "tools", "tool_choice", "output_format", "response_format",
	"max_tokens", "temperature", "top_p", "top_k", "stop_sequences", "metadata", "thinking",
	"service_tier", "container", "context_management", "anthropic_version", "anthropic_beta",
)

func (a anthropic) DecodeRequest(body []byte) (*llm.Request, error) { return a.request(body, nil) }

func (anthropic) request(body []byte, skim *skimInput) (*llm.Request, error) {
	req, err := decodeAnthropicRequest(body, skim)
	if err != nil {
		return nil, fmt.Errorf("codec: anthropic request: %w", err)
	}
	return req, nil
}

type anthropicMessage struct {
	Role    string           `json:"role"`
	Content anthropicContent `json:"content"`
}

type anthropicTool struct {
	Type        string         `json:"type"`
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema jsontext.Value `json:"input_schema"`
}

func decodeAnthropicRequest(body []byte, skim *skimInput) (*llm.Request, error) {
	req := &llm.Request{}
	var (
		system anthropicContent
		tools  []llm.Tool
	)
	formats := newFormats("tool_choice", "output_format", "response_format")
	unknown, err := decodeRequestObject(body, anthropicRequestFields, func(dec *jsontext.Decoder, name []byte) (bool, error) {
		switch string(name) {
		case "model":
			return true, json.UnmarshalDecode(dec, &req.Model)
		case "stream":
			return true, json.UnmarshalDecode(dec, &req.Stream)
		case "system":
			// system, messages and tools sent twice keep both values (see allText).
			if v, ok, err := skim.member(dec, "system"); ok {
				parts, _ := v.([]llm.Part)
				system = joinParts(system, parts)
				return true, err
			}
			var parts anthropicContent
			err := json.UnmarshalDecode(dec, &parts)
			system = joinParts(system, parts)
			return true, err
		case "messages":
			if skim != nil {
				msgs, elided, _, err := skim.messages(dec, anthropic{})
				req.Messages, req.Elided = joinParts(req.Messages, msgs), joinInventory(req.Elided, elided)
				return true, err
			}
			var m anthropicMessage
			return true, readArray(dec, func() error {
				m = anthropicMessage{}
				if err := json.UnmarshalDecode(dec, &m); err != nil {
					return err
				}
				req.Messages = append(req.Messages, m.message())
				return nil
			})
		case "tools":
			if v, ok, err := skim.member(dec, "tools"); ok {
				ts, _ := v.([]llm.Tool)
				tools = joinParts(tools, ts)
				return true, err
			}
			var ts []anthropicTool
			err := json.UnmarshalDecode(dec, &ts)
			tools = joinParts(tools, anthropicTools(ts))
			return true, err
		}
		return formats.read(dec, name)
	})
	if err != nil {
		return nil, err
	}
	req.Unknown, req.Format = unknown, formats.list()
	if len(system) > 0 {
		req.Messages = slices.Insert(req.Messages, 0, llm.Message{Role: llm.RoleSystem, Parts: system})
	}
	req.Tools = tools
	return req, nil
}

// anthropicTools maps tool definitions; none map to nil.
func anthropicTools(tools []anthropicTool) []llm.Tool {
	var out []llm.Tool
	for _, t := range tools {
		kind := t.Type
		if kind == "" || kind == "custom" {
			kind = "function"
		}
		out = append(out, llm.Tool{Name: t.Name, Description: t.Description, Parameters: t.InputSchema, Kind: kind})
	}
	return out
}

// decodeAnthropicTools decodes a tools value alone, as decodeAnthropicRequest decodes it.
func decodeAnthropicTools(raw []byte) (any, error) {
	var tools []anthropicTool
	if err := unmarshal(raw, &tools); err != nil {
		return nil, err
	}
	return anthropicTools(tools), nil
}

// decodeAnthropicSystem decodes a system value alone, as decodeAnthropicRequest decodes it.
func decodeAnthropicSystem(raw []byte) (any, error) {
	var system anthropicContent
	if err := unmarshal(raw, &system); err != nil {
		return nil, err
	}
	return []llm.Part(system), nil
}

// anthropicRole maps a message role. Claude Code sends system messages inside messages, which
// the API documents only as user and assistant.
func anthropicRole(role string) llm.Role {
	switch role {
	case "assistant":
		return llm.RoleAssistant
	case "system":
		return llm.RoleSystem
	}
	return llm.RoleUser
}

func (m *anthropicMessage) message() llm.Message {
	return llm.Message{Role: anthropicRole(m.Role), Parts: m.Content}
}

func (anthropic) decode(raw []byte, msgs []llm.Message) ([]llm.Message, bool, string, error) {
	var m anthropicMessage
	if err := unmarshal(raw, &m); err != nil {
		return nil, false, "", err
	}
	return append(msgs, m.message()), true, "", nil
}

// measure mirrors anthropicMessage's decoding.
func (anthropic) measure(sk *skimmer, raw []byte) bool {
	s := rawScan{b: raw, marked: &sk.sawMarker}
	var (
		role    []byte
		content partSum
		seen    bool
	)
	idLo := len(sk.ids)
	switch s.peek() {
	case 'n':
	case '{':
		s.open()
		for {
			name, ok := s.member()
			if !ok {
				break
			}
			if !plainName(name) {
				return false
			}
			switch string(name) {
			case "role":
				ok = s.strVal(&role)
			case "content":
				ok = !seen && sk.anthropicContent(&s, &content, true)
				seen = true
			default:
				s.skip()
			}
			if !ok {
				return false
			}
		}
	default:
		return false
	}
	sk.push(anthropicRole(string(role)), &content, idLo)
	return true
}

// anthropicContent measures what anthropicContent decodes into ps; top records the IDs of the
// calls of a message's own content.
func (sk *skimmer) anthropicContent(s *rawScan, ps *partSum, top bool) bool {
	switch s.peek() {
	case 'n':
		s.skip()
		return true
	case '"':
		ps.addText(s.text())
		return true
	case '[':
		s.open()
		for s.elem() {
			if !sk.anthropicBlock(s, ps, top) {
				return false
			}
		}
		return true
	}
	return false
}

// anthropicBlock measures what anthropicBlock decodes and appendParts appends. It gives up on
// a repeated type, content or input, whose decoding depends on member order or adds parts, on
// documents and server tool results, whose content it does not mirror.
func (sk *skimmer) anthropicBlock(s *rawScan, ps *partSum, top bool) bool {
	if s.peek() != '{' {
		return false
	}
	s.open()
	var (
		typ, id                                 []byte
		typSeen, contentSeen, inputSeen         bool
		textLen, thinkingLen, nameLen, inputLen int
		content                                 partSum
		early                                   []byte // content before type
	)
	for {
		name, ok := s.member()
		if !ok {
			break
		}
		if !plainName(name) {
			return false
		}
		switch string(name) {
		case "type":
			typ = nil
			ok = !typSeen && s.strVal(&typ)
			typSeen = true
		case "text":
			ok = s.strJoinLen(&textLen)
		case "thinking":
			ok = s.strJoinLen(&thinkingLen)
		case "id":
			id = nil
			ok = s.strVal(&id)
		case "name":
			nameLen = 0
			ok = s.strLen(&nameLen)
		case "tool_use_id":
			var n int
			ok = s.strLen(&n)
		case "is_error":
			ok = s.boolVal()
		case "input":
			if inputSeen {
				return false
			}
			inputSeen = true
			inputLen = s.compactValLen()
		case "source":
			ok = sk.anthropicSource(s)
		case "content":
			if contentSeen {
				return false
			}
			contentSeen = true
			if len(typ) == 0 {
				early = s.value()
				break
			}
			// A tool result nested in a tool result's content is read as text by the decoder
			// (anthropicBlock.decodeContent), which the measurer does not mirror.
			if !top && string(typ) == "tool_result" {
				return false
			}
			ok = sk.anthropicBlockContent(s, typ, &content)
		default:
			s.skip()
		}
		if !ok {
			return false
		}
	}
	if early != nil {
		if !top && string(typ) == "tool_result" {
			return false
		}
		es := rawScan{b: early, marked: s.marked}
		if !sk.anthropicBlockContent(&es, typ, &content) {
			return false
		}
	}
	switch string(typ) {
	case "text":
		ps.addText(textLen)
	case "thinking":
		ps.addReasoning(thinkingLen)
	case "redacted_thinking":
	case "image":
		ps.media++
	case "document", "search_result":
		return false
	case "tool_use", "server_tool_use", "mcp_tool_use":
		ps.addCall(nameLen, inputLen)
		if top {
			sk.addID(id)
		}
	case "tool_result":
		ps.addResult(&content)
	default:
		// A type the codec does not know has its content's text read by the decoder
		// (anthropicBlock.decodeContent), which the measurer does not mirror.
		if bytes.HasSuffix(typ, []byte("_tool_result")) || contentSeen {
			return false
		}
		ps.addText(textLen)
	}
	return true
}

// anthropicBlockContent measures decodeContent for a block of type typ.
func (sk *skimmer) anthropicBlockContent(s *rawScan, typ []byte, content *partSum) bool {
	switch {
	case string(typ) == "tool_result":
		*content = partSum{}
		return sk.anthropicContent(s, content, false)
	case bytes.HasSuffix(typ, []byte("_tool_result")):
		return false
	}
	s.skip()
	return true
}

// anthropicSource checks that a source decodes; only documents, which measurers give up on,
// read it.
func (sk *skimmer) anthropicSource(s *rawScan) bool {
	switch s.peek() {
	case 'n':
		s.skip()
		return true
	case '{':
	default:
		return false
	}
	s.open()
	for {
		name, ok := s.member()
		if !ok {
			return true
		}
		if !plainName(name) {
			return false
		}
		var n int
		switch string(name) {
		case "type", "media_type", "data", "url", "file_id":
			ok = s.strLen(&n)
		case "content":
			var c partSum
			ok = sk.anthropicContent(s, &c, false)
		default:
			s.skip()
		}
		if !ok {
			return false
		}
	}
}

// anthropicContent is a content field, a string or an array of blocks, decoded into parts. A
// content member sent again appends its parts (see allText).
type anthropicContent []llm.Part

func (c *anthropicContent) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	parts, err := decodeAnthropicContent(dec, false)
	*c = joinParts(*c, parts)
	return err
}

// decodeAnthropicContent decodes a content field. nested is set for a tool result's content, whose
// blocks are themselves inside a block.
func decodeAnthropicContent(dec *jsontext.Decoder, nested bool) ([]llm.Part, error) {
	switch dec.PeekKind() {
	case 'n':
		_, err := dec.ReadToken()
		return nil, err
	case '"':
		s, err := readString(dec)
		return appendText(nil, llm.PartText, s), err
	case '[':
		if _, err := dec.ReadToken(); err != nil {
			return nil, err
		}
		var parts []llm.Part
		for dec.PeekKind() != ']' {
			b := anthropicBlock{nested: nested}
			if err := b.decode(dec); err != nil {
				return nil, err
			}
			parts = b.appendParts(parts)
		}
		_, err := dec.ReadToken()
		return parts, err
	}
	return nil, fmt.Errorf("content is neither a string nor an array")
}

// anthropicBlock is any content block; fields are shared across block types. Content holds a
// tool result's parts, decoded as the block's type requires.
type anthropicBlock struct {
	Type     string
	Text     string
	Thinking string
	ID       string
	Name     string
	Input    string // compact JSON
	// MoreInput are the values of an input member sent again, each read as a call of its own.
	MoreInput []string
	ToolUseID string
	IsError   bool
	Content   []llm.Part
	Source    *anthropicSource
	// SourceText is a source given as a string: a search result's URL or citation.
	SourceText string
	// Title and Context are a document's or search result's, which the model reads with it.
	Title, Context string
	// nested is set for a block inside a tool result's content (decodeContent).
	nested bool
}

type anthropicSource struct {
	Type      string           `json:"type"`
	MediaType string           `json:"media_type"`
	Data      allText          `json:"data"`
	URL       string           `json:"url"`
	FileID    string           `json:"file_id"`
	Content   anthropicContent `json:"content"`
}

func (b *anthropicBlock) UnmarshalJSONFrom(dec *jsontext.Decoder) error { return b.decode(dec) }

// decode reads a block by hand because how its content decodes depends on its type. Clients put
// type first; content that precedes it is decoded once the type is known, from the input it
// still aliases (see unmarshal). Text, input and content sent more than once keep every value
// (see allText).
func (b *anthropicBlock) decode(dec *jsontext.Decoder) error {
	var (
		early     jsontext.Value
		moreEarly []jsontext.Value
		inputSeen bool
		// The text members, kept apart until the block is read (see allText).
		text, thinking, sourceText, title, context allText
	)
	text.add(b.Text)
	thinking.add(b.Thinking)
	sourceText.add(b.SourceText)
	title.add(b.Title)
	context.add(b.Context)
	defer func() {
		b.Text, b.Thinking, b.SourceText = text.String(), thinking.String(), sourceText.String()
		b.Title, b.Context = title.String(), context.String()
	}()
	err := readObject(dec, func(name []byte) error {
		var (
			s   string
			err error
		)
		switch string(foldName(name)) {
		case "type":
			b.Type, err = readString(dec)
		case "text":
			s, err = readString(dec)
			text.add(s)
		case "thinking":
			s, err = readString(dec)
			thinking.add(s)
		case "id":
			b.ID, err = readString(dec)
		case "name":
			b.Name, err = readString(dec)
		case "tool_use_id":
			b.ToolUseID, err = readString(dec)
		case "is_error":
			err = json.UnmarshalDecode(dec, &b.IsError)
		case "input":
			s, err = readCompact(dec)
			if inputSeen {
				b.MoreInput = append(b.MoreInput, s)
			} else {
				b.Input, inputSeen = s, true
			}
		case "source":
			if dec.PeekKind() == '"' {
				s, err = readString(dec)
				sourceText.add(s)
				break
			}
			err = json.UnmarshalDecode(dec, &b.Source)
		case "title":
			s, err = readText(dec)
			title.add(s)
		case "context":
			s, err = readText(dec)
			context.add(s)
		case "content":
			if b.Type != "" {
				return b.decodeContent(dec)
			}
			var v jsontext.Value
			if v, err = dec.ReadValue(); early == nil {
				early = v
			} else {
				moreEarly = append(moreEarly, v)
			}
		default:
			err = dec.SkipValue()
		}
		return err
	})
	if err != nil || early == nil {
		return err
	}
	f := decodeFunc(b.decodeContent)
	if err := unmarshal(early, &f); err != nil {
		return err
	}
	for _, v := range moreEarly {
		if err := unmarshal(v, &f); err != nil {
			return err
		}
	}
	return nil
}

// decodeContent decodes the content of a block whose content the model reads: a tool result's, a
// search result's, and that of a block type this codec does not know, whose text is collected
// rather than dropped. Other blocks' content is skipped.
//
// A tool result nested in a tool result's content (which the API does not define) has its text
// read in one pass rather than decoded as blocks. Decoded as blocks, each level's content, read
// ahead of its type, was scanned once to hold and again to decode, at every level: a body of a
// few thousand such levels took seconds per megabyte, and held an analysis slot for it.
func (b *anthropicBlock) decodeContent(dec *jsontext.Decoder) error {
	switch {
	case (b.Type == "tool_result" || b.Type == "search_result") && !b.nested:
		parts, err := decodeAnthropicContent(dec, true)
		if err != nil {
			return fmt.Errorf("%s %s: %w", b.Type, b.ToolUseID, err)
		}
		b.Content = joinParts(b.Content, parts)
	case knownAnthropicBlocks[b.Type]:
		return dec.SkipValue()
	default:
		// Server tool results, a nested tool result, and block types this codec predates: the
		// text the model reads in them, however they nest it.
		v, err := dec.ReadValue()
		if err != nil {
			return err
		}
		parts, err := serverResultText(v)
		if err != nil {
			return fmt.Errorf("%s %s: %w", b.Type, b.ToolUseID, err)
		}
		b.Content = joinParts(b.Content, parts)
	}
	return nil
}

// knownAnthropicBlocks are the block types whose content, when they have any, the model does not
// read as content: their text is in their own fields.
var knownAnthropicBlocks = map[string]bool{
	"text": true, "thinking": true, "redacted_thinking": true, "image": true, "document": true,
	"tool_use": true, "server_tool_use": true, "mcp_tool_use": true,
}

// appendParts classifies the block by its type, whatever role carries it.
func (b *anthropicBlock) appendParts(parts []llm.Part) []llm.Part {
	switch b.Type {
	case "text":
		return appendText(parts, llm.PartText, b.Text)
	case "thinking":
		return appendText(parts, llm.PartReasoning, b.Thinking)
	case "redacted_thinking":
		// Encrypted reasoning the client cannot read and the model reads as opaque state.
		return parts
	case "image":
		return append(parts, mediaPart(anthropicMedia("image", b.Source)))
	case "document":
		// A plain-text or content document is read by the model as text, so it is text here too,
		// with its title and context, which the model reads with it.
		parts = appendText(appendText(parts, llm.PartText, b.Title), llm.PartText, b.Context)
		switch {
		case b.Source != nil && b.Source.Type == "text":
			return appendText(parts, llm.PartText, b.Source.Data.String())
		case b.Source != nil && b.Source.Type == "content":
			return append(parts, b.Source.Content...)
		}
		return append(parts, mediaPart(anthropicMedia("document", b.Source)))
	case "search_result":
		// A search result is text the model reads: its title, where it came from, and its content.
		parts = appendText(appendText(parts, llm.PartText, b.Title), llm.PartText, b.SourceText)
		return append(parts, b.Content...)
	case "tool_use", "server_tool_use", "mcp_tool_use":
		parts = append(parts, callPart(b.ID, b.Name, b.Input))
		for _, in := range b.MoreInput {
			parts = append(parts, callPart(b.ID, b.Name, in))
		}
		return parts
	}
	if b.Type == "tool_result" || strings.HasSuffix(b.Type, "_tool_result") {
		return append(parts, resultPart(b.ToolUseID, b.Content, b.IsError))
	}
	// A block type this codec predates still puts its text in front of the model.
	return append(appendText(parts, llm.PartText, b.Text), b.Content...)
}

func anthropicMedia(typ string, s *anthropicSource) *llm.Media {
	m := &llm.Media{Type: typ}
	if s == nil {
		return m
	}
	switch s.Type {
	case "base64":
		m.MIME, m.Data = s.MediaType, s.Data.String()
	case "url":
		m.URL = s.URL
	case "file":
		return fileMedia(typ, s.FileID)
	}
	return m
}

// serverResultFields are the strings of a server tool result (web search, web fetch, code
// execution, MCP) the model reads, in the order they are emitted. Everything else in those
// results is opaque to the model (encrypted_content) or bookkeeping (page_age, error_code).
var serverResultFields = []string{"text", "title", "url", "stdout", "stderr"}

// serverResultText extracts the text parts of a server tool result's content, whose shape varies
// by tool: a string, a list of results, a single result or error object, nested documents.
func serverResultText(v jsontext.Value) ([]llm.Part, error) {
	if v.Kind() == 'n' {
		return nil, nil
	}
	var tree any
	if err := unmarshal(v, &tree); err != nil {
		return nil, err
	}
	return collectText(nil, tree), nil
}

func collectText(parts []llm.Part, v any) []llm.Part {
	switch v := v.(type) {
	case string:
		return appendText(parts, llm.PartText, v)
	case []any:
		for _, e := range v {
			parts = collectText(parts, e)
		}
	case map[string]any:
		for _, k := range serverResultFields {
			if s, ok := v[k].(string); ok {
				parts = appendText(parts, llm.PartText, s)
			}
		}
		// A text document source (web fetch's page) carries its text in data.
		if v["type"] == "text" {
			if s, ok := v["data"].(string); ok {
				parts = appendText(parts, llm.PartText, s)
			}
		}
		keys := make([]string, 0, len(v))
		for k, e := range v {
			switch e.(type) {
			case []any, map[string]any:
				keys = append(keys, k)
			}
		}
		slices.Sort(keys)
		for _, k := range keys {
			parts = collectText(parts, v[k])
		}
	}
	return parts
}

type anthropicUsage struct {
	InputTokens              int64  `json:"input_tokens"`
	OutputTokens             int64  `json:"output_tokens"`
	CacheReadInputTokens     *int64 `json:"cache_read_input_tokens"`
	CacheCreationInputTokens *int64 `json:"cache_creation_input_tokens"`
}

// merge takes the counts u reports. Streams report input counts in message_start and output
// counts in message_delta; a later nonzero count supersedes an earlier one because counts are
// cumulative. Either cache count, a zero included, means the reply states its cache accounting;
// Anthropic-compatible servers can leave both out.
func (u anthropicUsage) merge(into *llm.Usage) {
	var read, write int64
	if u.CacheReadInputTokens != nil {
		read, into.CacheReported = *u.CacheReadInputTokens, true
	}
	if u.CacheCreationInputTokens != nil {
		write, into.CacheReported = *u.CacheCreationInputTokens, true
	}
	for _, f := range []struct {
		dst *int64
		v   int64
	}{
		{&into.InputTokens, u.InputTokens},
		{&into.OutputTokens, u.OutputTokens},
		{&into.CacheRead, read},
		{&into.CacheWrite, write},
	} {
		if f.v != 0 {
			*f.dst = f.v
		}
	}
}

func (anthropic) DecodeResponse(body []byte) (*llm.Response, error) {
	decode := decodeAnthropicResponse
	if isSSE(body) {
		decode = decodeAnthropicStream
	}
	resp, err := decode(body)
	if err != nil {
		return nil, fmt.Errorf("codec: anthropic response: %w", err)
	}
	return resp, nil
}

func decodeAnthropicResponse(body []byte) (*llm.Response, error) {
	var r struct {
		Type       string           `json:"type"`
		ID         string           `json:"id"`
		Model      string           `json:"model"`
		Content    anthropicContent `json:"content"`
		StopReason string           `json:"stop_reason"`
		Usage      anthropicUsage   `json:"usage"`
		Error      *apiError        `json:"error"`
	}
	if err := unmarshal(body, &r); err != nil {
		return nil, err
	}
	if r.Type == "error" && r.Error != nil {
		return nil, r.Error.err()
	}
	resp := &llm.Response{ID: r.ID, Model: r.Model, Parts: r.Content, StopReason: r.StopReason}
	r.Usage.merge(&resp.Usage)
	return resp, nil
}

// anthropicStreamBlock is a content block being assembled from its start event and deltas.
type anthropicStreamBlock struct {
	start anthropicBlock
	index int    // the index it started at
	text  []byte // text or thinking
	args  []byte // tool input JSON fragments
}

// anthropicBlocks are a stream's content blocks in the order they started.
type anthropicBlocks struct {
	order []*anthropicStreamBlock // made with room for a few: most replies have one to three blocks
	// byIndex is the block last started at each index, built only once a block starts at an
	// index other than its position (a reused or skipped index); until then a block's index
	// is its position in order, and order answers both lookups.
	byIndex map[int]*anthropicStreamBlock
	// Deltas run block by block: the blocks the last delta's index named are kept at hand.
	cached       bool
	lastIndex    int
	last, lastAt *anthropicStreamBlock
}

func (bs *anthropicBlocks) start(index int, b *anthropicStreamBlock) {
	b.index = index
	if bs.byIndex == nil && index != len(bs.order) {
		bs.byIndex = make(map[int]*anthropicStreamBlock, len(bs.order)+1)
		for _, o := range bs.order {
			bs.byIndex[o.index] = o
		}
	}
	if bs.byIndex != nil {
		bs.byIndex[index] = b
	}
	bs.order = append(bs.order, b)
	bs.cached = false
}

// at returns the blocks a delta for index goes to: the block last started at index, as this
// decoder has always read it, and the block at that position in start order, as the SDKs read
// it (MessageStream appends each started block to its content list and indexes the list with a
// delta's index). The two are the same block, returned once, unless the stream reuses or skips
// indexes: then the delta goes to both, so that whichever a client follows is on record. Either
// may be nil.
func (bs *anthropicBlocks) at(index int) (byIndex, atPosition *anthropicStreamBlock) {
	if bs.cached && bs.lastIndex == index {
		return bs.last, bs.lastAt
	}
	switch {
	case bs.byIndex != nil:
		byIndex = bs.byIndex[index]
		if index >= 0 && index < len(bs.order) && bs.order[index] != byIndex {
			atPosition = bs.order[index]
		}
	case index >= 0 && index < len(bs.order):
		byIndex = bs.order[index]
	}
	bs.cached, bs.lastIndex, bs.last, bs.lastAt = true, index, byIndex, atPosition
	return byIndex, atPosition
}

// anthropicEvent is a stream event as the decoder reads one the fast path leaves to it, with
// exactOptions. It is an unnamed struct type, as errors decoding an event have always named it.
type anthropicEvent = struct {
	Type    string `json:"type"`
	Message *struct {
		ID    string         `json:"id"`
		Model string         `json:"model"`
		Usage anthropicUsage `json:"usage"`
	} `json:"message"`
	Index        int             `json:"index"`
	ContentBlock *anthropicBlock `json:"content_block"`
	Delta        struct {
		Text        string `json:"text"`
		PartialJSON string `json:"partial_json"`
		Thinking    string `json:"thinking"`
		StopReason  string `json:"stop_reason"`
	} `json:"delta"`
	Usage *anthropicUsage `json:"usage"`
	Error *apiError       `json:"error"`
}

// anthropicLenientEvent is a delta event as jsonscan.DecodeOptions read it: names in any letter case,
// every value of a repeated member kept (anthropicLenientDelta).
type anthropicLenientEvent struct {
	Type  string `json:"type"`
	Index int    `json:"index"`
	Delta struct {
		Text        allText `json:"text"`
		PartialJSON allText `json:"partial_json"`
		Thinking    allText `json:"thinking"`
	} `json:"delta"`
}

// anthropicDelta is what the fast path reads of an event: a content_block_delta's index and its
// delta's strings (q nil when absent), or that the event changes nothing.
type anthropicDelta struct {
	inert                   bool
	index                   int
	text, thinking, partial jsonString
}

// readAnthropicDelta is the fast path: it reads content_block_delta events and events whose type
// the decoder ignores (ping, content_block_stop, message_stop), and reports false for any other,
// or for any shape anthropicEvent's decoding does not reduce to what it reads.
func readAnthropicDelta(data []byte) (d anthropicDelta, ok bool) {
	r := newJSONReader(data)
	var typ []byte
	var seenType, seenIndex, seenDelta bool
	ok = r.object(func(name []byte) bool {
		var ok bool
		switch string(name) {
		case "type":
			if seenType {
				return false
			}
			seenType = true
			typ, ok = r.quoted()
			return ok
		case "index":
			if seenIndex {
				return false
			}
			seenIndex = true
			d.index, ok = r.intValue()
			return ok
		case "delta":
			if seenDelta {
				return false
			}
			seenDelta = true
			return r.object(func(name []byte) bool {
				var dst *jsonString
				switch string(name) {
				case "text":
					dst = &d.text
				case "thinking":
					dst = &d.thinking
				case "partial_json":
					dst = &d.partial
				case "stop_reason":
					_, ok := r.quoted()
					return ok
				default:
					return r.skip()
				}
				if dst.q != nil {
					return false
				}
				*dst, ok = r.string()
				return ok
			}, false)
		case "message", "content_block", "usage", "error":
			return false
		}
		return r.skip()
	}, false)
	if !ok || !r.done() {
		return d, false
	}
	switch string(unquotedType(typ)) {
	case "content_block_delta":
		return d, true
	case "message_start", "content_block_start", "message_delta", "error":
		return d, false
	}
	d.inert = true
	return d, true
}

// decodeAnthropicStream assembles a stream as the SDKs do (anthropic-sdk-python's MessageStream,
// scripts/differential): blocks in the order they started, each event read with exactOptions.
// Where a reading differs, both are recorded: a delta goes to every block it may name
// (anthropicBlocks.at), a delta a lenient decoder reads differently (a name in another letter
// case, a repeated member) adds what it reads as its own part after the reply, and a tool's
// input sent whole in content_block_start is its input when no delta follows. An error event
// after content has streamed ends the reply rather than discarding it: the client was shown that
// content, and the error is counted as an event the reply could not be recorded from.
func decodeAnthropicStream(body []byte) (*llm.Response, error) {
	resp := &llm.Response{}
	var (
		unread unreadEvents
		extra  []llm.Part
	)
	blocks := anthropicBlocks{order: make([]*anthropicStreamBlock, 0, 4)}
events:
	for s := newSSEScanner(body); s.next(); {
		if d, ok := readAnthropicDelta(s.data); ok {
			if d.inert {
				continue
			}
			a, b := blocks.at(d.index)
			if a == nil && b == nil {
				unread.skip(fmt.Errorf("content_block_delta for unstarted block %d", d.index))
				continue
			}
			for _, blk := range [2]*anthropicStreamBlock{a, b} {
				if blk == nil {
					continue
				}
				if d.text.q != nil {
					blk.text = d.text.appendTo(blk.text)
				}
				if d.thinking.q != nil {
					blk.text = d.thinking.appendTo(blk.text)
				}
				if d.partial.q != nil {
					blk.args = d.partial.appendTo(blk.args)
				}
			}
			continue
		}
		var e anthropicEvent
		if err := unmarshalExact(s.data, &e); err != nil {
			unread.skip(fmt.Errorf("event %q: %w", s.name, err))
			continue
		}
		if e.Type == "content_block_delta" || e.Type == "" {
			extra = anthropicLenientDelta(extra, s.data, &e)
		}
		switch e.Type {
		case "message_start":
			if e.Message != nil {
				resp.ID, resp.Model = e.Message.ID, e.Message.Model
				e.Message.Usage.merge(&resp.Usage)
			}
		case "content_block_start":
			if e.ContentBlock == nil {
				unread.skip(fmt.Errorf("content_block_start %d without content_block", e.Index))
				continue
			}
			b := &anthropicStreamBlock{start: *e.ContentBlock}
			b.text = append(append(b.text, e.ContentBlock.Text...), e.ContentBlock.Thinking...)
			blocks.start(e.Index, b)
		case "content_block_delta":
			a, b := blocks.at(e.Index)
			if a == nil && b == nil {
				unread.skip(fmt.Errorf("content_block_delta for unstarted block %d", e.Index))
				continue
			}
			for _, blk := range [2]*anthropicStreamBlock{a, b} {
				if blk != nil {
					blk.text = append(append(blk.text, e.Delta.Text...), e.Delta.Thinking...)
					blk.args = append(blk.args, e.Delta.PartialJSON...)
				}
			}
		case "message_delta":
			if e.Delta.StopReason != "" {
				resp.StopReason = e.Delta.StopReason
			}
			if e.Usage != nil {
				e.Usage.merge(&resp.Usage)
			}
		case "error":
			err := errors.New("stream error without detail")
			if e.Error != nil {
				err = e.Error.err()
			}
			if len(blocks.order) == 0 && extra == nil {
				return nil, err
			}
			unread.skip(err)
			break events
		}
	}
	for _, b := range blocks.order {
		resp.Parts = b.appendParts(resp.Parts)
	}
	resp.Parts = append(resp.Parts, extra...)
	return unread.record(resp), nil
}

// anthropicLenientDelta appends what jsonscan.DecodeOptions, which match names in any letter case and
// keep every value of a repeated member, read in a delta event beyond what exactOptions read
// (e): its text as text parts of their own.
func anthropicLenientDelta(extra []llm.Part, data []byte, e *anthropicEvent) []llm.Part {
	var l anthropicLenientEvent
	if unmarshal(data, &l) != nil || l.Type != "content_block_delta" {
		return extra
	}
	if e.Type == "content_block_delta" && l.Index == e.Index && l.Delta.Text.String() == e.Delta.Text &&
		l.Delta.Thinking.String() == e.Delta.Thinking && l.Delta.PartialJSON.String() == e.Delta.PartialJSON {
		return extra
	}
	for _, s := range [...]allText{l.Delta.Text, l.Delta.Thinking, l.Delta.PartialJSON} {
		extra = appendText(extra, llm.PartText, s.String())
	}
	return extra
}

func (b *anthropicStreamBlock) appendParts(parts []llm.Part) []llm.Part {
	switch b.start.Type {
	case "text":
		return appendText(parts, llm.PartText, bytesString(b.text))
	case "thinking":
		return appendText(parts, llm.PartReasoning, bytesString(b.text))
	case "tool_use", "server_tool_use", "mcp_tool_use":
		// The input streams as deltas after an empty input in the start event; an input sent
		// whole in the start event is the input when no delta follows (as the SDKs read it),
		// and a call of its own beside the streamed one when deltas do.
		args, start := bytesString(b.args), b.start.Input
		switch {
		case args == "" && start == "":
			args = "{}"
		case args == "":
			args, start = start, ""
		}
		parts = append(parts, callPart(b.start.ID, b.start.Name, args))
		if start != "" && start != "{}" && start != args {
			parts = append(parts, callPart(b.start.ID, b.start.Name, start))
		}
		for _, in := range b.start.MoreInput {
			parts = append(parts, callPart(b.start.ID, b.start.Name, in))
		}
		return parts
	}
	// Blocks that stream no deltas (server tool results) arrive whole in their start event.
	return b.start.appendParts(parts)
}
