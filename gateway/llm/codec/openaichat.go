package codec

import (
	"bytes"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"fmt"
	"maps"
	"slices"

	"github.com/asymptote-labs/agent-beacon/gateway/llm"
)

// openAIChat decodes OpenAI Chat Completions.
type openAIChat struct{}

func (openAIChat) Protocol() llm.Protocol { return llm.OpenAIChat }

func (openAIChat) ErrorBody(status int, message string) []byte {
	return openAIErrorBody(status, message)
}

// chatRequestFields are the top-level request fields the codec maps, plus the scalar knobs it
// ignores because they shape sampling, output modality or billing, not what the model reads.
var chatRequestFields = set(
	"model", "stream", "messages", "tools", "functions", "tool_choice", "response_format", "function_call",
	"max_tokens", "max_completion_tokens", "temperature", "top_p", "n", "stop", "presence_penalty",
	"frequency_penalty", "logit_bias", "logprobs", "top_logprobs", "seed", "user", "metadata", "store",
	"stream_options", "parallel_tool_calls", "service_tier", "reasoning_effort", "modalities", "audio",
	"verbosity", "safety_identifier", "prompt_cache_key", "prompt_cache_retention",
)

func (c openAIChat) DecodeRequest(body []byte) (*llm.Request, error) { return c.request(body, nil) }

func (openAIChat) request(body []byte, skim *skimInput) (*llm.Request, error) {
	req, err := decodeChatRequest(body, skim)
	if err != nil {
		return nil, fmt.Errorf("codec: openai chat request: %w", err)
	}
	return req, nil
}

type chatTool struct {
	Type     string        `json:"type"`
	Name     string        `json:"name"`
	Function *chatFunction `json:"function"`
	Custom   *struct {
		Name        string      `json:"name"`
		Description string      `json:"description"`
		Format      compactText `json:"format"`
	} `json:"custom"`
}

func decodeChatRequest(body []byte, skim *skimInput) (*llm.Request, error) {
	req := &llm.Request{}
	var (
		tools     []llm.Tool
		functions []chatFunction
	)
	formats := newFormats("tool_choice", "response_format", "function_call")
	unknown, err := decodeRequestObject(body, chatRequestFields, func(dec *jsontext.Decoder, name []byte) (bool, error) {
		switch string(name) {
		case "model":
			return true, json.UnmarshalDecode(dec, &req.Model)
		case "stream":
			return true, json.UnmarshalDecode(dec, &req.Stream)
		case "messages":
			// messages, tools and functions sent twice keep both values (see allText).
			if skim != nil {
				msgs, elided, _, err := skim.messages(dec, openAIChat{})
				req.Messages, req.Elided = joinParts(req.Messages, msgs), joinInventory(req.Elided, elided)
				return true, err
			}
			var m chatMessage
			return true, readArray(dec, func() error {
				m = chatMessage{}
				if err := json.UnmarshalDecode(dec, &m); err != nil {
					return err
				}
				req.Messages = append(req.Messages, m.decode())
				return nil
			})
		case "tools":
			if v, ok, err := skim.member(dec, "tools"); ok {
				ts, _ := v.([]llm.Tool)
				tools = joinParts(tools, ts)
				return true, err
			}
			var ts []chatTool
			err := json.UnmarshalDecode(dec, &ts)
			tools = joinParts(tools, chatTools(ts))
			return true, err
		case "functions":
			var fs []chatFunction
			err := json.UnmarshalDecode(dec, &fs)
			functions = append(functions, fs...)
			return true, err
		}
		return formats.read(dec, name)
	})
	if err != nil {
		return nil, err
	}
	req.Unknown, req.Format = unknown, formats.list()
	// Tools may be shared with other requests (see the memo): functions go to a copy.
	req.Tools = tools
	for _, f := range functions {
		req.Tools = append(slices.Clip(req.Tools), f.tool())
	}
	return req, nil
}

// chatTools maps tool definitions; none map to nil.
func chatTools(tools []chatTool) []llm.Tool {
	var out []llm.Tool
	for _, t := range tools {
		switch {
		case t.Type == "function" && t.Function != nil:
			out = append(out, t.Function.tool())
		case t.Type == "custom" && t.Custom != nil:
			out = append(out, llm.Tool{Name: t.Custom.Name, Description: t.Custom.Description,
				Parameters: t.Custom.Format.params(), Kind: "custom"})
		default:
			name := t.Name
			if name == "" {
				name = t.Type
			}
			out = append(out, llm.Tool{Name: name, Kind: t.Type})
		}
	}
	return out
}

// decodeChatTools decodes a tools value alone, as decodeChatRequest decodes it.
func decodeChatTools(raw []byte) (any, error) {
	var tools []chatTool
	if err := unmarshal(raw, &tools); err != nil {
		return nil, err
	}
	return chatTools(tools), nil
}

// chatFunction is a function definition (tools[].function, legacy functions[]) or a call to one
// (tool_calls[].function, legacy function_call); the two share a name.
type chatFunction struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Parameters  jsontext.Value `json:"parameters"`
	Arguments   jsonText       `json:"arguments"`
}

func (f chatFunction) tool() llm.Tool {
	return llm.Tool{Name: f.Name, Description: f.Description, Parameters: f.Parameters, Kind: "function"}
}

// appendCalls appends a call of the function with its arguments, and one more for each value of
// an arguments member sent again (see allText).
func (f chatFunction) appendCalls(parts []llm.Part, id string) []llm.Part {
	return appendCalls(parts, id, f.Name, &f.Arguments)
}

func appendCalls(parts []llm.Part, id, name string, args *jsonText) []llm.Part {
	parts = append(parts, callPart(id, name, args.text))
	for _, a := range args.more {
		parts = append(parts, callPart(id, name, a))
	}
	return parts
}

type chatToolCall struct {
	Index    int             `json:"index"`
	ID       string          `json:"id"`
	Type     string          `json:"type"`
	Function chatFunction    `json:"function"`
	Custom   *chatCustomCall `json:"custom"`
}

// chatCustomCall is a call to a custom tool, whose input is free text rather than JSON.
type chatCustomCall struct {
	Name  string   `json:"name"`
	Input jsonText `json:"input"`
}

// appendCalls appends the call, whether it calls a function or a custom (free-text input) tool.
func (c *chatToolCall) appendCalls(parts []llm.Part) []llm.Part {
	if c.Custom != nil {
		return appendCalls(parts, c.ID, c.Custom.Name, &c.Custom.Input)
	}
	return c.Function.appendCalls(parts, c.ID)
}

// chatToolCalls are a message's tool calls; a tool_calls member sent again appends its calls.
type chatToolCalls []chatToolCall

func (c *chatToolCalls) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	var calls []chatToolCall
	err := json.UnmarshalDecode(dec, &calls)
	*c = joinParts(*c, calls)
	return err
}

// chatMessage is a request message, a response message, or a stream delta.
type chatMessage struct {
	Role             string        `json:"role"`
	Content          chatContent   `json:"content"`
	Name             string        `json:"name"`
	ToolCallID       string        `json:"tool_call_id"`
	ToolCalls        chatToolCalls `json:"tool_calls"`
	FunctionCall     *chatFunction `json:"function_call"`
	ReasoningContent allText       `json:"reasoning_content"`
	Refusal          allText       `json:"refusal"`
}

func (m chatMessage) decode() llm.Message {
	content := []llm.Part(m.Content)
	switch m.Role {
	case "system", "developer":
		return llm.Message{Role: llm.RoleSystem, Parts: content}
	case "assistant":
		return llm.Message{Role: llm.RoleAssistant, Parts: m.assistantParts(content)}
	case "tool":
		return llm.Message{Role: llm.RoleTool, Parts: []llm.Part{resultPart(m.ToolCallID, content, false)}}
	case "function":
		// Legacy function results name the function, not a call.
		return llm.Message{Role: llm.RoleTool, Parts: []llm.Part{resultPart(m.Name, content, false)}}
	}
	return llm.Message{Role: llm.RoleUser, Parts: content}
}

// assistantParts orders an assistant turn as the model produced it: reasoning, text, then calls.
func (m chatMessage) assistantParts(content []llm.Part) []llm.Part {
	if m.ReasoningContent.empty() && m.Refusal.empty() && len(m.ToolCalls) == 0 && m.FunctionCall == nil {
		return content
	}
	parts := appendText(nil, llm.PartReasoning, m.ReasoningContent.String())
	parts = append(parts, content...)
	parts = appendText(parts, llm.PartText, m.Refusal.String())
	for i := range m.ToolCalls {
		parts = m.ToolCalls[i].appendCalls(parts)
	}
	if m.FunctionCall != nil {
		parts = m.FunctionCall.appendCalls(parts, "")
	}
	return parts
}

func (openAIChat) decode(raw []byte, msgs []llm.Message) ([]llm.Message, bool, string, error) {
	var m chatMessage
	if err := unmarshal(raw, &m); err != nil {
		return nil, false, "", err
	}
	return append(msgs, m.decode()), true, "", nil
}

// measure mirrors chatMessage's decoding and decode.
func (openAIChat) measure(sk *skimmer, raw []byte) bool {
	s := rawScan{b: raw, marked: &sk.sawMarker}
	var (
		role                              []byte
		content, calls                    partSum
		reasoningLen, refusalLen          int
		contentSeen, callsSeen, fcallSeen bool
		fcall                             bool
		fcallName, fcallArgs              int
	)
	idLo := len(sk.ids)
	if !s.isNull() && !s.object(func(name []byte) bool {
		var n int
		switch string(name) {
		case "role":
			return s.strVal(&role)
		case "content":
			ok := !contentSeen && sk.chatContent(&s, &content)
			contentSeen = true
			return ok
		case "name", "tool_call_id":
			return s.strLen(&n)
		case "tool_calls":
			ok := !callsSeen && sk.chatToolCalls(&s, &calls)
			callsSeen = true
			return ok
		case "function_call":
			if fcallSeen {
				return false
			}
			fcallSeen = true
			if s.isNull() {
				return true
			}
			fcall = true
			return chatFunctionLen(&s, &fcallName, &fcallArgs)
		case "reasoning_content":
			return s.strJoinLen(&reasoningLen)
		case "refusal":
			return s.strJoinLen(&refusalLen)
		}
		s.skip()
		return true
	}) {
		return false
	}
	var ps partSum
	r := llm.RoleUser
	switch string(role) {
	case "system", "developer":
		r, ps = llm.RoleSystem, content
	case "assistant":
		r = llm.RoleAssistant
		ps.addReasoning(reasoningLen)
		ps.addParts(&content)
		ps.addText(refusalLen)
		ps.addParts(&calls)
		if fcall {
			ps.addCall(fcallName, fcallArgs)
			sk.addID(nil)
		}
	case "tool", "function":
		r = llm.RoleTool
		ps.addResult(&content)
	default:
		ps = content
	}
	if r != llm.RoleAssistant {
		sk.ids = sk.ids[:idLo]
	}
	sk.push(r, &ps, idLo)
	return true
}

// chatToolCalls measures tool_calls, recording the calls' IDs.
func (sk *skimmer) chatToolCalls(s *rawScan, calls *partSum) bool {
	if s.isNull() {
		return true
	}
	if s.peek() != '[' {
		return false
	}
	s.open()
	for s.elem() {
		var (
			id                                   []byte
			fnName, fnArgs, customName, customIn int
			fnSeen, customSeen, custom           bool
		)
		if !s.isNull() && !s.object(func(name []byte) bool {
			var n int
			switch string(name) {
			case "index":
				return s.intVal()
			case "id":
				return s.strVal(&id)
			case "type":
				return s.strLen(&n)
			case "function":
				if fnSeen {
					return false
				}
				fnSeen = true
				return s.isNull() || chatFunctionLen(s, &fnName, &fnArgs)
			case "custom":
				if customSeen {
					return false
				}
				customSeen = true
				if s.isNull() {
					return true
				}
				custom = true
				inSeen := false
				return s.object(func(name []byte) bool {
					switch string(name) {
					case "name":
						return s.strLen(&customName)
					case "input":
						// A repeated input is a call of its own (jsonText): give up.
						ok := !inSeen && s.strLen(&customIn)
						inSeen = true
						return ok
					}
					s.skip()
					return true
				})
			}
			s.skip()
			return true
		}) {
			return false
		}
		if custom {
			fnName, fnArgs = customName, customIn
		}
		calls.addCall(fnName, fnArgs)
		sk.addID(id)
	}
	return true
}

// chatFunctionLen measures a chatFunction object's name and arguments. It gives up on repeated
// arguments, each a call of its own (jsonText).
func chatFunctionLen(s *rawScan, nameLen, argsLen *int) bool {
	argsSeen := false
	return s.object(func(name []byte) bool {
		var n int
		switch string(name) {
		case "name":
			return s.strLen(nameLen)
		case "description":
			return s.strLen(&n)
		case "arguments":
			ok := !argsSeen && s.strLen(argsLen)
			argsSeen = true
			return ok
		}
		s.skip() // parameters, a raw value, among them
		return true
	})
}

// chatContent measures what chatContent decodes into ps.
func (sk *skimmer) chatContent(s *rawScan, ps *partSum) bool {
	switch s.peek() {
	case 'n':
		s.skip()
		return true
	case '"':
		ps.addText(s.text())
		return true
	case '[':
	default:
		return false
	}
	s.open()
	for s.elem() {
		if s.isNull() {
			continue // a zero part: no text
		}
		var (
			typ                         []byte
			textLen, refusalLen         int
			image, audio, file          bool
			imageSeen, audioSeen, fSeen bool
		)
		// once reads a pointer member, which a repeat would merge into: set reports it non-null.
		once := func(seen, set *bool, obj func(name []byte) bool) bool {
			if *seen {
				return false
			}
			*seen = true
			if s.isNull() {
				return true
			}
			*set = true
			return s.object(obj)
		}
		strs := func(name []byte) bool {
			var n int
			return s.strLen(&n)
		}
		if !s.object(func(name []byte) bool {
			switch string(name) {
			case "type":
				return s.strVal(&typ)
			case "text":
				return s.strJoinLen(&textLen)
			case "refusal":
				return s.strJoinLen(&refusalLen)
			case "image_url":
				if !imageSeen && s.peek() == '"' {
					imageSeen, image = true, true
					s.skip()
					return true
				}
				return once(&imageSeen, &image, func(name []byte) bool {
					if string(name) == "url" {
						return strs(name)
					}
					s.skip()
					return true
				})
			case "input_audio":
				return once(&audioSeen, &audio, func(name []byte) bool {
					if string(name) == "data" || string(name) == "format" {
						return strs(name)
					}
					s.skip()
					return true
				})
			case "file":
				return once(&fSeen, &file, func(name []byte) bool {
					if string(name) == "file_data" || string(name) == "file_id" {
						return strs(name)
					}
					s.skip()
					return true
				})
			}
			s.skip()
			return true
		}) {
			return false
		}
		switch {
		case string(typ) == "image_url" && image, string(typ) == "input_audio" && audio, string(typ) == "file" && file:
			ps.media++
		case string(typ) == "refusal":
			ps.addText(refusalLen)
		default:
			ps.addText(textLen)
		}
	}
	return true
}

// chatContent is a content field, null, a string or an array of parts, decoded into parts. A
// content member sent again appends its parts (see allText).
type chatContent []llm.Part

func (c *chatContent) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	switch dec.PeekKind() {
	case 'n':
		_, err := dec.ReadToken()
		return err
	case '"':
		s, err := readString(dec)
		*c = joinParts(*c, appendText(nil, llm.PartText, s))
		return err
	case '[':
		if _, err := dec.ReadToken(); err != nil {
			return err
		}
		var parts []llm.Part
		for dec.PeekKind() != ']' {
			var p chatContentPart
			if err := json.UnmarshalDecode(dec, &p); err != nil {
				return err
			}
			parts = p.append(parts)
		}
		*c = joinParts(*c, parts)
		_, err := dec.ReadToken()
		return err
	}
	return fmt.Errorf("content is neither a string nor an array")
}

type chatContentPart struct {
	Type       string        `json:"type"`
	Text       allText       `json:"text"`
	Refusal    allText       `json:"refusal"`
	ImageURL   *chatImageURL `json:"image_url"`
	InputAudio *struct {
		Data   string `json:"data"`
		Format string `json:"format"`
	} `json:"input_audio"`
	File *struct {
		FileData string `json:"file_data"`
		FileID   string `json:"file_id"`
	} `json:"file"`
}

// chatImageURL is image_url as an object or, as some OpenAI-compatible clients send it, a bare
// string.
type chatImageURL struct {
	URL string `json:"url"`
}

func (u *chatImageURL) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if dec.PeekKind() == '"' {
		var err error
		u.URL, err = readString(dec)
		return err
	}
	type plain chatImageURL
	return json.UnmarshalDecode(dec, (*plain)(u))
}

func (p chatContentPart) append(parts []llm.Part) []llm.Part {
	switch p.Type {
	case "image_url":
		if p.ImageURL != nil {
			return append(parts, mediaPart(urlMedia("image", p.ImageURL.URL)))
		}
	case "input_audio":
		if p.InputAudio != nil {
			return append(parts, mediaPart(&llm.Media{Type: "audio", MIME: "audio/" + p.InputAudio.Format, Data: p.InputAudio.Data}))
		}
	case "file":
		if p.File != nil {
			if p.File.FileData != "" {
				return append(parts, mediaPart(inlineMedia("file", p.File.FileData)))
			}
			return append(parts, mediaPart(fileMedia("file", p.File.FileID)))
		}
	case "refusal":
		return appendText(parts, llm.PartText, p.Refusal.String())
	}
	return appendText(parts, llm.PartText, p.Text.String())
}

type chatUsage struct {
	PromptTokens        int64 `json:"prompt_tokens"`
	CompletionTokens    int64 `json:"completion_tokens"`
	PromptTokensDetails *struct {
		CachedTokens *int64 `json:"cached_tokens"`
	} `json:"prompt_tokens_details"`
}

func (u chatUsage) usage() llm.Usage {
	out := llm.Usage{InputTokens: u.PromptTokens, OutputTokens: u.CompletionTokens}
	if d := u.PromptTokensDetails; d != nil && d.CachedTokens != nil {
		out.CacheRead, out.CacheReported = *d.CachedTokens, true
	}
	return out
}

// chatResponse is a completion or a stream chunk.
type chatResponse struct {
	ID      string `json:"id"`
	Model   string `json:"model"`
	Choices []struct {
		Index        int         `json:"index"`
		Message      chatMessage `json:"message"`
		Delta        chatMessage `json:"delta"`
		FinishReason string      `json:"finish_reason"`
	} `json:"choices"`
	Usage *chatUsage `json:"usage"`
	Error *apiError  `json:"error"`
}

func (openAIChat) DecodeResponse(body []byte) (*llm.Response, error) {
	decode := decodeChatResponse
	if isSSE(body) {
		decode = decodeChatStream
	}
	resp, err := decode(body)
	if err != nil {
		return nil, fmt.Errorf("codec: openai chat response: %w", err)
	}
	return resp, nil
}

// decodeChatResponse decodes every choice, in order: gateways and agents ask for one (n=1), but a
// client that asks for more is shown, and may act on, any of them. The first choice's finish
// reason is the reply's.
func decodeChatResponse(body []byte) (*llm.Response, error) {
	var r chatResponse
	if err := unmarshal(body, &r); err != nil {
		return nil, err
	}
	if r.Error != nil {
		return nil, r.Error.err()
	}
	resp := &llm.Response{ID: r.ID, Model: r.Model}
	if r.Usage != nil {
		resp.Usage = r.Usage.usage()
	}
	for i := range r.Choices {
		c := &r.Choices[i]
		if i == 0 {
			resp.Parts = c.Message.assistantParts(c.Message.Content)
			resp.StopReason = c.FinishReason
			continue
		}
		resp.Parts = append(resp.Parts, c.Message.assistantParts(c.Message.Content)...)
	}
	return resp, nil
}

// chatStream is a Chat Completions reply being assembled from its chunks: every choice, as
// openai-python's ChatCompletionStreamState assembles them (scripts/differential).
type chatStream struct {
	resp *llm.Response
	// first is choice 0, the only one of nearly every reply, held here rather than in others,
	// which is made only for a reply with another choice (n > 1).
	first    chatChoice
	hasFirst bool
	others   map[int]*chatChoice
	// cur is the choice the fast path's ops apply to, kept at hand: chunks carry one choice.
	cur      *chatChoice
	curIndex int
	// extra is what a lenient reading of the chunks read beyond what the SDKs read
	// (chatStream.lenient).
	extra  []llm.Part
	ops    []chatOp // the fast path's reading of the current chunk
	unread unreadEvents
}

// chatChoice is one choice being assembled.
type chatChoice struct {
	reasoning, text, refusal []byte
	calls                    map[int]*chatStreamCall // made with the choice's first call
	legacy                   *chatStreamCall
	finish                   string
}

// chatStreamCall is a tool call being assembled from its fragments.
type chatStreamCall struct {
	id          string
	name        callName
	args        []byte
	custom      bool
	customName  callName
	customInput []byte
	// prev is the call assembled at the same index before a fragment with another call ID
	// started this one.
	prev *chatStreamCall
}

// callName is a call's tool name assembled from fragments as the SDKs read it: joined, as
// openai-python appends every fragment ("ba" then "sh" is "bash"), and the last fragment, which
// the openai TypeScript SDK keeps ("sh"). The call is recorded under both when they differ. A
// fragment repeating the joined name changes neither: a provider that resends the name with
// every fragment names one tool, and the Python SDK's "bashbash" names none a client could run.
type callName struct{ joined, last string }

func (n *callName) add(s string) {
	switch {
	case s == "":
		return
	case n.joined == "":
		n.joined = s
	case s != n.joined:
		n.joined += s
	}
	n.last = s
}

// addFragment is add for a fragment the fast path read, allocating only for a new one.
func (n *callName) addFragment(s jsonString) {
	switch {
	case s.empty():
	case n.joined == "":
		s.set(&n.joined)
		n.last = n.joined
	case s.equals(n.joined):
		n.last = n.joined
	default:
		var v string
		s.set(&v)
		n.joined += v
		n.last = v
	}
}

// appendTo appends the call assembled at index, then the same call under the last name fragment
// when that differs from the joined name (callName).
func (c *chatStreamCall) appendTo(calls []chatToolCall, index int) []chatToolCall {
	tc := chatToolCall{Index: index, ID: c.id, Function: chatFunction{Name: c.name.joined, Arguments: jsonText{text: bytesString(c.args)}}}
	if c.custom {
		tc.Custom = &chatCustomCall{Name: c.customName.joined, Input: jsonText{text: bytesString(c.customInput)}}
	}
	calls = append(calls, tc)
	if c.name.last != c.name.joined || c.custom && c.customName.last != c.customName.joined {
		tc.Function.Name = c.name.last
		if c.custom {
			tc.Custom = &chatCustomCall{Name: c.customName.last, Input: tc.Custom.Input}
		}
		calls = append(calls, tc)
	}
	return calls
}

func (st *chatStream) choice(index int) *chatChoice {
	if st.cur != nil && st.curIndex == index {
		return st.cur
	}
	var c *chatChoice
	if index == 0 {
		c, st.hasFirst = &st.first, true
	} else {
		c = st.others[index]
		if c == nil {
			if st.others == nil {
				st.others = map[int]*chatChoice{}
			}
			c = &chatChoice{}
			st.others[index] = c
		}
	}
	st.cur, st.curIndex = c, index
	return c
}

// setCall puts c at index.
func (ch *chatChoice) setCall(index int, c *chatStreamCall) {
	if ch.calls == nil {
		ch.calls = map[int]*chatStreamCall{}
	}
	ch.calls[index] = c
}

// call returns the call a fragment at index with call ID id (empty when it names none) goes to.
// A fragment naming an ID other than the one assembled at its index starts a new call there:
// clients that key fragments by ID read two calls, and the first call's arguments must not run
// into the second's.
func (ch *chatChoice) call(index int, id string) *chatStreamCall {
	c, ok := ch.calls[index]
	switch {
	case !ok:
		c = &chatStreamCall{}
		ch.setCall(index, c)
	case id != "" && c.id != "" && id != c.id:
		c = &chatStreamCall{prev: c}
		ch.setCall(index, c)
	}
	return c
}

// merge folds a tool call fragment in: the first fragment names the call, later ones carry
// argument text.
func (c *chatStreamCall) merge(f *chatToolCall) {
	if f.ID != "" {
		c.id = f.ID
	}
	c.name.add(f.Function.Name)
	c.args = append(c.args, f.Function.Arguments.text...)
	if f.Custom != nil {
		c.custom = true
		c.customName.add(f.Custom.Name)
		c.customInput = append(c.customInput, f.Custom.Input.text...)
	}
}

// apply folds in a chunk the decoder decoded.
func (st *chatStream) apply(chunk *chatResponse) {
	if chunk.ID != "" {
		st.resp.ID = chunk.ID
	}
	if chunk.Model != "" {
		st.resp.Model = chunk.Model
	}
	if chunk.Usage != nil {
		st.resp.Usage = chunk.Usage.usage()
	}
	for _, c := range chunk.Choices {
		ch := st.choice(c.Index)
		d := c.Delta
		ch.reasoning = append(ch.reasoning, d.ReasoningContent.String()...)
		ch.refusal = append(ch.refusal, d.Refusal.String()...)
		for _, p := range d.Content {
			if p.Kind == llm.PartText {
				ch.text = append(ch.text, p.Text...)
			}
		}
		for i := range d.ToolCalls {
			tc := &d.ToolCalls[i]
			ch.call(tc.Index, tc.ID).merge(tc)
		}
		if d.FunctionCall != nil {
			if ch.legacy == nil {
				ch.legacy = &chatStreamCall{}
			}
			ch.legacy.name.add(d.FunctionCall.Name)
			ch.legacy.args = append(ch.legacy.args, d.FunctionCall.Arguments.text...)
		}
		if c.FinishReason != "" {
			ch.finish = c.FinishReason
		}
	}
}

// lenient appends what jsonscan.DecodeOptions, which match names in any letter case and keep every value
// of a repeated member, read in a chunk's choices beyond what streamOptions read (exact): each
// such choice delta's parts, after the reply, rather than spliced into the text around them.
func (st *chatStream) lenient(data []byte, exact *chatResponse) {
	var l chatResponse
	if unmarshal(data, &l) != nil {
		return
	}
	for i := range l.Choices {
		lc := &l.Choices[i]
		parts := lc.Delta.assistantParts(lc.Delta.Content)
		if i < len(exact.Choices) {
			ec := &exact.Choices[i]
			if ec.Index == lc.Index && sameParts(parts, ec.Delta.assistantParts(ec.Delta.Content)) {
				continue
			}
		}
		st.extra = append(st.extra, parts...)
	}
}

// empty reports that nothing of the reply has been assembled.
func (st *chatStream) empty() bool { return !st.hasFirst && len(st.others) == 0 && st.extra == nil }

// chatOp is one effect of a chunk, as the fast path reads it: q is a string as in the input.
type chatOp struct {
	kind  chatOpKind
	index int
	s     jsonString
	usage llm.Usage
}

type chatOpKind uint8

const (
	chatID chatOpKind = iota + 1 // zero is no op
	chatModel
	chatUsageOp
	chatReasoning
	chatRefusal
	chatText
	chatChoiceTouch // a choice at index; the ops after it apply to it
	chatCallTouch   // a tool call fragment at index naming call ID s; the ops after it carry its fields
	chatCallName
	chatCallArgs
	chatFinish
)

// readChatChunk is the fast path: it reads a chunk into st.ops, reporting false for any shape
// chatResponse's decoding does not reduce to what it reads (an error, content parts, a legacy
// function call, a custom tool call, a choice's message, a repeated member, a member name that
// could match case-insensitively, a value of an unexpected type).
func (st *chatStream) readChatChunk(data []byte) bool {
	st.ops = st.ops[:0]
	s := newJSONReader(data)
	var seen uint8
	once := func(bit uint8) bool {
		if seen&bit != 0 {
			return false
		}
		seen |= bit
		return true
	}
	// str adds an op of kind for a string member; null adds none.
	str := func(kind chatOpKind, index int) bool {
		if s.isNull() {
			return true
		}
		q, ok := s.string()
		if ok {
			st.ops = append(st.ops, chatOp{kind: kind, index: index, s: q})
		}
		return ok
	}
	return s.object(func(name []byte) bool {
		switch string(name) {
		case "id":
			return once(1) && str(chatID, 0)
		case "model":
			return once(2) && str(chatModel, 0)
		case "usage":
			return once(4) && st.readChatUsage(s)
		case "choices":
			return once(8) && (s.isNull() || s.array(func() bool { return s.isNull() || st.readChatChoice(s) }))
		case "error":
			return once(16) && s.isNull()
		}
		return s.skip()
	}, false) && s.done()
}

func (st *chatStream) readChatUsage(s *jsonReader) bool {
	if s.isNull() {
		return true
	}
	var u llm.Usage
	var seen uint8
	ok := s.object(func(name []byte) bool {
		switch string(name) {
		case "prompt_tokens":
			return seen&1 == 0 && intOrNull(s, &u.InputTokens, &seen, 1)
		case "completion_tokens":
			return seen&2 == 0 && intOrNull(s, &u.OutputTokens, &seen, 2)
		case "prompt_tokens_details":
			if seen&4 != 0 {
				return false
			}
			seen |= 4
			if s.isNull() {
				return true
			}
			var inner uint8
			return s.object(func(name []byte) bool {
				if string(name) == "cached_tokens" {
					// A null count is no count: CacheReported stays false.
					if inner != 0 {
						return false
					}
					inner = 1
					if s.isNull() {
						return true
					}
					v, ok := s.intValue()
					u.CacheRead, u.CacheReported = int64(v), true
					return ok
				}
				return s.skip()
			}, false)
		}
		return s.skip()
	}, false)
	st.ops = append(st.ops, chatOp{kind: chatUsageOp, usage: u})
	return ok
}

// intOrNull reads an integer member into *n, null leaving it 0, and marks bit seen.
func intOrNull(s *jsonReader, n *int64, seen *uint8, bit uint8) bool {
	*seen |= bit
	if s.isNull() {
		return true
	}
	v, ok := s.intValue()
	*n = int64(v)
	return ok
}

func (st *chatStream) readChatChoice(s *jsonReader) bool {
	touch := len(st.ops)
	st.ops = append(st.ops, chatOp{kind: chatChoiceTouch})
	var seen uint8
	return s.object(func(name []byte) bool {
		switch string(name) {
		case "index":
			if seen&1 != 0 {
				return false
			}
			seen |= 1
			if s.isNull() {
				return true
			}
			var ok bool
			st.ops[touch].index, ok = s.intValue()
			return ok
		case "delta":
			if seen&2 != 0 {
				return false
			}
			seen |= 2
			return s.isNull() || st.readChatDelta(s)
		case "finish_reason":
			if seen&4 != 0 {
				return false
			}
			seen |= 4
			if s.isNull() {
				return true
			}
			q, ok := s.string()
			if ok {
				st.ops = append(st.ops, chatOp{kind: chatFinish, s: q})
			}
			return ok
		case "message":
			return false
		}
		return s.skip()
	}, false)
}

func (st *chatStream) readChatDelta(s *jsonReader) bool {
	var seen uint8
	once := func(bit uint8) bool {
		if seen&bit != 0 {
			return false
		}
		seen |= bit
		return true
	}
	str := func(kind chatOpKind) bool {
		if s.isNull() {
			return true
		}
		q, ok := s.string()
		if ok {
			st.ops = append(st.ops, chatOp{kind: kind, s: q})
		}
		return ok
	}
	return s.object(func(name []byte) bool {
		switch string(name) {
		case "content":
			return once(1) && str(chatText)
		case "reasoning_content":
			return once(2) && str(chatReasoning)
		case "refusal":
			return once(4) && str(chatRefusal)
		case "role", "name", "tool_call_id":
			if s.isNull() {
				return true
			}
			_, ok := s.quoted()
			return ok
		case "tool_calls":
			return once(8) && (s.isNull() || s.array(func() bool { return st.readChatCall(s) }))
		case "function_call":
			return false
		}
		return s.skip()
	}, false)
}

func (st *chatStream) readChatCall(s *jsonReader) bool {
	touch := len(st.ops)
	st.ops = append(st.ops, chatOp{kind: chatCallTouch})
	if s.isNull() {
		return true
	}
	var seen uint8
	str := func(bit uint8, kind chatOpKind) bool {
		if seen&bit != 0 {
			return false
		}
		seen |= bit
		if s.isNull() {
			return true
		}
		q, ok := s.string()
		if ok && kind != 0 {
			st.ops = append(st.ops, chatOp{kind: kind, s: q})
		}
		return ok
	}
	return s.object(func(name []byte) bool {
		switch string(name) {
		case "index":
			if seen&1 != 0 {
				return false
			}
			seen |= 1
			if s.isNull() {
				return true
			}
			var ok bool
			st.ops[touch].index, ok = s.intValue()
			return ok
		case "id":
			if seen&2 != 0 {
				return false
			}
			seen |= 2
			if s.isNull() {
				return true
			}
			var ok bool
			st.ops[touch].s, ok = s.string()
			return ok
		case "type":
			return str(4, 0)
		case "function":
			if seen&8 != 0 {
				return false
			}
			seen |= 8
			if s.isNull() {
				return true
			}
			var fn uint8
			return s.object(func(name []byte) bool {
				var bit uint8
				var kind chatOpKind
				switch string(name) {
				case "name":
					bit, kind = 1, chatCallName
				case "arguments":
					bit, kind = 2, chatCallArgs
				case "description":
					bit = 4
				default:
					return s.skip() // parameters, a raw value, among them
				}
				if fn&bit != 0 {
					return false
				}
				fn |= bit
				if s.isNull() {
					return true
				}
				q, ok := s.string()
				if ok && kind != 0 {
					st.ops = append(st.ops, chatOp{kind: kind, s: q})
				}
				return ok
			}, false)
		case "custom":
			return false
		}
		return s.skip()
	}, false)
}

// applyOps folds in a chunk the fast path read, as apply would the decoded chunk.
func (st *chatStream) applyOps() {
	var (
		ch   *chatChoice
		call *chatStreamCall
	)
	for i := range st.ops {
		op := &st.ops[i]
		switch op.kind {
		case chatID:
			if !op.s.empty() {
				op.s.set(&st.resp.ID)
			}
		case chatModel:
			if !op.s.empty() {
				op.s.set(&st.resp.Model)
			}
		case chatUsageOp:
			st.resp.Usage = op.usage
		case chatChoiceTouch:
			ch = st.choice(op.index)
		case chatReasoning:
			ch.reasoning = op.s.appendTo(ch.reasoning)
		case chatRefusal:
			ch.refusal = op.s.appendTo(ch.refusal)
		case chatText:
			ch.text = op.s.appendTo(ch.text)
		case chatCallTouch:
			call = ch.callAt(op.index, op.s)
		case chatCallName:
			call.name.addFragment(op.s)
		case chatCallArgs:
			call.args = op.s.appendTo(call.args)
		case chatFinish:
			if !op.s.empty() {
				op.s.set(&ch.finish)
			}
		}
	}
}

// callAt is call for a fragment the fast path read, whose call ID is id as in the input (q nil
// when it names none).
func (ch *chatChoice) callAt(index int, id jsonString) *chatStreamCall {
	named := id.q != nil && !id.empty()
	c, ok := ch.calls[index]
	switch {
	case !ok:
		c = &chatStreamCall{}
		ch.setCall(index, c)
	case named && c.id != "" && !id.equals(c.id):
		c = &chatStreamCall{prev: c}
		ch.setCall(index, c)
	}
	if named {
		id.set(&c.id)
	}
	return c
}

// decodeChatStream assembles every choice of a stream. Each chunk is read as the SDKs read it
// (streamOptions), and what a lenient reading adds is recorded after the reply
// (chatStream.lenient). An error chunk after content has streamed ends the reply rather than
// discarding it: the client was shown that content, and the error is counted as a chunk the
// reply could not be recorded from.
func decodeChatStream(body []byte) (*llm.Response, error) {
	st := &chatStream{resp: &llm.Response{}}
	for s := newSSEScanner(body); s.next(); {
		if bytes.Equal(bytes.TrimSpace(s.data), []byte("[DONE]")) {
			break
		}
		if st.readChatChunk(s.data) {
			st.applyOps()
			continue
		}
		var chunk chatResponse
		if err := unmarshalStream(s.data, &chunk); err != nil {
			st.unread.skip(fmt.Errorf("chunk: %w", err))
			continue
		}
		if chunk.Error != nil {
			if st.empty() {
				return nil, chunk.Error.err()
			}
			st.unread.skip(chunk.Error.err())
			break
		}
		st.apply(&chunk)
		st.lenient(s.data, &chunk)
	}
	resp := st.resp
	// Choices in index order; the first appended names the reply's stop reason, unless it has
	// none. Choice 0 is inline: a reply with only it sorts nothing.
	k := 0
	add := func(ch *chatChoice) {
		resp.Parts = ch.appendParts(resp.Parts)
		if k == 0 || resp.StopReason == "" {
			resp.StopReason = ch.finish
		}
		k++
	}
	var keys []int
	if st.others != nil {
		keys = slices.Sorted(maps.Keys(st.others))
	}
	i := 0
	for ; i < len(keys) && keys[i] < 0; i++ {
		add(st.others[keys[i]])
	}
	if st.hasFirst {
		add(&st.first)
	}
	for ; i < len(keys); i++ {
		add(st.others[keys[i]])
	}
	resp.Parts = append(resp.Parts, st.extra...)
	return st.unread.record(resp), nil
}

// appendParts appends the choice as the model produced it: reasoning, text, then calls, in the
// order of their indexes.
func (ch *chatChoice) appendParts(parts []llm.Part) []llm.Part {
	m := chatMessage{ReasoningContent: allText{first: bytesString(ch.reasoning)}, Refusal: allText{first: bytesString(ch.refusal)}}
	if ch.legacy != nil {
		m.FunctionCall = &chatFunction{Name: ch.legacy.name.joined, Arguments: jsonText{text: bytesString(ch.legacy.args)}}
		if ch.legacy.name.last != ch.legacy.name.joined {
			// The call under its last name fragment (callName), recorded with the calls.
			m.ToolCalls = append(m.ToolCalls, chatToolCall{Function: chatFunction{Name: ch.legacy.name.last, Arguments: m.FunctionCall.Arguments}})
		}
	}
	for _, i := range slices.Sorted(maps.Keys(ch.calls)) {
		c := ch.calls[i]
		if c.prev == nil {
			m.ToolCalls = c.appendTo(m.ToolCalls, i)
			continue
		}
		var chain []*chatStreamCall
		for ; c != nil; c = c.prev {
			chain = append(chain, c)
		}
		for k := len(chain) - 1; k >= 0; k-- {
			m.ToolCalls = chain[k].appendTo(m.ToolCalls, i)
		}
	}
	own := m.assistantParts(appendText(nil, llm.PartText, bytesString(ch.text)))
	if len(parts) == 0 {
		return own
	}
	return append(parts, own...)
}
