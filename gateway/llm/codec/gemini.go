package codec

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/asymptote-labs/agent-beacon/gateway/llm"
)

// gemini decodes Google's Gemini GenerateContent API.
type gemini struct{}

func (gemini) Protocol() llm.Protocol { return llm.GeminiGenerateContent }

func (gemini) ErrorBody(status int, message string) []byte {
	b, _ := json.Marshal(map[string]any{"error": map[string]any{
		"code": status, "message": message, "status": googleStatus(status),
	}}, json.Deterministic(true))
	return b
}

// geminiRequestFields are the top-level request fields the codec maps, plus the scalar knobs it
// ignores because they shape sampling, routing or safety rather than what the model reads.
var geminiRequestFields = set(
	"model", "contents", "systemInstruction", "system_instruction", "tools", "toolConfig", "tool_config",
	"generationConfig", "generation_config", "safetySettings", "safety_settings", "cachedContent", "cached_content", "labels",
)

func (g gemini) DecodeRequest(body []byte) (*llm.Request, error) { return g.request(body, nil) }

func (gemini) request(body []byte, skim *skimInput) (*llm.Request, error) {
	req, err := decodeGeminiRequest(body, skim)
	if err != nil {
		return nil, fmt.Errorf("codec: gemini request: %w", err)
	}
	return req, nil
}

type geminiContent struct {
	Role  string         `json:"role"`
	Parts geminiPartList `json:"parts"`
}

type geminiPart struct {
	Text                  string                  `json:"text"`
	Thought               bool                    `json:"thought"`
	InlineData            *geminiBlob             `json:"inlineData"`
	InlineDataProto       *geminiBlob             `json:"inline_data"`
	FileData              *geminiFile             `json:"fileData"`
	FileDataProto         *geminiFile             `json:"file_data"`
	FunctionCall          *geminiFunctionCall     `json:"functionCall"`
	FunctionCallProto     *geminiFunctionCall     `json:"function_call"`
	FunctionResponse      *geminiFunctionResponse `json:"functionResponse"`
	FunctionResponseProto *geminiFunctionResponse `json:"function_response"`
	ThoughtSignature      string                  `json:"thoughtSignature"`
	ThoughtSignatureProto string                  `json:"thought_signature"`
	Unknown               []string                `json:"-"`
}

type geminiBlob struct {
	MIME      string `json:"mimeType"`
	MIMEProto string `json:"mime_type"`
	Data      string `json:"data"`
}

type geminiFile struct {
	MIME      string `json:"mimeType"`
	MIMEProto string `json:"mime_type"`
	URI       string `json:"fileUri"`
	URIProto  string `json:"file_uri"`
}

type geminiFunctionCall struct {
	Name string         `json:"name"`
	Args jsontext.Value `json:"args"`
	ID   string         `json:"id"`
}

type geminiFunctionResponse struct {
	Name     string         `json:"name"`
	Response jsontext.Value `json:"response"`
	ID       string         `json:"id"`
}

type geminiTool struct {
	Declarations      []geminiDeclaration `json:"functionDeclarations"`
	DeclarationsProto []geminiDeclaration `json:"function_declarations"`
}

type geminiDeclaration struct {
	Name                      string         `json:"name"`
	Description               string         `json:"description"`
	Parameters                jsontext.Value `json:"parameters"`
	ParametersJSONSchema      jsontext.Value `json:"parametersJsonSchema"`
	ParametersJSONSchemaProto jsontext.Value `json:"parameters_json_schema"`
}

type geminiGenerationConfig struct {
	ResponseSchema        compactText `json:"responseSchema"`
	ResponseSchemaProto   compactText `json:"response_schema"`
	ResponseMIMEType      string      `json:"responseMimeType"`
	ResponseMIMETypeProto string      `json:"response_mime_type"`
}

// geminiPartList accepts the array form in the schema and the single-object shorthand used in
// Google's REST examples.
type geminiPartList []geminiPart

func (p *geminiPartList) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if dec.PeekKind() == '{' {
		var part geminiPart
		if err := json.UnmarshalDecode(dec, &part); err != nil {
			return err
		}
		*p = append(*p, part)
		return nil
	}
	return readArray(dec, func() error {
		var part geminiPart
		if err := json.UnmarshalDecode(dec, &part); err != nil {
			return err
		}
		*p = append(*p, part)
		return nil
	})
}

// UnmarshalJSONFrom records members outside Gemini's part union so they do not turn into empty
// text while a request can still report the unsupported kind.
func (p *geminiPart) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	raw, err := dec.ReadValue()
	if err != nil {
		return eofUnexpected(err)
	}
	type plain geminiPart
	var decoded plain
	if err := unmarshal(raw, &decoded); err != nil {
		return err
	}
	*p = geminiPart(decoded)
	var members map[string]jsontext.Value
	if err := unmarshal(raw, &members); err != nil {
		return err
	}
	for name := range members {
		switch name {
		case "text", "thought", "inlineData", "inline_data", "fileData", "file_data",
			"functionCall", "function_call", "functionResponse", "function_response",
			"thoughtSignature", "thought_signature":
		default:
			p.Unknown = append(p.Unknown, name)
		}
	}
	slices.Sort(p.Unknown)
	p.normalize()
	return nil
}

func (p *geminiPart) normalize() {
	if p.InlineData == nil {
		p.InlineData = p.InlineDataProto
	}
	if p.FileData == nil {
		p.FileData = p.FileDataProto
	}
	if p.FunctionCall == nil {
		p.FunctionCall = p.FunctionCallProto
	}
	if p.FunctionResponse == nil {
		p.FunctionResponse = p.FunctionResponseProto
	}
	if p.ThoughtSignature == "" {
		p.ThoughtSignature = p.ThoughtSignatureProto
	}
	if p.InlineData != nil && p.InlineData.MIME == "" {
		p.InlineData.MIME = p.InlineData.MIMEProto
	}
	if p.FileData != nil {
		if p.FileData.MIME == "" {
			p.FileData.MIME = p.FileData.MIMEProto
		}
		if p.FileData.URI == "" {
			p.FileData.URI = p.FileData.URIProto
		}
	}
}

func decodeGeminiRequest(body []byte, skim *skimInput) (*llm.Request, error) {
	req := &llm.Request{}
	var (
		system      []llm.Part
		tools       []llm.Tool
		resultNames [][]string
		formats     [3]string
		partTypes   []string
		contents    []*geminiContent
	)
	unknown, err := decodeRequestObject(body, geminiRequestFields, func(dec *jsontext.Decoder, name []byte) (bool, error) {
		switch string(name) {
		case "contents":
			if skim != nil && dec.PeekKind() == '[' {
				msgs, elided, types, err := skim.messages(dec, gemini{})
				req.Messages, req.Elided = joinParts(req.Messages, msgs), joinInventory(req.Elided, elided)
				resultNames = append(resultNames, make([][]string, len(msgs))...)
				partTypes = append(partTypes, splitGeminiPartTypes(types)...)
				contents = append(contents, make([]*geminiContent, len(msgs))...)
				return true, err
			}
			var c geminiContent
			decode := func() error {
				c = geminiContent{}
				if err := json.UnmarshalDecode(dec, &c); err != nil {
					return err
				}
				req.Messages = append(req.Messages, c.message())
				resultNames = append(resultNames, geminiResultNames(c.Parts))
				partTypes = append(partTypes, geminiUnknownParts(c.Parts)...)
				content := c
				contents = append(contents, &content)
				return nil
			}
			if dec.PeekKind() == '{' {
				return true, decode()
			}
			return true, readArray(dec, decode)
		case "systemInstruction", "system_instruction":
			if v, ok, err := skim.member(dec, "systemInstruction"); ok {
				sv, _ := v.(geminiSystemValue)
				system = joinParts(system, sv.parts)
				partTypes = append(partTypes, sv.unknown...)
				return true, err
			}
			var c geminiContent
			err := json.UnmarshalDecode(dec, &c)
			system = joinParts(system, geminiParts(c.Parts, newGeminiTurn(c.Parts)))
			partTypes = append(partTypes, geminiUnknownParts(c.Parts)...)
			return true, err
		case "tools":
			if v, ok, err := skim.member(dec, "tools"); ok {
				ts, _ := v.([]llm.Tool)
				tools = joinParts(tools, ts)
				return true, err
			}
			var ts []geminiTool
			err := json.UnmarshalDecode(dec, &ts)
			tools = joinParts(tools, geminiTools(ts))
			return true, err
		case "toolConfig", "tool_config":
			s, err := readCompact(dec)
			formats[0] = s
			return true, err
		case "generationConfig", "generation_config":
			var gc geminiGenerationConfig
			err := json.UnmarshalDecode(dec, &gc)
			if gc.ResponseSchema == "" {
				gc.ResponseSchema = gc.ResponseSchemaProto
			}
			if gc.ResponseMIMEType == "" {
				gc.ResponseMIMEType = gc.ResponseMIMETypeProto
			}
			formats[1] = string(gc.ResponseSchema)
			if gc.ResponseMIMEType != "" {
				b, _ := json.Marshal(gc.ResponseMIMEType)
				formats[2] = string(b)
			}
			return true, err
		}
		return false, nil
	})
	if err != nil {
		return nil, err
	}
	indexGeminiRequestCalls(req.Messages, contents, 0)
	if len(system) > 0 {
		req.Messages = append([]llm.Message{{Role: llm.RoleSystem, Parts: system}}, req.Messages...)
		resultNames = append([][]string{nil}, resultNames...)
	}
	bindGeminiResults(req.Messages, resultNames)
	req.Tools, req.Unknown = tools, appendGeminiPartTypes(unknown, partTypes)
	for _, f := range formats {
		if f != "" {
			req.Format = append(req.Format, f)
		}
	}
	return req, nil
}

func geminiContentsLen(body []byte) (int, bool) {
	count, found := 0, false
	f := decodeFunc(func(dec *jsontext.Decoder) error {
		return readObject(dec, func(name []byte) error {
			if string(name) != "contents" {
				return dec.SkipValue()
			}
			found = true
			switch dec.PeekKind() {
			case '{':
				count++
				return dec.SkipValue()
			case '[':
				if _, err := dec.ReadToken(); err != nil {
					return eofUnexpected(err)
				}
				for dec.PeekKind() != ']' {
					if err := dec.SkipValue(); err != nil {
						return eofUnexpected(err)
					}
					count++
				}
				_, err := dec.ReadToken()
				return eofUnexpected(err)
			case 'n':
				return dec.SkipValue()
			default:
				return fmt.Errorf("want contents as a JSON array or object, got %v", dec.PeekKind())
			}
		})
	})
	if len(body) == 0 || unmarshal(body, &f) != nil {
		return 0, false
	}
	return count, found
}

func (c geminiContent) message() llm.Message {
	role := llm.RoleUser
	if c.Role == "model" {
		role = llm.RoleAssistant
	}
	return llm.Message{Role: role, Parts: geminiParts(c.Parts, newGeminiTurn(c.Parts))}
}

// geminiCallID supplies an ID where Gemini carries none. A thought signature, when present, makes
// the turn distinct without depending on its position. Signature-less turns are instead told apart
// by their position in contents, so a client that removes earlier turns changes those turns' IDs.
// A nil turn index leaves a signature-less reply unindexed, as when the adapter had no parseable
// request body. The suffix separates repeated identical calls within one turn.
func geminiCallID(name string, args jsontext.Value, signature string, turnIndex *int, occurrence int) string {
	var value any
	canonical := []byte("null")
	if len(args) > 0 && string(args) != "null" {
		if err := unmarshal(args, &value); err == nil {
			if encoded, err := json.Marshal(value, json.Deterministic(true)); err == nil {
				canonical = encoded
			}
		}
	}
	if signature != "" {
		canonical = append(append(canonical, 0), signature...)
	}
	if signature == "" && turnIndex != nil {
		canonical = strconv.AppendInt(append(canonical, 0), int64(*turnIndex), 10)
	}
	sum := sha256.Sum256(canonical)
	id := "gemini:" + name + ":" + hex.EncodeToString(sum[:8])
	if occurrence > 1 {
		id += "-" + strconv.Itoa(occurrence)
	}
	return id
}

type geminiTurn struct {
	signature   string
	index       *int
	occurrences map[string]int
}

func newGeminiTurn(parts []geminiPart) *geminiTurn {
	t := &geminiTurn{occurrences: map[string]int{}}
	for _, p := range parts {
		if p.ThoughtSignature != "" {
			t.signature = p.ThoughtSignature
			break
		}
	}
	return t
}

func geminiParts(in []geminiPart, turn *geminiTurn) []llm.Part {
	var out []llm.Part
	if turn == nil {
		turn = newGeminiTurn(in)
	}
	for _, p := range in {
		switch {
		case p.FunctionCall != nil:
			c := p.FunctionCall
			args := ""
			if len(c.Args) > 0 && string(c.Args) != "null" {
				args = compactString(c.Args)
			}
			id := c.ID
			if id == "" {
				base := geminiCallID(c.Name, c.Args, turn.signature, turn.index, 1)
				turn.occurrences[base]++
				id = geminiCallID(c.Name, c.Args, turn.signature, turn.index, turn.occurrences[base])
			}
			out = append(out, callPart(id, c.Name, args))
		case p.FunctionResponse != nil:
			r := p.FunctionResponse
			var parts []llm.Part
			if len(r.Response) > 0 && string(r.Response) != "null" {
				parts = appendText(parts, llm.PartText, compactString(r.Response))
			}
			out = append(out, resultPart(r.ID, parts, false))
		case p.InlineData != nil:
			m := inlineMedia(geminiMediaType(p.InlineData.MIME), p.InlineData.Data)
			m.MIME = p.InlineData.MIME
			out = append(out, mediaPart(m))
		case p.FileData != nil:
			m := fileMedia(geminiMediaType(p.FileData.MIME), p.FileData.URI)
			m.MIME = p.FileData.MIME
			out = append(out, mediaPart(m))
		case p.Thought:
			out = appendText(out, llm.PartReasoning, p.Text)
		default:
			out = appendText(out, llm.PartText, p.Text)
		}
	}
	return out
}

// indexGeminiRequestCalls applies contents positions to decoded messages from start onward. A skim
// keeps an entry for every element, including elided ones, so the absolute position after leading
// system messages is the original array position on cache hits too. Full decoding supplies contents
// directly; expansion reparses only the decoded suffix it may have changed. Signature-less turns
// are told apart by their position in contents, so a client that removes earlier turns changes
// those turns' IDs. Reapplying the pass at the same positions assigns the same generated IDs.
func indexGeminiRequestCalls(messages []llm.Message, contents []*geminiContent, start int) {
	contentsOffset := 0
	for contentsOffset < len(messages) && messages[contentsOffset].Role == llm.RoleSystem {
		contentsOffset++
	}
	for i := max(start, 0); i < len(messages); i++ {
		contentsIndex := i - contentsOffset
		if contentsIndex < 0 {
			continue
		}
		if messages[i].Elided {
			continue
		}
		var content geminiContent
		switch {
		case contentsIndex < len(contents) && contents[contentsIndex] != nil:
			content = *contents[contentsIndex]
		case len(messages[i].Raw) > 0:
			if err := unmarshal(messages[i].Raw, &content); err != nil {
				continue
			}
		default:
			continue
		}
		index := contentsIndex
		indexed := geminiParts(content.Parts, &geminiTurn{
			signature: newGeminiTurn(content.Parts).signature, index: &index, occurrences: map[string]int{},
		})
		actualCall, sourceCall := 0, 0
		for _, want := range indexed {
			if want.Kind != llm.PartToolCall {
				continue
			}
			for actualCall < len(messages[i].Parts) && messages[i].Parts[actualCall].Kind != llm.PartToolCall {
				actualCall++
			}
			if actualCall == len(messages[i].Parts) {
				break
			}
			for sourceCall < len(content.Parts) && content.Parts[sourceCall].FunctionCall == nil {
				sourceCall++
			}
			if sourceCall == len(content.Parts) {
				break
			}
			if content.Parts[sourceCall].FunctionCall.ID == "" {
				call := *messages[i].Parts[actualCall].Call
				call.ID = want.Call.ID
				messages[i].Parts[actualCall].Call = &call
			}
			actualCall, sourceCall = actualCall+1, sourceCall+1
		}
	}
}

func geminiUnknownParts(parts []geminiPart) []string {
	var types []string
	for _, p := range parts {
		for _, name := range p.Unknown {
			types = append(types, "parts."+name)
		}
	}
	return types
}

func appendGeminiPartTypes(unknown, types []string) []string {
	seen := make(map[string]bool, len(unknown)+len(types))
	for _, name := range unknown {
		seen[name] = true
	}
	for _, name := range types {
		if !seen[name] {
			unknown = append(unknown, name)
			seen[name] = true
		}
	}
	return unknown
}

func splitGeminiPartTypes(types []string) []string {
	var out []string
	for _, typ := range types {
		out = append(out, strings.Split(typ, "\x00")...)
	}
	return out
}

// geminiResultNames returns the response names in the same order geminiParts emits results.
func geminiResultNames(in []geminiPart) []string {
	var names []string
	for _, p := range in {
		if p.FunctionCall == nil && p.FunctionResponse != nil {
			names = append(names, p.FunctionResponse.Name)
		}
	}
	return names
}

// bindGeminiResults implements Gemini's name-and-order pairing for responses without IDs. Only
// the immediately preceding decoded assistant turn is eligible. The containing parts slice and
// result value are copied before a CallID is filled. When no matching call is available,
// gemini:<name> is the stable fallback.
func bindGeminiResults(messages []llm.Message, knownNames [][]string) {
	for i := range messages {
		m := &messages[i]
		unresolved := false
		for _, p := range m.Parts {
			if p.Kind == llm.PartToolResult && p.Result.CallID == "" {
				unresolved = true
				break
			}
		}
		if !unresolved {
			continue
		}
		names := []string(nil)
		if i < len(knownNames) {
			names = knownNames[i]
		}
		if len(names) == 0 && len(m.Raw) > 0 {
			var content geminiContent
			if err := unmarshal(m.Raw, &content); err == nil {
				names = geminiResultNames(content.Parts)
			}
		}
		calls := []llm.ToolCall(nil)
		if i > 0 && messages[i-1].Role == llm.RoleAssistant && !messages[i-1].Elided {
			calls = llm.ToolCalls(messages[i-1].Parts)
		}
		used := make([]bool, len(calls))
		for _, p := range m.Parts {
			if p.Kind != llm.PartToolResult || p.Result.CallID == "" {
				continue
			}
			for j := range calls {
				if !used[j] && calls[j].ID == p.Result.CallID {
					used[j] = true
					break
				}
			}
		}
		parts := append([]llm.Part(nil), m.Parts...)
		resultIndex := 0
		for j := range parts {
			p := &parts[j]
			if p.Kind != llm.PartToolResult {
				continue
			}
			name := ""
			if resultIndex < len(names) {
				name = names[resultIndex]
			}
			resultIndex++
			if p.Result.CallID != "" {
				continue
			}
			id := "gemini:" + name
			for k := range calls {
				if !used[k] && calls[k].Name == name {
					id, used[k] = calls[k].ID, true
					break
				}
			}
			result := *p.Result
			result.CallID = id
			p.Result = &result
		}
		m.Parts = parts
	}
}

func geminiMediaType(mime string) string {
	switch {
	case strings.HasPrefix(mime, "image/"):
		return "image"
	case strings.HasPrefix(mime, "audio/"):
		return "audio"
	case mime == "application/pdf", strings.HasPrefix(mime, "text/"):
		return "document"
	}
	return "file"
}

func geminiTools(in []geminiTool) []llm.Tool {
	var out []llm.Tool
	for _, group := range in {
		declarations := group.Declarations
		if len(declarations) == 0 {
			declarations = group.DeclarationsProto
		}
		for _, d := range declarations {
			params := d.Parameters
			if len(d.ParametersJSONSchema) > 0 {
				params = d.ParametersJSONSchema
			} else if len(d.ParametersJSONSchemaProto) > 0 {
				params = d.ParametersJSONSchemaProto
			}
			out = append(out, llm.Tool{Name: d.Name, Description: d.Description, Parameters: params, Kind: "function"})
		}
	}
	return out
}

// decodeGeminiTools decodes a tools value alone, as decodeGeminiRequest decodes it.
func decodeGeminiTools(raw []byte) (any, error) {
	var tools []geminiTool
	if err := unmarshal(raw, &tools); err != nil {
		return nil, err
	}
	return geminiTools(tools), nil
}

type geminiSystemValue struct {
	parts   []llm.Part
	unknown []string
}

// decodeGeminiSystem decodes a systemInstruction value alone, as decodeGeminiRequest decodes it.
func decodeGeminiSystem(raw []byte) (any, error) {
	var content geminiContent
	if err := unmarshal(raw, &content); err != nil {
		return nil, err
	}
	return geminiSystemValue{
		parts:   geminiParts(content.Parts, newGeminiTurn(content.Parts)),
		unknown: geminiUnknownParts(content.Parts),
	}, nil
}

func (gemini) decode(raw []byte, msgs []llm.Message) ([]llm.Message, bool, string, error) {
	var c geminiContent
	if err := unmarshal(raw, &c); err != nil {
		return nil, false, "", err
	}
	unknown := geminiUnknownParts(c.Parts)
	if len(unknown) > 0 {
		// The skim interface carries one unknown type per element. NUL cannot occur in a JSON
		// member name, so it safely carries every unsupported part member to the request decoder.
		return append(msgs, c.message()), false, strings.Join(unknown, "\x00"), nil
	}
	return append(msgs, c.message()), true, "", nil
}

// Gemini history elements are fully decoded rather than measured, so uncommon part unions stay
// exact. The skim memo marks them gaveUp and reparses them on every hit; element-local ID
// derivation makes those reparses produce the same IDs while old history can still be elided.
func (gemini) measure(*skimmer, []byte) bool { return false }

type geminiUsage struct {
	Prompt             int64 `json:"promptTokenCount"`
	PromptProto        int64 `json:"prompt_token_count"`
	Candidates         int64 `json:"candidatesTokenCount"`
	CandidatesProto    int64 `json:"candidates_token_count"`
	Cached             int64 `json:"cachedContentTokenCount"`
	CachedProto        int64 `json:"cached_content_token_count"`
	Thoughts           int64 `json:"thoughtsTokenCount"`
	ThoughtsProto      int64 `json:"thoughts_token_count"`
	ToolUsePrompt      int64 `json:"toolUsePromptTokenCount"`
	ToolUsePromptProto int64 `json:"tool_use_prompt_token_count"`
	Total              int64 `json:"totalTokenCount"`
	TotalProto         int64 `json:"total_token_count"`
}

func (u geminiUsage) usage() llm.Usage {
	// Gemini counts cached tokens inside promptTokenCount. Thoughts are generated output, and
	// tool-use prompts are input that promptTokenCount does not hold. The event mapper separates
	// cached input from InputTokens; totalTokenCount is validation, not another count.
	prompt := firstNonzero(u.Prompt, u.PromptProto)
	candidates := firstNonzero(u.Candidates, u.CandidatesProto)
	cached := firstNonzero(u.Cached, u.CachedProto)
	thoughts := firstNonzero(u.Thoughts, u.ThoughtsProto)
	toolUse := firstNonzero(u.ToolUsePrompt, u.ToolUsePromptProto)
	return llm.Usage{InputTokens: prompt + toolUse, OutputTokens: candidates + thoughts, CacheRead: cached}
}

func firstNonzero(a, b int64) int64 {
	if a != 0 {
		return a
	}
	return b
}

type geminiError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Status  string `json:"status"`
}

func (e *geminiError) err() error {
	typ := e.Status
	if typ == "" && e.Code != 0 {
		typ = strconv.Itoa(e.Code)
	}
	if typ == "" {
		return fmt.Errorf("provider error: %s", e.Message)
	}
	return fmt.Errorf("provider error: %s: %s", typ, e.Message)
}

type geminiResponse struct {
	Candidates []struct {
		Content           geminiContent `json:"content"`
		FinishReason      string        `json:"finishReason"`
		FinishReasonProto string        `json:"finish_reason"`
	} `json:"candidates"`
	Usage             *geminiUsage `json:"usageMetadata"`
	UsageProto        *geminiUsage `json:"usage_metadata"`
	ModelVersion      string       `json:"modelVersion"`
	ModelVersionProto string       `json:"model_version"`
	ResponseID        string       `json:"responseId"`
	ResponseIDProto   string       `json:"response_id"`
	PromptFeedback    *struct {
		BlockReason      string `json:"blockReason"`
		BlockReasonProto string `json:"block_reason"`
	} `json:"promptFeedback"`
	PromptFeedbackProto *struct {
		BlockReason      string `json:"blockReason"`
		BlockReasonProto string `json:"block_reason"`
	} `json:"prompt_feedback"`
	Error *geminiError `json:"error"`
}

func (g gemini) DecodeResponse(body []byte) (*llm.Response, error) {
	return g.decodeResponse(body, nil)
}

func (gemini) decodeResponse(body []byte, turnIndex *int) (*llm.Response, error) {
	var (
		resp *llm.Response
		err  error
	)
	switch {
	case isSSE(body):
		resp, err = decodeGeminiStream(body, turnIndex)
	case len(bytes.TrimSpace(body)) > 0 && bytes.TrimSpace(body)[0] == '[':
		resp, err = decodeGeminiArray(body, turnIndex)
	default:
		resp, err = decodeGeminiResponse(body, turnIndex)
	}
	if err != nil {
		return nil, fmt.Errorf("codec: gemini response: %w", err)
	}
	return resp, nil
}

func decodeGeminiResponse(body []byte, turnIndex *int) (*llm.Response, error) {
	var r geminiResponse
	if err := unmarshal(body, &r); err != nil {
		return nil, err
	}
	if r.Error != nil {
		return nil, r.Error.err()
	}
	resp := &llm.Response{}
	turn := newGeminiResponseTurn([]geminiResponse{r})
	turn.index = turnIndex
	applyGeminiResponse(resp, &r, turn)
	return resp, nil
}

func newGeminiResponseTurn(chunks []geminiResponse) *geminiTurn {
	turn := &geminiTurn{occurrences: map[string]int{}}
	for _, chunk := range chunks {
		for _, candidate := range chunk.Candidates {
			for _, part := range candidate.Content.Parts {
				if part.ThoughtSignature != "" {
					turn.signature = part.ThoughtSignature
					return turn
				}
			}
		}
	}
	return turn
}

func applyGeminiResponse(resp *llm.Response, r *geminiResponse, turn *geminiTurn) {
	responseID := r.ResponseID
	if responseID == "" {
		responseID = r.ResponseIDProto
	}
	if responseID != "" {
		resp.ID = responseID
	}
	model := r.ModelVersion
	if model == "" {
		model = r.ModelVersionProto
	}
	if model != "" {
		resp.Model = model
	}
	usage := r.Usage
	if usage == nil {
		usage = r.UsageProto
	}
	if usage != nil {
		resp.Usage = usage.usage()
	}
	if len(r.Candidates) == 0 {
		feedback := r.PromptFeedback
		if feedback == nil {
			feedback = r.PromptFeedbackProto
		}
		if feedback != nil {
			resp.StopReason = feedback.BlockReason
			if resp.StopReason == "" {
				resp.StopReason = feedback.BlockReasonProto
			}
		}
		return
	}
	c := &r.Candidates[0]
	if turn.signature == "" {
		turn.signature = newGeminiTurn(c.Content.Parts).signature
	}
	resp.Parts = appendGeminiDeltas(resp.Parts, geminiParts(c.Content.Parts, turn))
	finish := c.FinishReason
	if finish == "" {
		finish = c.FinishReasonProto
	}
	if finish != "" {
		resp.StopReason = finish
	}
}

func appendGeminiDeltas(dst, src []llm.Part) []llm.Part {
	for _, p := range src {
		if len(dst) > 0 && (p.Kind == llm.PartText || p.Kind == llm.PartReasoning) && dst[len(dst)-1].Kind == p.Kind {
			dst[len(dst)-1].Text += p.Text
			continue
		}
		dst = append(dst, p)
	}
	return dst
}

func decodeGeminiStream(body []byte, turnIndex *int) (*llm.Response, error) {
	turn := &geminiTurn{index: turnIndex, occurrences: map[string]int{}}
	// The signature can precede calls in another event. Scan once before assembly so streamed
	// and buffered representations of the same turn derive the same IDs.
	for s := newSSEScanner(body); s.next() && turn.signature == ""; {
		var chunk geminiResponse
		if unmarshal(s.data, &chunk) == nil {
			turn.signature = newGeminiResponseTurn([]geminiResponse{chunk}).signature
		}
	}
	resp := &llm.Response{}
	var unread unreadEvents
	for s := newSSEScanner(body); s.next(); {
		var chunk geminiResponse
		if err := unmarshal(s.data, &chunk); err != nil {
			unread.skip(fmt.Errorf("event %q: %w", s.name, err))
			continue
		}
		if chunk.Error != nil {
			if len(resp.Parts) == 0 {
				return nil, chunk.Error.err()
			}
			unread.skip(chunk.Error.err())
			break
		}
		applyGeminiResponse(resp, &chunk, turn)
	}
	return unread.record(resp), nil
}

func decodeGeminiArray(body []byte, turnIndex *int) (*llm.Response, error) {
	var chunks []geminiResponse
	if err := unmarshal(body, &chunks); err != nil {
		return nil, err
	}
	resp := &llm.Response{}
	turn := newGeminiResponseTurn(chunks)
	turn.index = turnIndex
	var unread unreadEvents
	for i := range chunks {
		if chunks[i].Error != nil {
			if len(resp.Parts) == 0 {
				return nil, chunks[i].Error.err()
			}
			unread.skip(chunks[i].Error.err())
			break
		}
		applyGeminiResponse(resp, &chunks[i], turn)
	}
	return unread.record(resp), nil
}

func googleStatus(status int) string {
	switch status {
	case http.StatusBadRequest:
		return "INVALID_ARGUMENT"
	case http.StatusUnauthorized:
		return "UNAUTHENTICATED"
	case http.StatusForbidden:
		return "PERMISSION_DENIED"
	case http.StatusNotFound:
		return "NOT_FOUND"
	case http.StatusConflict:
		return "ALREADY_EXISTS"
	case http.StatusTooManyRequests:
		return "RESOURCE_EXHAUSTED"
	case http.StatusNotImplemented:
		return "UNIMPLEMENTED"
	case http.StatusServiceUnavailable:
		return "UNAVAILABLE"
	case http.StatusGatewayTimeout:
		return "DEADLINE_EXCEEDED"
	}
	if status >= 500 {
		return "INTERNAL"
	}
	return "UNKNOWN"
}
