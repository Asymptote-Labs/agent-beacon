// Package codec decodes provider wire formats into the canonical llm form. Adapters that see raw
// bytes (Envoy ext_proc, the native callout API) leave decoding to the pipeline, which uses this
// package; adapters whose gateway already normalized the call use it for the format the gateway
// normalized to.
package codec

import (
	"bytes"
	"fmt"
	"net/url"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/asymptote-labs/agent-beacon/gateway/llm"
)

// Codec decodes one protocol.
type Codec interface {
	Protocol() llm.Protocol
	// DecodeRequest decodes a request body.
	DecodeRequest(body []byte) (*llm.Request, error)
	// DecodeResponse decodes a reply body: a JSON response, or a complete SSE stream (told apart
	// by content), assembled into one response.
	DecodeResponse(body []byte) (*llm.Response, error)
	// ErrorBody renders an error reply in the protocol's own error shape, for an adapter that
	// answers the client in the provider's place.
	ErrorBody(status int, message string) []byte
}

var codecs = map[llm.Protocol]Codec{
	llm.AnthropicMessages:     anthropic{},
	llm.GeminiGenerateContent: gemini{},
	llm.OpenAIChat:            openAIChat{},
	llm.OpenAIResponses:       openAIResponses{},
}

// For returns the codec for a protocol.
func For(p llm.Protocol) (Codec, bool) {
	c, ok := codecs[p]
	return c, ok
}

// Detect names the protocol of a model request from its URL path: any path that ends in a model
// call's endpoint (/messages, /chat/completions, /responses, or Gemini's model method suffix),
// whatever prefix a gateway, provider or proxy mounts it under
// ("/anthropic/v1/messages?beta=true", Azure AI Foundry's
// "/models/chat/completions", Vertex AI's ".../endpoints/openapi/chat/completions"), except the
// routes of other resources that end the same way (notDecoded). The query is ignored. Token
// counting, batches, model listing, embeddings, and Responses' retrieval, input items, cancel and
// compaction endpoints do not end in an endpoint and are "".
//
// The path is read as a server routes it: percent-escapes decoded, dot segments resolved,
// repeated slashes merged and letter case ignored. Matched raw, "/v1/messag%65s", "/v1/messages/."
// or "/V1/MESSAGES" were no model call, so neither phase was recorded, while an upstream that
// normalizes its paths, or routes them case-insensitively, served them as one.
func Detect(rawPath string) llm.Protocol {
	p := normalizedPath(rawPath)
	if geminiEndpoint(p) {
		return llm.GeminiGenerateContent
	}
	for _, e := range endpoints {
		if parent, ok := cutSuffixFold(p, e.suffix); ok && !notDecoded(parent) {
			return e.protocol
		}
	}
	return ""
}

// PathModel returns the model named by a Gemini GenerateContent path. The model is the segment
// after models (or tunedModels) and before the method suffix; other paths name none.
func PathModel(rawPath string) string {
	p := normalizedPath(rawPath)
	if !geminiEndpoint(p) {
		return ""
	}
	segments := strings.Split(strings.Trim(p, "/"), "/")
	if len(segments) < 2 {
		return ""
	}
	model, _, _ := strings.Cut(segments[len(segments)-1], ":")
	parent := segments[len(segments)-2]
	if !equalFoldASCII(parent, "models") && !equalFoldASCII(parent, "tunedModels") {
		return ""
	}
	return model
}

// PathStream reports that a Gemini GenerateContent path names its streaming method.
func PathStream(rawPath string) bool {
	p := normalizedPath(rawPath)
	if !geminiEndpoint(p) {
		return false
	}
	last := p[strings.LastIndexByte(p, '/')+1:]
	_, method, _ := strings.Cut(last, ":")
	return equalFoldASCII(method, "streamGenerateContent")
}

// normalizedPath reads a request path as Detect reads it: without its query, with percent
// escapes decoded, dot segments resolved, repeated slashes merged and a trailing slash removed.
func normalizedPath(rawPath string) string {
	p, _, _ := strings.Cut(rawPath, "?")
	if unescaped, err := url.PathUnescape(p); err == nil {
		p = unescaped
	}
	if p != "" {
		if p[0] != '/' {
			p = "/" + p
		}
		// A path that is already clean comes back as it is, without a copy.
		p = path.Clean(p)
	}
	return strings.TrimSuffix(p, "/")
}

// geminiEndpoint reports that the last segment names one of Gemini's two model calls. Requiring
// the models parent keeps similarly named methods on other Google resources out.
func geminiEndpoint(p string) bool {
	last := p[strings.LastIndexByte(p, '/')+1:]
	model, method, ok := strings.Cut(last, ":")
	if !ok || model == "" || !equalFoldASCII(method, "generateContent") && !equalFoldASCII(method, "streamGenerateContent") {
		return false
	}
	parent := strings.TrimSuffix(p[:len(p)-len(last)], "/")
	parent = parent[strings.LastIndexByte(parent, '/')+1:]
	return equalFoldASCII(parent, "models") || equalFoldASCII(parent, "tunedModels")
}

// cutSuffixFold is strings.CutSuffix under Unicode simple case folding, as strings.EqualFold
// compares: suffix is ASCII, and s may end in any rune that folds to its letters ("ſ" to "s",
// Kelvin's "K" to "k"), since a router that folds case by Unicode rules serves those too. Reading
// one more path as a model call costs a decode; reading one fewer drops a call from the record.
// It compares in place and allocates nothing.
func cutSuffixFold(s, suffix string) (string, bool) {
	for i := len(suffix) - 1; i >= 0; i-- {
		r, n := utf8.DecodeLastRuneInString(s)
		if n == 0 || !foldsTo(r, suffix[i]) {
			return "", false
		}
		s = s[:len(s)-n]
	}
	return s, true
}

// foldsTo reports whether r is the ASCII byte b under Unicode simple case folding.
func foldsTo(r rune, b byte) bool {
	if r < utf8.RuneSelf {
		return lowerASCII(byte(r)) == lowerASCII(b)
	}
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		if f < utf8.RuneSelf && lowerASCII(byte(f)) == lowerASCII(b) {
			return true
		}
	}
	return false
}

func lowerASCII(b byte) byte {
	if 'A' <= b && b <= 'Z' {
		return b + 'a' - 'A'
	}
	return b
}

// equalFoldASCII reports whether s and t are equal ignoring ASCII letter case only. Exempting a
// route from decoding (notDecoded) takes the narrower match, so that a lookalike rune such as "ſ"
// in "threadſ" never exempts a model call.
func equalFoldASCII(s, t string) bool {
	if len(s) != len(t) {
		return false
	}
	for i := range len(s) {
		if lowerASCII(s[i]) != lowerASCII(t[i]) {
			return false
		}
	}
	return true
}

var endpoints = []struct {
	suffix   string
	protocol llm.Protocol
}{
	{"/messages", llm.AnthropicMessages},
	{"/chat/completions", llm.OpenAIChat},
	{"/responses", llm.OpenAIResponses},
}

// notDecoded reports that an endpoint under parent belongs to another resource: OpenAI Assistants'
// thread messages and runs ("/v1/threads/<id>/messages", also under Azure's "/openai/threads/"),
// and a stored chat completion's messages ("/v1/chat/completions/<id>/messages"), in any letter case.
func notDecoded(parent string) bool {
	var prev string
	for rest := strings.Trim(parent, "/"); ; {
		s, after, more := strings.Cut(rest, "/")
		switch {
		case equalFoldASCII(s, "threads"):
			return true
		case more && equalFoldASCII(s, "completions") && equalFoldASCII(prev, "chat"):
			return true
		case !more:
			return false
		}
		prev, rest = s, after
	}
}

// DecodeRequest decodes a request body of protocol p.
func DecodeRequest(p llm.Protocol, body []byte) (*llm.Request, error) {
	c, ok := For(p)
	if !ok {
		return nil, fmt.Errorf("codec: unknown protocol %q", p)
	}
	body, _ = trimBOM(body)
	return c.DecodeRequest(body)
}

// DecodeResponse decodes a response body (JSON or SSE) of protocol p.
func DecodeResponse(p llm.Protocol, body []byte) (*llm.Response, error) {
	c, ok := For(p)
	if !ok {
		return nil, fmt.Errorf("codec: unknown protocol %q", p)
	}
	body, _ = trimBOM(body)
	return c.DecodeResponse(body)
}

// DecodeResponseWithRequest decodes a response with the request it answers when the adapter kept
// one. Gemini uses the request's last content as the immediate predecessor of a signature-less
// reply, so the reply gets the same ID when it is resent as history. Dropping a history prefix
// preserves IDs except for a turn whose immediate predecessor was removed or replaced. When the
// adapter has no parseable request body, a signature-less reply remains unindexed. Signed turns
// are context-independent and keep the same ID with or without a request body. The fallback
// otherwise behaves exactly as DecodeResponse, which remains useful to callers that see replies
// alone.
func DecodeResponseWithRequest(p llm.Protocol, body, requestBody []byte) (*llm.Response, error) {
	if p != llm.GeminiGenerateContent {
		return DecodeResponse(p, body)
	}
	body, _ = trimBOM(body)
	requestBody, _ = trimBOM(requestBody)
	_, last, ok := geminiContentsInfo(requestBody)
	if !ok {
		return gemini{}.DecodeResponse(body)
	}
	var predecessor *geminiContent
	if len(last) > 0 {
		predecessor = new(geminiContent)
		if err := unmarshal(last, predecessor); err != nil {
			return gemini{}.DecodeResponse(body)
		}
	}
	context := newGeminiTurnContext(predecessor)
	return gemini{}.decodeResponse(body, &context)
}

// trimBOM drops a leading UTF-8 byte order mark. Servers and SDKs that read a body as UTF-8 text
// drop it too, so a body led by one was a model call to them and, refused by the JSON decoder
// here, a body that did not decode.
func trimBOM(body []byte) ([]byte, bool) {
	rest, ok := bytes.CutPrefix(body, []byte("\xef\xbb\xbf"))
	return rest, ok
}
