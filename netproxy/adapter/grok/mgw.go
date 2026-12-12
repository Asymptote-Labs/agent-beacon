package grok

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/asymptote-labs/agent-beacon/netproxy/adapter"
	"github.com/asymptote-labs/agent-beacon/netproxy/policy"
	"github.com/asymptote-labs/agent-beacon/netproxy/proxy"
)

// Live grok.com chat uses a WebSocket at /ws/mgw/ (OpenAI-realtime-shaped events with x_grok
// extensions). The older POST /rest/app-chat/conversations/{new,id/responses} path is still
// handled by chatFlow for fixtures and any traffic that still uses it.
const mgwPath = "/ws/mgw/"

// mgwFlow reads prompts and replies from one /ws/mgw/ connection.
type mgwFlow struct {
	a   *Adapter
	x   *proxy.Exchange
	src adapter.Source

	conv  string // conversation / session id
	model string // last session model (e.g. "fast")

	pending []*mgwTurn          // response.create waiting for response.created
	byID    map[string]*mgwTurn // response.id → turn
}

type mgwTurn struct {
	prompt     adapter.Prompt
	promptSent bool
	answerID   string
	text       strings.Builder
	thinking   strings.Builder
	completed  bool
	reported   bool
}

func (a *Adapter) openMGW(x *proxy.Exchange) proxy.Flow {
	return &mgwFlow{
		a: a, x: x, src: Source(x.Host, x.Peer),
		byID: map[string]*mgwTurn{},
	}
}

func (f *mgwFlow) RequestBody([]byte)      {}
func (f *mgwFlow) Response(*http.Response) {}
func (f *mgwFlow) ResponseBody([]byte)     {}
func (f *mgwFlow) Close(error)             {}

func (f *mgwFlow) Message(m proxy.WSMessage) {
	if !m.Text || len(m.Data) == 0 {
		return
	}
	var root map[string]any
	if json.Unmarshal(m.Data, &root) != nil || root == nil {
		return
	}
	if sid := str(root["session_id"]); sid != "" {
		f.conv = sid
	}
	ev, _ := root["event"].(map[string]any)
	if ev == nil {
		// Some frames put type on the root (rare); accept that shape too.
		if str(root["type"]) != "" {
			ev = root
		} else {
			return
		}
	}
	switch str(ev["type"]) {
	case "session.create", "session.created":
		f.readSession(ev)
	case "response.create":
		if m.FromClient {
			f.onResponseCreate(ev)
		}
	case "response.created":
		if !m.FromClient {
			f.onResponseCreated(ev)
		}
	case "response.output_text.delta":
		if !m.FromClient {
			f.onTextDelta(ev)
		}
	case "response.chunk":
		if !m.FromClient {
			f.onChunk(ev)
		}
	case "response.output_text.done":
		if !m.FromClient {
			f.onTextDone(ev)
		}
	case "response.done", "response.persisted":
		if !m.FromClient {
			f.onResponseDone(ev)
		}
	case "conversation.item.added":
		if !m.FromClient {
			f.onItemAdded(ev)
		}
	}
}

func (f *mgwFlow) readSession(ev map[string]any) {
	session, _ := ev["session"].(map[string]any)
	if session == nil {
		return
	}
	if m := str(session["model"]); m != "" {
		f.model = m
	}
	if xg, _ := session["x_grok"].(map[string]any); xg != nil {
		if id := str(xg["conversation_id"]); id != "" {
			f.conv = id
		}
	}
}

func (f *mgwFlow) onResponseCreate(ev map[string]any) {
	item, _ := ev["item"].(map[string]any)
	if item == nil || str(item["role"]) != "user" {
		return
	}
	xg, _ := item["x_grok"].(map[string]any)
	text := inputChunksText(xg)
	if text == "" {
		// Some sends put plain content blocks instead of input_chunks.
		text = contentBlocksText(item["content"])
	}
	if text == "" {
		// A user response.create with no readable prompt means the vendor shape changed.
		f.a.sink.Unrecorded(f.src, adapter.WhyUnreadable)
		return
	}
	clientID := ""
	if xg != nil {
		clientID = str(xg["client_message_id"])
	}
	if clientID == "" {
		clientID = str(ev["event_id"])
	}
	if clientID == "" {
		clientID = "grok-turn-" + strconv.FormatUint(f.x.ID, 10) + "-" + strconv.Itoa(len(f.pending)+len(f.byID))
	}
	turn := &mgwTurn{
		prompt: adapter.Prompt{
			Conversation: f.conv,
			ID:           clientID,
			Text:         text,
			Model:        f.model,
			Time:         f.a.now(),
		},
	}
	if turn.prompt.Conversation == "" {
		turn.prompt.Conversation = "grok-unknown-" + strconv.FormatUint(f.x.ID, 10)
	}
	d := f.a.policy.Decide(f.x.Request.Context(), policy.Request{Source: f.src, Prompt: turn.prompt})
	if d.Deny {
		return
	}
	f.pending = append(f.pending, turn)
	f.sendPrompt(turn)
}

func (f *mgwFlow) onResponseCreated(ev map[string]any) {
	resp, _ := ev["response"].(map[string]any)
	if resp == nil {
		return
	}
	id := str(resp["id"])
	if id == "" || len(f.pending) == 0 {
		return
	}
	turn := f.pending[0]
	f.pending = f.pending[1:]
	turn.answerID = id
	if xg, _ := resp["x_grok"].(map[string]any); xg != nil {
		if m := str(xg["model"]); m != "" {
			turn.prompt.Model = m
		}
	}
	f.byID[id] = turn
}

func (f *mgwFlow) onTextDelta(ev map[string]any) {
	id := str(ev["response_id"])
	turn := f.byID[id]
	if turn == nil || turn.reported {
		return
	}
	delta := str(ev["delta"])
	if delta == "" {
		return
	}
	xg, _ := ev["x_grok"].(map[string]any)
	thinking, _ := xg["is_thinking"].(bool)
	tag := ""
	if xg != nil {
		tag = str(xg["message_tag"])
	}
	f.appendDelta(turn, delta, thinking, tag)
}

// onChunk reads live grok.com's response.chunk frames (protobuf-JSON output chunks).
// Older fixtures used response.output_text.delta; production streams response.chunk instead.
func (f *mgwFlow) onChunk(ev map[string]any) {
	id := str(ev["response_id"])
	turn := f.byID[id]
	if turn == nil || turn.reported {
		return
	}
	text, thinking := chunkText(ev["chunk"])
	if text == "" {
		return
	}
	if thinking {
		turn.thinking.WriteString(text)
		return
	}
	turn.text.WriteString(text)
}

// onTextDone takes the final assembled text when deltas/chunks were skipped or empty.
func (f *mgwFlow) onTextDone(ev map[string]any) {
	id := str(ev["response_id"])
	turn := f.byID[id]
	if turn == nil || turn.reported {
		return
	}
	text := str(ev["text"])
	if text == "" {
		return
	}
	xg, _ := ev["x_grok"].(map[string]any)
	thinking, _ := xg["is_thinking"].(bool)
	tag := ""
	if xg != nil {
		tag = str(xg["message_tag"])
	}
	if thinking || tag == "thinking" || tag == "summary" || tag == "header" {
		if turn.thinking.Len() == 0 {
			turn.thinking.WriteString(text)
		}
		return
	}
	if turn.text.Len() == 0 {
		turn.text.WriteString(text)
	}
}

func (f *mgwFlow) appendDelta(turn *mgwTurn, delta string, thinking bool, tag string) {
	switch {
	case thinking || tag == "thinking" || tag == "summary" || tag == "header":
		turn.thinking.WriteString(delta)
	case tag == "tool_usage_card" || tag == "tool_partial_output":
		// not answer text
	default:
		turn.text.WriteString(delta)
	}
}

// chunkText pulls assistant prose (and whether it is thinking) from a decoded output chunk.
// Accepts both protobuf-JSON oneof shapes ({"text":{"text":"...","channel":N}}) and the
// client's {content:{case:"text",value:{text,channel}}} form after decode.
func chunkText(v any) (text string, thinking bool) {
	chunk, _ := v.(map[string]any)
	if chunk == nil {
		return "", false
	}
	if content, _ := chunk["content"].(map[string]any); content != nil {
		switch str(content["case"]) {
		case "text":
			val, _ := content["value"].(map[string]any)
			return chunkTextValue(val)
		case "toolUsageCard", "toolResult", "clientToolCall", "followUpSuggestions", "mediaGen":
			return "", false
		}
	}
	if textObj, _ := chunk["text"].(map[string]any); textObj != nil {
		return chunkTextValue(textObj)
	}
	return "", false
}

func chunkTextValue(val map[string]any) (string, bool) {
	if val == nil {
		return "", false
	}
	text := str(val["text"])
	if text == "" {
		return "", false
	}
	thinking := false
	if c, ok := val["channel"].(string); ok {
		u := strings.ToUpper(c)
		thinking = strings.Contains(u, "THINKING") || strings.Contains(u, "NOTETAKER") ||
			u == "SUMMARY" || u == "HEADER"
	}
	return text, thinking
}

func (f *mgwFlow) onResponseDone(ev map[string]any) {
	resp, _ := ev["response"].(map[string]any)
	id := ""
	if resp != nil {
		id = str(resp["id"])
	}
	if id == "" {
		id = str(ev["response_id"])
	}
	turn := f.byID[id]
	if turn == nil {
		return
	}
	turn.completed = true
	if resp != nil {
		if m := str(resp["model"]); m != "" {
			turn.prompt.Model = m
		}
		if xg, _ := resp["x_grok"].(map[string]any); xg != nil {
			if m := str(xg["model"]); m != "" {
				turn.prompt.Model = m
			}
		}
	}
	f.report(turn)
}

func (f *mgwFlow) onItemAdded(ev map[string]any) {
	item, _ := ev["item"].(map[string]any)
	if item == nil || str(item["role"]) != "assistant" {
		return
	}
	id := str(item["id"])
	turn := f.byID[id]
	if turn == nil || turn.reported {
		return
	}
	if msg := contentBlocksText(item["content"]); msg != "" && turn.text.Len() == 0 {
		turn.text.WriteString(msg)
	}
	// Prefer waiting for response.done; if the item is already completed and we have text, finish.
	if str(item["status"]) == "completed" && turn.text.Len() > 0 {
		turn.completed = true
		f.report(turn)
	}
}

func (f *mgwFlow) sendPrompt(turn *mgwTurn) {
	if turn.promptSent {
		return
	}
	turn.promptSent = true
	f.a.sink.Prompt(f.src, turn.prompt)
}

func (f *mgwFlow) report(turn *mgwTurn) {
	if turn.reported || !turn.completed {
		return
	}
	text := strings.TrimSpace(turn.text.String())
	if text == "" {
		// Bound turn finished with no answer text: stream shape changed or chunks were skipped.
		turn.reported = true
		f.a.sink.Unrecorded(f.src, adapter.WhyUnreadable)
		return
	}
	turn.reported = true
	f.sendPrompt(turn)
	r := adapter.Reply{
		Conversation: turn.prompt.Conversation,
		Prompt:       turn.prompt.ID,
		ID:           turn.answerID,
		Text:         text,
		Model:        turn.prompt.Model,
		Time:         f.a.now(),
	}
	if think := strings.TrimSpace(turn.thinking.String()); think != "" {
		r.Reasoning = []string{think}
	}
	f.a.sink.Reply(f.src, r)
}

func inputChunksText(xg map[string]any) string {
	if xg == nil {
		return ""
	}
	chunks, _ := xg["input_chunks"].([]any)
	var b strings.Builder
	for _, c := range chunks {
		m, _ := c.(map[string]any)
		if m == nil {
			continue
		}
		// {"text":{"text":"..."}} or {"text":"..."}
		switch t := m["text"].(type) {
		case string:
			b.WriteString(t)
		case map[string]any:
			b.WriteString(str(t["text"]))
		}
	}
	return strings.TrimSpace(b.String())
}

func contentBlocksText(v any) string {
	blocks, _ := v.([]any)
	var b strings.Builder
	for _, c := range blocks {
		m, _ := c.(map[string]any)
		if m == nil {
			continue
		}
		switch str(m["type"]) {
		case "input_text", "output_text", "text", "":
			b.WriteString(str(m["text"]))
		}
	}
	return strings.TrimSpace(b.String())
}
