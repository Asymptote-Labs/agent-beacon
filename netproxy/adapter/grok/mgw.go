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
	byID    map[string]*mgwTurn // response.id → turn, until it is reported
	turns   int                 // prompts read, for ids when the client names none
}

type mgwTurn struct {
	prompt     adapter.Prompt
	eventID    string // the client's response.create event_id, which an error names
	promptSent bool
	answerID   string
	text       strings.Builder
	thinking   strings.Builder
	read       int // bytes of text and thinking read, bounded by maxStream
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

// Close ends the connection. A turn whose answer had begun but never finished (a closed tab, a
// dropped connection) is a chat that was not recorded, and is reported as one.
func (f *mgwFlow) Close(error) {
	lost := false
	for id, turn := range f.byID {
		if !turn.reported {
			lost = true
		}
		delete(f.byID, id)
	}
	f.pending = nil
	if lost {
		f.a.sink.Unrecorded(f.src, adapter.WhyUnreadable)
	}
}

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
	case "error", "response.failed", "response.cancelled":
		if !m.FromClient {
			f.onFailed(ev)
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
	f.turns++
	eventID := str(ev["event_id"])
	clientID := ""
	if xg != nil {
		clientID = str(xg["client_message_id"])
	}
	if clientID == "" {
		clientID = eventID
	}
	if clientID == "" {
		clientID = "grok-turn-" + strconv.FormatUint(f.x.ID, 10) + "-" + strconv.Itoa(f.turns)
	}
	turn := &mgwTurn{
		eventID: eventID,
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
	// The chat UI sends one prompt at a time, so a turn still waiting for its response.created
	// when the next prompt is sent was never answered (an error, a refused or cancelled send).
	// Dropping it keeps the next response.created from binding to the wrong prompt.
	f.pending = f.pending[:0]
	d := f.a.policy.Decide(f.x.Request.Context(), policy.Request{Source: f.src, Prompt: turn.prompt})
	if d.Deny {
		// A WebSocket frame is relayed as it arrives, so the prompt has already gone to Grok and
		// the refusal cannot be enforced here. A refused prompt is still one the person sent:
		// record it, and record no reply for it.
		f.a.log.Warn("grok: refused prompt on the live chat socket was not blocked", "exchange", f.x.ID)
		turn.reported = true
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
	xg, _ := resp["x_grok"].(map[string]any)
	i := f.echoedTurn(ev, resp, xg)
	turn := f.pending[i]
	f.pending = append(f.pending[:i], f.pending[i+1:]...)
	if turn.reported {
		return // refused: no reply is recorded for it
	}
	turn.answerID = id
	if m := str(xg["model"]); m != "" {
		turn.prompt.Model = m
	}
	f.byID[id] = turn
}

// echoedTurn is the pending turn a response.created answers: the one whose message or event id
// the server echoes, else the oldest.
func (f *mgwFlow) echoedTurn(ev, resp, xg map[string]any) int {
	meta, _ := resp["metadata"].(map[string]any)
	echoes := []string{
		str(xg["client_message_id"]), str(xg["user_message_id"]),
		str(meta["client_message_id"]), str(ev["client_event_id"]), str(resp["client_event_id"]),
	}
	for i, turn := range f.pending {
		for _, e := range echoes {
			if e != "" && (e == turn.prompt.ID || e == turn.eventID) {
				return i
			}
		}
	}
	return 0
}

// onFailed drops the turn an error or a failed or cancelled response names: a pending send by its
// event id, or an answer by its response id. Nothing is recorded as its reply.
func (f *mgwFlow) onFailed(ev map[string]any) {
	errObj, _ := ev["error"].(map[string]any)
	resp, _ := ev["response"].(map[string]any)
	if eventID := str(errObj["event_id"]); eventID != "" {
		for i, turn := range f.pending {
			if turn.eventID == eventID {
				f.pending = append(f.pending[:i], f.pending[i+1:]...)
				return
			}
		}
	}
	id := str(resp["id"])
	if id == "" {
		id = str(ev["response_id"])
	}
	if turn := f.byID[id]; turn != nil {
		turn.reported = true
		delete(f.byID, id)
	}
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
	text, kind := chunkText(ev["chunk"])
	switch kind {
	case chunkReply:
		f.add(turn, &turn.text, text)
	case chunkReasoning:
		f.add(turn, &turn.thinking, text)
	}
}

// add appends s to one of turn's texts, and sets the turn aside, reporting it unrecorded, once
// what it has read passes maxStream.
func (f *mgwFlow) add(turn *mgwTurn, b *strings.Builder, s string) {
	if turn.reported {
		return
	}
	if turn.read += len(s); turn.read > maxStream {
		turn.reported = true
		delete(f.byID, turn.answerID)
		f.a.log.Debug("grok: answer no longer read", "exchange", f.x.ID, "why", "answer over the limit")
		f.a.sink.Unrecorded(f.src, adapter.WhyUnreadable)
		return
	}
	b.WriteString(s)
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
			f.add(turn, &turn.thinking, text)
		}
		return
	}
	if turn.text.Len() == 0 {
		f.add(turn, &turn.text, text)
	}
}

func (f *mgwFlow) appendDelta(turn *mgwTurn, delta string, thinking bool, tag string) {
	switch {
	case thinking || tag == "thinking" || tag == "summary" || tag == "header":
		f.add(turn, &turn.thinking, delta)
	case tag == "tool_usage_card" || tag == "tool_partial_output":
		// not answer text
	default:
		f.add(turn, &turn.text, delta)
	}
}

// chunkKind is what a response.chunk's text is.
type chunkKind int

const (
	chunkSkip chunkKind = iota
	chunkReply
	chunkReasoning
)

// chunkText pulls the text from a decoded output chunk and says what it is. Accepts both the
// protobuf-JSON oneof shape ({"text":{"text":"...","channel":"..."}}) and the client's
// {content:{case:"text",value:{text,channel}}} form after decode.
func chunkText(v any) (string, chunkKind) {
	chunk, _ := v.(map[string]any)
	if chunk == nil {
		return "", chunkSkip
	}
	if content, _ := chunk["content"].(map[string]any); content != nil {
		switch str(content["case"]) {
		case "text":
			val, _ := content["value"].(map[string]any)
			return chunkTextValue(val)
		case "toolUsageCard", "toolResult", "clientToolCall", "followUpSuggestions", "mediaGen":
			return "", chunkSkip
		}
	}
	if textObj, _ := chunk["text"].(map[string]any); textObj != nil {
		return chunkTextValue(textObj)
	}
	return "", chunkSkip
}

// chunkTextValue decides by an allow-list: only the assistant-response channel (or a chunk that
// names none) is reply text, the thinking and notetaker channels are reasoning, and any other
// channel, a numeric one included, is set aside rather than mixed into the reply. A reply left
// empty that way is reported unrecorded, which shows the gap.
func chunkTextValue(val map[string]any) (string, chunkKind) {
	if val == nil {
		return "", chunkSkip
	}
	text := str(val["text"])
	if text == "" {
		return "", chunkSkip
	}
	c, present := val["channel"]
	if !present || c == nil {
		return text, chunkReply
	}
	name, ok := c.(string)
	if !ok {
		return "", chunkSkip
	}
	switch u := strings.ToUpper(name); {
	case u == "" || u == "CHANNEL_ASSISTANT_RESPONSE" || u == "ASSISTANT_RESPONSE":
		return text, chunkReply
	case strings.Contains(u, "THINKING") || strings.Contains(u, "NOTETAKER") ||
		u == "SUMMARY" || u == "HEADER":
		return text, chunkReasoning
	}
	return "", chunkSkip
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
	switch str(resp["status"]) {
	case "failed", "cancelled", "incomplete":
		// Not a finished answer: record no reply for it.
		turn.reported = true
		delete(f.byID, id)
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
	delete(f.byID, turn.answerID)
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
