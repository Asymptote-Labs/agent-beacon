package claude

import (
	"cmp"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"github.com/asymptote-labs/agent-beacon/netproxy/adapter"
	chatstream "github.com/asymptote-labs/agent-beacon/netproxy/adapter/stream"
	"github.com/asymptote-labs/agent-beacon/netproxy/policy"
	"github.com/asymptote-labs/agent-beacon/netproxy/proxy"
)

// Bound the whole decoded turn, including streams without a Content-Encoding.
const maxCompletionStream = 16 << 20

// completionPath matches only the two sends, never a conversation read or account action.
func completionPath(path string) (conversation string, retry bool) {
	parts := strings.SplitN(path, "/", 8)
	if len(parts) != 7 || parts[0] != "" || parts[1] != "api" || parts[2] != "organizations" ||
		parts[3] == "" || parts[4] != "chat_conversations" || parts[5] == "" ||
		(parts[6] != "completion" && parts[6] != "retry_completion") {
		return "", false
	}
	return parts[5], parts[6] == "retry_completion"
}

// A completion owns both sides of a turn. It never joins the Connect timeline's shared indexes.
type completionFlow struct {
	nopFlow
	a     *Adapter
	x     *proxy.Exchange
	src   adapter.Source
	retry bool

	checked bool // Check saw the request
	sent    bool // the prompt has been reported
	done    bool // the reply was reported or cannot be read
	prompt  adapter.Prompt
	reply   adapter.Reply

	dec     *chatstream.Decoder
	sse     chatstream.SSE
	decoded int
	text    strings.Builder
	tools   map[int]*completionTool
}

type completionTool struct {
	position int // in reply.Tools, in order of appearance
	input    strings.Builder
}

func (f *completionFlow) Check(body []byte) *http.Response {
	f.checked = true
	body, err := requestBody(f.x.Request.Header, body)
	if err != nil {
		f.missed(why(err))
		return nil
	}
	var req struct {
		Prompt *string
		Model  string
	}
	if json.Unmarshal(body, &req) != nil || req.Prompt == nil || (*req.Prompt == "" && !f.retry) {
		f.missed(adapter.WhyUnreadable)
		return nil
	}
	f.prompt.Text = *req.Prompt
	f.prompt.Model = req.Model
	f.prompt.Time = f.a.now()
	f.prompt.ID = "claude-exchange-" + strconv.FormatUint(f.x.ID, 10)
	d := f.a.policy.Decide(f.x.Request.Context(), policy.Request{Source: f.src, Prompt: f.prompt})
	if d.Deny {
		f.sendPrompt()
		f.done = true
		return denied(d.Reason)
	}
	return nil
}

// message_start usually supplies the prompt's UUID. A failed send still records the prompt.
// A regeneration sends an empty prompt and must not manufacture another user message.
func (f *completionFlow) sendPrompt() {
	if !f.sent && f.prompt.Text != "" {
		f.sent = true
		f.a.sink.Prompt(f.src, f.prompt)
	}
}

func (f *completionFlow) Response(resp *http.Response) {
	if f.done || resp.StatusCode != http.StatusOK {
		return
	}
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if !f.checked || ct != "text/event-stream" { // a request over MaxHeldBody bypasses Check
		f.missed(adapter.WhyUnreadable)
		return
	}
	dec, err := chatstream.NewDecoder(resp.Header.Get("Content-Encoding"), f.feed, f.end)
	if err != nil {
		f.missed(adapter.WhyUnsupportedEncoding)
		return
	}
	f.dec = dec
}

func (f *completionFlow) ResponseBody(p []byte) {
	if f.dec != nil {
		f.dec.Write(p)
	}
}

func (f *completionFlow) Close(err error) {
	if f.dec != nil {
		f.dec.Close(err)
		return
	}
	f.sendPrompt()
}

func (f *completionFlow) missed(reason string) {
	if f.done {
		return
	}
	f.done = true
	f.sendPrompt()
	f.a.sink.Unrecorded(f.src, reason)
}

func (f *completionFlow) feed(p []byte) {
	if f.done {
		return
	}
	f.decoded += len(p)
	if f.decoded > maxCompletionStream || f.sse.Feed(p, f.event) != nil {
		f.missed(adapter.WhyUnreadable)
	}
}

func (f *completionFlow) end(err error) {
	if err == nil && !f.done {
		f.sse.Flush(f.event)
	}
	f.sendPrompt()
	if f.done {
		return
	}
	// A client closing the connection early is not a change in Claude's format.
	var de *chatstream.DecodeError
	if err == nil || errors.As(err, &de) || errors.Is(err, chatstream.ErrOverflow) {
		f.missed(adapter.WhyUnreadable)
	}
}

// Read only the fields used by the proxy. Tool results, raw thinking, signatures, citations
// and account metadata are not part of the reply.
type completionEvent struct {
	Type    string
	Index   int
	Message struct {
		ID, UUID, Model string
		Parent          string `json:"parent_uuid"`
	}
	Block struct {
		Type, Text, ID, Name string
	} `json:"content_block"`
	Delta struct {
		Type, Text string
		Partial    string `json:"partial_json"`
		Summary    struct{ Summary string }
	}
	Completion string
	StopReason string `json:"stop_reason"`
}

func (f *completionFlow) event(e chatstream.Event) {
	if f.done {
		return
	}
	var ev completionEvent
	if json.Unmarshal(e.Data, &ev) != nil {
		f.missed(adapter.WhyUnreadable)
		return
	}
	switch ev.Type {
	case "message_start":
		if f.sent {
			return // keep the reply tied to the prompt already reported
		}
		f.reply.ID = cmp.Or(ev.Message.UUID, ev.Message.ID)
		f.reply.Model = ev.Message.Model
		f.prompt.ID = cmp.Or(ev.Message.Parent, f.reply.ID, f.prompt.ID)
		f.sendPrompt()
	case "content_block_start":
		b := ev.Block
		switch b.Type {
		case "text":
			f.text.WriteString(b.Text)
		case "tool_use":
			if f.tools == nil {
				f.tools = make(map[int]*completionTool)
			}
			f.tools[ev.Index] = &completionTool{position: len(f.reply.Tools)}
			f.reply.Tools = append(f.reply.Tools, adapter.ToolCall{ID: b.ID, Name: b.Name})
		}
	case "content_block_delta":
		switch d := ev.Delta; d.Type {
		case "text_delta":
			f.text.WriteString(d.Text)
		case "thinking_summary_delta":
			if s := d.Summary.Summary; s != "" {
				f.reply.Reasoning = append(f.reply.Reasoning, s)
			}
		case "input_json_delta":
			if tool := f.tools[ev.Index]; tool != nil {
				tool.input.WriteString(d.Partial)
			}
		}
	case "message_stop":
		f.finish()
	case "error":
		f.done = true // Claude itself could not finish the reply
	case "": // Older streams send completion deltas and a final stop_reason.
		f.text.WriteString(ev.Completion)
		if ev.StopReason != "" {
			f.finish()
		}
	}
}

func (f *completionFlow) finish() {
	if f.text.Len() == 0 && len(f.reply.Tools) == 0 {
		f.missed(adapter.WhyUnreadable)
		return
	}
	f.done = true
	f.sendPrompt()
	f.reply.Conversation, f.reply.Prompt = f.prompt.Conversation, f.prompt.ID
	f.reply.Model = cmp.Or(f.reply.Model, f.prompt.Model)
	f.reply.Text, f.reply.Time = f.text.String(), f.a.now()
	for _, tool := range f.tools {
		f.reply.Tools[tool.position].Input = tool.input.String()
	}
	f.a.sink.Reply(f.src, f.reply)
}
