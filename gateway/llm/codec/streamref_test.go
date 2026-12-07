package codec

import (
	"bytes"
	"fmt"
	"iter"
	"maps"
	"reflect"
	"slices"
	"strings"

	"github.com/asymptote-labs/agent-beacon/gateway/llm"
)

// The stream decoders as they were before streams were decoded event by event without
// allocating, kept verbatim as the reference the current ones must agree with.

func decodeResponseRef(p llm.Protocol, body []byte) (*llm.Response, error) {
	if !isSSE(body) {
		return DecodeResponse(p, body)
	}
	var (
		resp *llm.Response
		err  error
		what string
	)
	switch p {
	case llm.AnthropicMessages:
		resp, err = refAnthropicStream(body)
		what = "anthropic response"
	case llm.OpenAIChat:
		resp, err = refChatStream(body)
		what = "openai chat response"
	default:
		resp, err = refResponsesStream(body)
		what = "openai responses response"
	}
	if err != nil {
		return nil, fmt.Errorf("codec: %s: %w", what, err)
	}
	return resp, nil
}

type refSSEEvent struct {
	name string
	data string
}

func refSSEEvents(body []byte) iter.Seq[refSSEEvent] {
	return func(yield func(refSSEEvent) bool) {
		var (
			name    string
			data    strings.Builder
			hasData bool
			pending bool
		)
		dispatch := func() bool {
			if !pending {
				name = ""
				return true
			}
			ev := refSSEEvent{name: name, data: data.String()}
			name, hasData, pending = "", false, false
			data.Reset()
			return yield(ev)
		}
		for len(body) > 0 {
			var line []byte
			line, body = refCutLine(body)
			if len(line) == 0 {
				if !dispatch() {
					return
				}
				continue
			}
			if line[0] == ':' {
				continue
			}
			field, value, _ := bytes.Cut(line, []byte(":"))
			value = bytes.TrimPrefix(value, []byte(" "))
			switch string(field) {
			case "event":
				name = string(value)
			case "data":
				if hasData {
					data.WriteByte('\n')
				}
				data.Write(value)
				hasData, pending = true, true
			}
		}
		dispatch()
	}
}

func refCutLine(b []byte) (line, rest []byte) {
	i := bytes.IndexAny(b, "\r\n")
	if i < 0 {
		return b, nil
	}
	if b[i] == '\r' && i+1 < len(b) && b[i+1] == '\n' {
		return b[:i], b[i+2:]
	}
	return b[:i], b[i+1:]
}

type refAnthropicStreamBlock struct {
	start anthropicBlock
	text  strings.Builder
	args  strings.Builder
}

// refAnthropicStream decodes every event, with no fast path: blocks in start order, a delta to
// the block last started at its index and to the block at that position, what a lenient
// decoding reads differently after the reply, and the reply so far kept at an error event.
func refAnthropicStream(body []byte) (*llm.Response, error) {
	resp := &llm.Response{}
	var (
		unread unreadEvents
		order  []*refAnthropicStreamBlock
		extra  []llm.Part
	)
	byIndex := map[int]*refAnthropicStreamBlock{}
	targets := func(i int) []*refAnthropicStreamBlock {
		var ts []*refAnthropicStreamBlock
		b, ok := byIndex[i]
		if ok {
			ts = append(ts, b)
		}
		if i >= 0 && i < len(order) && (!ok || order[i] != b) {
			ts = append(ts, order[i])
		}
		return ts
	}
events:
	for ev := range refSSEEvents(body) {
		var e anthropicEvent
		if err := unmarshalExact([]byte(ev.data), &e); err != nil {
			unread.skip(fmt.Errorf("event %q: %w", ev.name, err))
			continue
		}
		var l anthropicLenientEvent
		if (e.Type == "content_block_delta" || e.Type == "") && unmarshal([]byte(ev.data), &l) == nil && l.Type == "content_block_delta" &&
			(e.Type != "content_block_delta" || l.Index != e.Index || l.Delta.Text.String() != e.Delta.Text || l.Delta.Thinking.String() != e.Delta.Thinking || l.Delta.PartialJSON.String() != e.Delta.PartialJSON) {
			extra = appendText(extra, llm.PartText, l.Delta.Text.String())
			extra = appendText(extra, llm.PartText, l.Delta.Thinking.String())
			extra = appendText(extra, llm.PartText, l.Delta.PartialJSON.String())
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
			b := &refAnthropicStreamBlock{start: *e.ContentBlock}
			b.text.WriteString(e.ContentBlock.Text)
			b.text.WriteString(e.ContentBlock.Thinking)
			order = append(order, b)
			byIndex[e.Index] = b
		case "content_block_delta":
			ts := targets(e.Index)
			if len(ts) == 0 {
				unread.skip(fmt.Errorf("content_block_delta for unstarted block %d", e.Index))
				continue
			}
			for _, b := range ts {
				b.text.WriteString(string(e.Delta.Text))
				b.text.WriteString(string(e.Delta.Thinking))
				b.args.WriteString(string(e.Delta.PartialJSON))
			}
		case "message_delta":
			if e.Delta.StopReason != "" {
				resp.StopReason = e.Delta.StopReason
			}
			if e.Usage != nil {
				e.Usage.merge(&resp.Usage)
			}
		case "error":
			err := fmt.Errorf("stream error without detail")
			if e.Error != nil {
				err = e.Error.err()
			}
			if len(order) == 0 && extra == nil {
				return nil, err
			}
			unread.skip(err)
			break events
		}
	}
	for _, b := range order {
		resp.Parts = b.appendParts(resp.Parts)
	}
	resp.Parts = append(resp.Parts, extra...)
	return unread.record(resp), nil
}

func (b *refAnthropicStreamBlock) appendParts(parts []llm.Part) []llm.Part {
	switch b.start.Type {
	case "text":
		return appendText(parts, llm.PartText, b.text.String())
	case "thinking":
		return appendText(parts, llm.PartReasoning, b.text.String())
	case "tool_use", "server_tool_use", "mcp_tool_use":
		args := b.args.String()
		inputs := []string{args}
		switch {
		case args == "" && b.start.Input == "":
			inputs[0] = "{}"
		case args == "":
			inputs[0] = b.start.Input
		case b.start.Input != "" && b.start.Input != "{}" && b.start.Input != args:
			inputs = append(inputs, b.start.Input)
		}
		for _, in := range append(inputs, b.start.MoreInput...) {
			parts = append(parts, callPart(b.start.ID, b.start.Name, in))
		}
		return parts
	}
	return b.start.appendParts(parts)
}

type refChatChoice struct {
	reasoning, text, refusal strings.Builder
	calls                    map[int][]*refChatCall
	legacy                   *refChatCall
	finish                   string
}

// refChatCall is a call being assembled, with the names a client may give it.
type refChatCall struct {
	tc           chatToolCall
	name, custom callName
}

// refChatStream decodes every chunk, with no fast path: every choice, a call fragment naming
// another call ID starting a new call at its index, name fragments joined, what a lenient
// decoding reads differently after the reply, and the reply so far kept at an error chunk.
func refChatStream(body []byte) (*llm.Response, error) {
	resp := &llm.Response{}
	var (
		unread unreadEvents
		extra  []llm.Part
	)
	choices := map[int]*refChatChoice{}
	for ev := range refSSEEvents(body) {
		if strings.TrimSpace(ev.data) == "[DONE]" {
			break
		}
		var chunk chatResponse
		if err := unmarshalStream([]byte(ev.data), &chunk); err != nil {
			unread.skip(fmt.Errorf("chunk: %w", err))
			continue
		}
		if chunk.Error != nil {
			if len(choices) == 0 && extra == nil {
				return nil, chunk.Error.err()
			}
			unread.skip(chunk.Error.err())
			break
		}
		if chunk.ID != "" {
			resp.ID = chunk.ID
		}
		if chunk.Model != "" {
			resp.Model = chunk.Model
		}
		if chunk.Usage != nil {
			resp.Usage = chunk.Usage.usage()
		}
		for _, c := range chunk.Choices {
			ch, ok := choices[c.Index]
			if !ok {
				ch = &refChatChoice{calls: map[int][]*refChatCall{}}
				choices[c.Index] = ch
			}
			d := c.Delta
			ch.reasoning.WriteString(d.ReasoningContent.String())
			ch.refusal.WriteString(d.Refusal.String())
			for _, p := range d.Content {
				if p.Kind == llm.PartText {
					ch.text.WriteString(p.Text)
				}
			}
			for _, tc := range d.ToolCalls {
				list := ch.calls[tc.Index]
				if len(list) == 0 || tc.ID != "" && list[len(list)-1].tc.ID != "" && tc.ID != list[len(list)-1].tc.ID {
					list = append(list, &refChatCall{tc: chatToolCall{Index: tc.Index}})
					ch.calls[tc.Index] = list
				}
				refMergeCall(list[len(list)-1], tc)
			}
			if d.FunctionCall != nil {
				if ch.legacy == nil {
					ch.legacy = &refChatCall{}
				}
				ch.legacy.name.add(d.FunctionCall.Name)
				ch.legacy.tc.Function.Arguments.text += d.FunctionCall.Arguments.text
			}
			if c.FinishReason != "" {
				ch.finish = c.FinishReason
			}
		}
		var l chatResponse
		if unmarshal([]byte(ev.data), &l) == nil {
			for i, lc := range l.Choices {
				parts := lc.Delta.assistantParts(lc.Delta.Content)
				if i < len(chunk.Choices) && chunk.Choices[i].Index == lc.Index &&
					reflect.DeepEqual(parts, chunk.Choices[i].Delta.assistantParts(chunk.Choices[i].Delta.Content)) {
					continue
				}
				extra = append(extra, parts...)
			}
		}
	}
	for k, i := range slices.Sorted(maps.Keys(choices)) {
		ch := choices[i]
		m := chatMessage{ReasoningContent: allText{first: ch.reasoning.String()}, Refusal: allText{first: ch.refusal.String()}}
		if l := ch.legacy; l != nil {
			m.FunctionCall = &chatFunction{Name: l.name.joined, Arguments: l.tc.Function.Arguments}
			if l.name.last != l.name.joined {
				m.ToolCalls = append(m.ToolCalls, chatToolCall{Function: chatFunction{Name: l.name.last, Arguments: l.tc.Function.Arguments}})
			}
		}
		for _, j := range slices.Sorted(maps.Keys(ch.calls)) {
			for _, c := range ch.calls[j] {
				tc := c.tc
				tc.Function.Name = c.name.joined
				if tc.Custom != nil {
					tc.Custom = &chatCustomCall{Name: c.custom.joined, Input: tc.Custom.Input}
				}
				m.ToolCalls = append(m.ToolCalls, tc)
				if c.name.last != c.name.joined || tc.Custom != nil && c.custom.last != c.custom.joined {
					tc.Function.Name = c.name.last
					if tc.Custom != nil {
						tc.Custom = &chatCustomCall{Name: c.custom.last, Input: tc.Custom.Input}
					}
					m.ToolCalls = append(m.ToolCalls, tc)
				}
			}
		}
		resp.Parts = append(resp.Parts, m.assistantParts(appendText(nil, llm.PartText, ch.text.String()))...)
		if k == 0 || resp.StopReason == "" {
			resp.StopReason = ch.finish
		}
	}
	resp.Parts = append(resp.Parts, extra...)
	return unread.record(resp), nil
}

func refMergeCall(c *refChatCall, f chatToolCall) {
	if f.ID != "" {
		c.tc.ID = f.ID
	}
	c.name.add(f.Function.Name)
	c.tc.Function.Arguments.text += f.Function.Arguments.text
	if f.Custom != nil {
		if c.tc.Custom == nil {
			c.tc.Custom = &chatCustomCall{}
		}
		c.custom.add(f.Custom.Name)
		c.tc.Custom.Input.text += f.Custom.Input.text
	}
}

// refResponsesStream decodes every event, with no fast path: the terminal response, then each
// done item it does not hold, then what deltas streamed for items neither holds; the reply so
// far kept at an error event.
func refResponsesStream(body []byte) (*llm.Response, error) {
	var created, final *responsesResponse
	var unread unreadEvents
	items := map[int]responsesItem{}
	var streamed []int
	for ev := range refSSEEvents(body) {
		var e responsesEvent
		if err := unmarshal([]byte(ev.data), &e); err != nil {
			unread.skip(fmt.Errorf("event %q: %w", ev.name, err))
			continue
		}
		switch e.Type {
		case "response.created", "response.in_progress":
			if e.Response != nil {
				created = e.Response
			}
			continue
		case "response.output_item.done":
			if e.Item != nil {
				items[e.index()] = *e.Item
			}
			continue
		case "response.completed", "response.incomplete", "response.failed":
			final = e.Response
			continue
		case "error":
			err := (&apiError{Type: e.Code, Message: e.Message}).err()
			if e.Error != nil {
				err = e.Error.err()
			}
			if final == nil && len(items) == 0 && len(streamed) == 0 {
				return nil, err
			}
			unread.skip(err)
		}
		if e.Type == "error" {
			break
		}
		if e.OutputIndex.set && !slices.Contains(streamed, e.OutputIndex.n) {
			streamed = append(streamed, e.OutputIndex.n)
		}
	}
	r := final
	if r == nil {
		r = &responsesResponse{}
		if created != nil {
			r.ID, r.Model = created.ID, created.Model
		}
	}
	out := slices.Clip(r.Output)
	for _, i := range slices.Sorted(maps.Keys(items)) {
		it := items[i]
		if !slices.ContainsFunc(r.Output, func(o responsesItem) bool { return sameItem(&o, &it) }) {
			out = append(out, it)
		}
	}
	resp := r.response(out)
	var missing []int
	for _, i := range streamed {
		if _, done := items[i]; !done && i >= 0 && i >= len(r.Output) {
			missing = append(missing, i)
		}
	}
	if missing != nil {
		resp.Parts = appendStreamedItems(resp.Parts, body, missing)
	}
	return unread.record(resp), nil
}
