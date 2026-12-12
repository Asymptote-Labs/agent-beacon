package chatgpt

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"
)

// maxMessages bounds the messages one stream may add. A turn adds a few dozen.
const maxMessages = 4096

// doc is the state of one stream's delta encoding (v1): the messages it added, keyed by their
// index, and the cursor that a frame carrying only a value inherits.
//
// A frame is {"o": op, "p": path, "c": message, "v": value}. Any of o, p and c may be left out, and
// is then the previous frame's. An add at the root path creates message c (or the next one), and
// every other op changes the message at c: append to the string or list at p, add or replace the
// value at p, remove it, or apply a list of ops ("patch").
type doc struct {
	lastOp   string
	lastPath string
	lastC    int
	nextC    int
	messages map[int]map[string]any
	// userMessage is the id of the user message the stream echoed back: the id the conversation
	// stores for the turn's prompt.
	userMessage string
}

func newDoc() *doc { return &doc{lastC: -1, messages: map[int]map[string]any{}} }

// frame applies one delta frame.
func (d *doc) frame(f map[string]any) {
	if o, ok := f["o"].(string); ok {
		d.lastOp = o
	}
	if p, ok := f["p"].(string); ok {
		d.lastPath = p
	}
	if c, ok := f["c"].(float64); ok {
		d.lastC = int(c)
	}
	if d.lastOp == "add" && (d.lastPath == "" || d.lastPath == "/") {
		c := d.nextC
		if fc, ok := f["c"].(float64); ok {
			c = int(fc)
		}
		if root, ok := f["v"].(map[string]any); ok && (len(d.messages) < maxMessages || d.messages[c] != nil) {
			d.messages[c] = withTextParts(root)
			if m := message(root); str(dig(m, "author", "role")) == "user" {
				if id := str(m["id"]); id != "" {
					d.userMessage = id
				}
			}
		}
		d.lastC = c
		if c+1 > d.nextC {
			d.nextC = c + 1
		}
		return
	}
	if root := d.messages[d.lastC]; root != nil {
		apply(root, d.lastOp, d.lastPath, f["v"], 0)
	}
}

// list returns the messages in the order the stream added them.
func (d *doc) list() []map[string]any {
	keys := make([]int, 0, len(d.messages))
	for k := range d.messages {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	out := make([]map[string]any, 0, len(keys))
	for _, k := range keys {
		if m := message(d.messages[k]); m != nil {
			out = append(out, m)
		}
	}
	return out
}

// maxPatchDepth bounds patches inside patches.
const maxPatchDepth = 8

func apply(root map[string]any, op, path string, v any, depth int) {
	switch op {
	case "add", "replace":
		setAt(root, path, v)
	case "append":
		appendAt(root, path, v)
	case "remove":
		removeAt(root, path)
	case "patch":
		if depth >= maxPatchDepth {
			return
		}
		ops, _ := v.([]any)
		for _, s := range ops {
			step, _ := s.(map[string]any)
			if step == nil {
				continue
			}
			o, _ := step["o"].(string)
			p, _ := step["p"].(string)
			apply(root, o, p, step["v"], depth+1)
		}
	}
}

// locate returns the container holding path's last segment, and that segment.
func locate(root map[string]any, path string) (any, string, bool) {
	segs := strings.FieldsFunc(path, func(r rune) bool { return r == '/' })
	if len(segs) == 0 {
		return nil, "", false
	}
	var cur any = root
	for _, s := range segs[:len(segs)-1] {
		switch c := cur.(type) {
		case map[string]any:
			cur = c[s]
		case []any:
			i, err := strconv.Atoi(s)
			if err != nil || i < 0 || i >= len(c) {
				return nil, "", false
			}
			cur = c[i]
		default:
			return nil, "", false
		}
	}
	return cur, segs[len(segs)-1], cur != nil
}

func get(container any, key string) any {
	switch c := container.(type) {
	case map[string]any:
		return c[key]
	case []any:
		if i, err := strconv.Atoi(key); err == nil && i >= 0 && i < len(c) {
			return c[i]
		}
	}
	return nil
}

func set(container any, key string, v any) {
	switch c := container.(type) {
	case map[string]any:
		c[key] = v
	case []any:
		if i, err := strconv.Atoi(key); err == nil && i >= 0 && i < len(c) {
			c[i] = v
		}
	}
}

func setAt(root map[string]any, path string, v any) {
	if c, key, ok := locate(root, path); ok {
		set(c, key, v)
	}
}

// appendAt appends to a string or a list, merges into an object (metadata, keeping what it had),
// and otherwise sets.
func appendAt(root map[string]any, path string, v any) {
	c, key, ok := locate(root, path)
	if !ok {
		return
	}
	cur := get(c, key)
	switch val := v.(type) {
	case string:
		s, _ := cur.(string)
		set(c, key, s+val)
	case []any:
		if l, ok := cur.([]any); ok {
			set(c, key, append(l, val...))
			return
		}
		set(c, key, val)
	case map[string]any:
		if m, ok := cur.(map[string]any); ok {
			for k, x := range val {
				m[k] = x
			}
			return
		}
		set(c, key, val)
	default:
		set(c, key, v)
	}
}

func removeAt(root map[string]any, path string) {
	c, key, ok := locate(root, path)
	if !ok {
		return
	}
	switch cc := c.(type) {
	case map[string]any:
		delete(cc, key)
	case []any:
		i, err := strconv.Atoi(key)
		if err != nil || i < 0 || i >= len(cc) {
			return
		}
		// A list shrinks by setting its parent's entry to the shorter list.
		segs := strings.FieldsFunc(path, func(r rune) bool { return r == '/' })
		spliced := append(append([]any{}, cc[:i]...), cc[i+1:]...)
		setAt(root, "/"+strings.Join(segs[:len(segs)-1], "/"), spliced)
	}
}

// withTextParts gives an assistant text message with no parts an empty one, so the appends to
// /message/content/parts/0 that follow have somewhere to land.
func withTextParts(root map[string]any) map[string]any {
	m := message(root)
	if m == nil || str(dig(m, "author", "role")) != "assistant" {
		return root
	}
	content, _ := m["content"].(map[string]any)
	if _, ok := content["parts"].([]any); ok {
		return root
	}
	if t := str(content["content_type"]); t == "" || t == "text" {
		if content == nil {
			content = map[string]any{}
		}
		content["content_type"] = "text"
		content["parts"] = []any{""}
		m["content"] = content
	}
	return root
}

func message(root map[string]any) map[string]any {
	m, _ := root["message"].(map[string]any)
	return m
}

func dig(v any, path ...string) any {
	for _, k := range path {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[k]
	}
	return v
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

// textOf is a message's text: its string parts, joined.
func textOf(m map[string]any) string {
	parts, _ := dig(m, "content", "parts").([]any)
	var b strings.Builder
	for _, p := range parts {
		if s, ok := p.(string); ok {
			b.WriteString(s)
		}
	}
	return b.String()
}

// isAnswerText reports whether m is part of the visible answer: an assistant text message to
// everyone, not a call to a tool, a thought or context.
func isAnswerText(m map[string]any) bool {
	if str(dig(m, "author", "role")) != "assistant" {
		return false
	}
	if r, ok := m["recipient"].(string); ok && r != "all" {
		return false
	}
	if t := str(dig(m, "content", "content_type")); t != "text" && t != "multimodal_text" {
		return false
	}
	ch, ok := m["channel"].(string)
	return !ok || ch == "final"
}

// answerMessages are the messages whose text is the visible answer: the merged message when there
// is one (an answer a tool call interrupted streams one message per segment, then the merge), and
// otherwise every answer segment in order.
func answerMessages(msgs []map[string]any) []map[string]any {
	var visible, merged []map[string]any
	for _, m := range msgs {
		if !isAnswerText(m) {
			continue
		}
		visible = append(visible, m)
		if b, _ := dig(m, "metadata", "is_merged_message").(bool); b {
			merged = append(merged, m)
		}
	}
	if len(merged) > 0 {
		return merged[len(merged)-1:]
	}
	return visible
}

// reasoning is what the app shows of the model's thinking: each thought's summary, in order.
func reasoning(msgs []map[string]any) []string {
	var out []string
	for _, m := range msgs {
		if str(dig(m, "author", "role")) != "assistant" || str(dig(m, "content", "content_type")) != "thoughts" {
			continue
		}
		thoughts, _ := dig(m, "content", "thoughts").([]any)
		for _, th := range thoughts {
			if s := strings.TrimSpace(str(dig(th, "summary"))); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

type toolCall struct {
	id, name string
	input    string
	queries  []any
}

// tools are the tools the model used: an assistant message addressed to a tool opens a call, and
// the tool's replies that follow fill in the queries a search ran. A stream that names no tool
// messages may still attach search results to its answer, which is a search.
func tools(msgs []map[string]any, answer map[string]any, answerID string) []toolCall {
	var calls []*toolCall
	open := map[string]*toolCall{}
	for _, m := range msgs {
		role := str(dig(m, "author", "role"))
		if r, ok := m["recipient"].(string); role == "assistant" && ok && r != "all" {
			c := &toolCall{id: str(m["id"]), name: toolName(r), input: strings.TrimSpace(textOf(m))}
			calls = append(calls, c)
			open[r] = c
			continue
		}
		if role != "tool" {
			continue
		}
		name := str(dig(m, "author", "name"))
		if name == "" {
			name = "tool"
		}
		c := open[name]
		if c == nil {
			c = &toolCall{id: str(m["id"]), name: toolName(name)}
			calls = append(calls, c)
			open[name] = c
		}
		if q, _ := dig(m, "metadata", "search_model_queries", "queries").([]any); len(q) > 0 && c.queries == nil {
			c.queries = q
		}
	}
	out := make([]toolCall, 0, len(calls))
	for _, c := range calls {
		if c.input == "" && len(c.queries) > 0 {
			b, _ := json.Marshal(map[string]any{"queries": c.queries})
			c.input = string(b)
		}
		out = append(out, *c)
	}
	if len(out) == 0 {
		if g, _ := dig(answer, "metadata", "search_result_groups").([]any); len(g) > 0 {
			out = append(out, toolCall{id: answerID + ":search", name: "web_search"})
		}
	}
	return out
}

// toolName records web.run, ChatGPT's web tool, as web_search: the name the Claude adapter and the
// threat rules use for the same thing.
func toolName(recipient string) string {
	if recipient == "web.run" || recipient == "web" {
		return "web_search"
	}
	return recipient
}

// promptOf reads the last user message. An image counts as a prompt even without a caption.
func promptOf(body map[string]any) (text, id string, ok bool) {
	msgs, _ := body["messages"].([]any)
	for i := len(msgs) - 1; i >= 0; i-- {
		m, _ := msgs[i].(map[string]any)
		if m == nil {
			continue
		}
		role := str(dig(m, "author", "role"))
		if role == "" {
			role = str(m["role"])
		}
		if role != "" && role != "user" {
			continue
		}
		text, image := promptContent(m["content"])
		return text, str(m["id"]), text != "" || image
	}
	return "", "", false
}

func promptContent(content any) (text string, image bool) {
	if s, ok := content.(string); ok {
		return s, false
	}
	parts, _ := dig(content, "parts").([]any)
	var b strings.Builder
	for _, p := range parts {
		switch v := p.(type) {
		case string:
			b.WriteString(v)
		case map[string]any:
			if str(v["content_type"]) == "image_asset_pointer" && str(v["asset_pointer"]) != "" {
				image = true
			}
			b.WriteString(str(v["text"]))
		}
	}
	return b.String(), image
}

// finishedAnswer is the answer of a conversation's newest turn, from the conversation as JSON,
// when that turn is finished: its messages after the user message, and the user message's id.
// ChatGPT returns the messages as an ordered `messages` list, or a `mapping` of nodes linked by
// `parent`, and names the newest with `current_node`.
func finishedAnswer(conv map[string]any) (answers []map[string]any, newest map[string]any, userID string, ok bool) {
	var turn []map[string]any
	var user map[string]any
	if list, isList := conv["messages"].([]any); isList {
		var msgs []map[string]any
		for _, x := range list {
			m, _ := x.(map[string]any)
			if inner, ok := m["message"].(map[string]any); ok {
				m = inner
			}
			if m != nil {
				msgs = append(msgs, m)
			}
		}
		i := len(msgs) - 1
		if cur := str(conv["current_node"]); cur != "" {
			i = -1
			for j, m := range msgs {
				if str(m["id"]) == cur {
					i = j
				}
			}
		}
		for ; i >= 0 && str(dig(msgs[i], "author", "role")) != "user"; i-- {
			turn = append([]map[string]any{msgs[i]}, turn...)
		}
		if i >= 0 {
			user = msgs[i]
		}
	} else if mapping, isMap := conv["mapping"].(map[string]any); isMap {
		seen := map[string]bool{}
		for id := str(conv["current_node"]); id != "" && !seen[id] && len(seen) < maxMessages; {
			seen[id] = true
			node, _ := mapping[id].(map[string]any)
			m, _ := node["message"].(map[string]any)
			if str(dig(m, "author", "role")) == "user" {
				user = m
				break
			}
			if m != nil {
				turn = append([]map[string]any{m}, turn...)
			}
			id = str(node["parent"])
		}
	}
	if len(turn) == 0 {
		return nil, nil, "", false
	}
	newest = turn[len(turn)-1]
	if !isAnswerText(newest) || str(newest["status"]) != "finished_successfully" {
		return nil, nil, "", false
	}
	if end, _ := newest["end_turn"].(bool); !end {
		return nil, nil, "", false
	}
	return answerMessages(turn), newest, str(user["id"]), true
}
