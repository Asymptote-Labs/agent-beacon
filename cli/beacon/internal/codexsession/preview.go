package codexsession

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionfs"
)

// Codex names a thread in session_index.jsonl only when it is renamed or given a title, and its
// resume picker labels every other thread with a preview read from the start of the rollout
// (codex-rs/rollout/src/list.rs, read_head_summary): the first user message or goal objective
// among the first ten lines, or, once the session_meta line has been read, among the next two
// hundred. A guardian approval review is labelled with a fixed text instead of its synthetic
// prompt. These follow Codex rust-v0.172.0.
const (
	previewHeadLines  = 10
	previewExtraLines = 200
	// previewMaxBytes bounds what one preview read takes from a rollout, so a title costs the same
	// whatever the size of the inline images ahead of the first prompt. A rollout whose prompt sits
	// behind more than this is left untitled rather than read through.
	previewMaxBytes = 4 << 20
	guardianPreview = "Approval review"
	// userMessageBegin marks where the typed request starts in an older user message that
	// carries instructions ahead of it (codex-rs/protocol USER_MESSAGE_BEGIN).
	userMessageBegin = "## My request for Codex:"
)

// ReadPreview returns the text Codex's resume picker shows for a thread with no name: its first
// user message (or goal objective), or "" when the start of the rollout has none.
func ReadPreview(path string) string {
	f, err := sessionfs.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	return readPreview(io.LimitReader(f, previewMaxBytes))
}

func readPreview(r io.Reader) string {
	reader := bufio.NewReaderSize(r, 64*1024)
	sawMeta := false
	scanned := 0
	for scanned < previewHeadLines || (sawMeta && scanned < previewHeadLines+previewExtraLines) {
		// A line's top-level type comes before its payload, so its first bytes say whether the
		// line is one read here. Most lines are model input and output, some of them megabytes
		// of inline images ahead of the user message, and those are passed over unread.
		head, err := reader.Peek(lineHeadBytes)
		if len(head) == 0 || (err != nil && err != io.EOF) {
			return "" // a read error ends the read, as it does in Codex
		}
		if i := bytes.IndexByte(head, '\n'); i >= 0 {
			head = head[:i]
		}
		if kind, ok := lineType(head); ok && kind != "event_msg" && kind != "session_meta" {
			scanned++
			if !skipLine(reader) {
				return ""
			}
			continue
		}
		line, tooLong, last := readLine(reader, MaxLineBytes)
		if len(line) > 0 || tooLong { // Codex does not count a blank line
			scanned++
		}
		// A line longer than Beacon reads one is unreadable, as it is to Store.Read.
		if len(line) > 0 && !tooLong {
			var rec struct {
				Type    string          `json:"type"`
				Payload json.RawMessage `json:"payload"`
			}
			if json.Unmarshal(line, &rec) == nil {
				switch rec.Type {
				case "session_meta":
					if !sawMeta {
						sawMeta = true
						if guardianSource(rec.Payload) {
							return guardianPreview
						}
					}
				case "event_msg":
					if preview := eventPreview(rec.Payload); preview != "" {
						return preview
					}
				}
			}
		}
		if last {
			return ""
		}
	}
	return ""
}

// lineHeadBytes is how much of a line is looked at for its type before it is read.
const lineHeadBytes = 512

// leadingType matches a line whose first member, ahead of any nested object, is its type.
var leadingType = regexp.MustCompile(`\A\s*\{[^{]*?"type"\s*:\s*"([^"\\]*)"`)

// lineType returns a line's top-level type when its head shows it; ok is false when the head
// does not, and the line must be read to know.
func lineType(head []byte) (string, bool) {
	m := leadingType.FindSubmatch(head)
	if m == nil {
		return "", false
	}
	return string(m[1]), true
}

// skipLine passes over the rest of the line without keeping it. It reports false at the end of
// the input or on a read error.
func skipLine(reader *bufio.Reader) bool {
	for {
		_, err := reader.ReadSlice('\n')
		if err == nil {
			return true
		}
		if err != bufio.ErrBufferFull {
			return false
		}
	}
}

// readLine reads the rest of the line and returns it without surrounding space. tooLong reports a
// line of more than limit bytes before its line ending, which is passed over without being kept;
// last reports that nothing can be read after it.
func readLine(reader *bufio.Reader, limit int) (line []byte, tooLong, last bool) {
	for {
		chunk, err := reader.ReadSlice('\n')
		if !tooLong {
			line = append(line, chunk...)
			// Up to two bytes of a line ending may be in it; the exact length is checked at its end.
			if len(line) > limit+2 {
				line, tooLong = nil, true
			}
		}
		switch err {
		case bufio.ErrBufferFull:
			continue
		case nil, io.EOF:
			content := line
			if bytes.HasSuffix(content, []byte("\r\n")) {
				content = content[:len(content)-2]
			} else if bytes.HasSuffix(content, []byte("\n")) {
				content = content[:len(content)-1]
			}
			if !tooLong && len(content) > limit {
				line, tooLong = nil, true
			}
			return bytes.TrimSpace(line), tooLong, err != nil
		default:
			return nil, false, true
		}
	}
}

// guardianSource reports a session_meta payload whose source is {"subagent":{"other":"guardian"}}.
func guardianSource(payload json.RawMessage) bool {
	var meta struct {
		Source json.RawMessage `json:"source"`
	}
	if json.Unmarshal(payload, &meta) != nil {
		return false
	}
	var source struct {
		Subagent json.RawMessage `json:"subagent"`
	}
	if json.Unmarshal(meta.Source, &source) != nil || source.Subagent == nil {
		return false
	}
	var subagent struct {
		Other *string `json:"other"`
	}
	return json.Unmarshal(source.Subagent, &subagent) == nil && subagent.Other != nil && *subagent.Other == "guardian"
}

type userInput struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

func eventPreview(payload json.RawMessage) string {
	var event struct {
		Type string `json:"type"`
		// user_message, as older rollouts record it.
		Message     string            `json:"message"`
		Images      []json.RawMessage `json:"images"`
		LocalImages []json.RawMessage `json:"local_images"`
		FileIDs     []json.RawMessage `json:"file_ids"`
		Audio       []json.RawMessage `json:"audio"`
		AudioRefs   []json.RawMessage `json:"audio_references"`
		LocalAudio  []json.RawMessage `json:"local_audio"`
		// item_completed of a UserMessage, as current rollouts record it.
		Item *struct {
			Type    string      `json:"type"`
			Content []userInput `json:"content"`
		} `json:"item"`
		Goal *struct {
			Objective string `json:"objective"`
		} `json:"goal"`
	}
	if json.Unmarshal(payload, &event) != nil {
		return ""
	}
	switch event.Type {
	case "user_message":
		return messagePreview(event.Message,
			len(event.Images) > 0 || len(event.LocalImages) > 0 || len(event.FileIDs) > 0,
			len(event.Audio) > 0 || len(event.AudioRefs) > 0 || len(event.LocalAudio) > 0)
	case "item_completed":
		if event.Item == nil || event.Item.Type != "UserMessage" {
			return ""
		}
		// Codex joins the text inputs with nothing between them (UserMessageItem::message).
		var text strings.Builder
		image, audio := false, false
		for _, input := range event.Item.Content {
			switch input.Type {
			case "text":
				text.WriteString(input.Text)
			case "image", "local_image":
				image = true
			case "audio", "local_audio":
				audio = true
			}
		}
		return messagePreview(text.String(), image, audio)
	case "thread_goal_updated":
		if event.Goal != nil {
			return strings.TrimSpace(event.Goal.Objective)
		}
	}
	return ""
}

// messagePreview is codex-rs/protocol user_message_preview: the typed text, else a placeholder
// for a message of only images or audio.
func messagePreview(message string, image, audio bool) string {
	if i := strings.Index(message, userMessageBegin); i >= 0 {
		message = message[i+len(userMessageBegin):]
	}
	if message = strings.TrimSpace(message); message != "" {
		return message
	}
	if image {
		return "[Image]"
	}
	if audio {
		return "[Audio]"
	}
	return ""
}
