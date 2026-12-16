package copilotsession

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionfs"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/jsonmap"
)

func (m *mapper) recordSessionID(record Record) string {
	return asymptoteobserve.FirstNonEmpty(strings.TrimSpace(record.AgentID), m.session.ID, m.ref.ID)
}

func contextDedupKey(sessionID, text string) string {
	sum := sha256.Sum256([]byte(text))
	return sessionID + ":" + hex.EncodeToString(sum[:])
}

func (m *mapper) rememberContext(record Record, text string) bool {
	if strings.TrimSpace(text) == "" {
		return false
	}
	key := contextDedupKey(m.recordSessionID(record), text)
	if m.sentContext[key] {
		return false
	}
	m.sentContext[key] = true
	return true
}

func (m *mapper) consumeSystemMessage(record Record, emit bool) {
	content := jsonmap.FirstTextRaw(record.Data, "content")
	if !m.rememberContext(record, content) || !emit {
		return
	}
	ev := m.base(record, "session.context", schema.SeverityInfo, "GitHub Copilot CLI system instructions exposed to the model")
	if !asymptoteobserve.ApplyContext(&ev, asymptoteobserve.SystemContextInstructions, asymptoteobserve.SystemContextSourceTranscript, []string{content}) {
		return
	}
	ev.Raw = m.raw(record, map[string]interface{}{"role": asymptoteobserve.FirstNonEmpty(jsonmap.FirstText(record.Data, "role"), "system")})
	m.append(record, "system.message", ev)
}

func (m *mapper) emitSkillInvoked(record Record) {
	content := jsonmap.FirstTextRaw(record.Data, "content")
	if strings.TrimSpace(content) == "" {
		return
	}
	ev := m.base(record, "session.context", schema.SeverityInfo, "GitHub Copilot CLI skill loaded into context")
	if !asymptoteobserve.ApplyContext(&ev, asymptoteobserve.SystemContextInstructions, asymptoteobserve.SystemContextSourceTranscript, []string{content}) {
		return
	}
	extra := map[string]interface{}{}
	for _, key := range []string{"name", "path", "source", "trigger"} {
		if val := jsonmap.FirstText(record.Data, key); val != "" {
			extra["skill_"+key] = val
		}
	}
	ev.Raw = m.raw(record, extra)
	m.append(record, "skill.invoked", ev)
}

func (m *mapper) consumePostToolContext(record Record, emit bool) {
	if !strings.EqualFold(jsonmap.FirstText(record.Data, "hookType"), "postToolUse") {
		return
	}
	input := jsonmap.FirstMap(record.Data, "input")
	toolResult := jsonmap.FirstMap(input, "toolResult")
	msgs, _ := toolResult["newMessages"].([]interface{})
	for i, item := range msgs {
		msg, _ := item.(map[string]interface{})
		content := jsonmap.FirstTextRaw(msg, "content")
		if !m.rememberContext(record, content) || !emit {
			continue
		}
		ev := m.base(record, "session.context", schema.SeverityInfo, "GitHub Copilot CLI context injected after tool execution")
		if !asymptoteobserve.ApplyContext(&ev, asymptoteobserve.SystemContextInstructions, asymptoteobserve.SystemContextSourceTranscript, []string{content}) {
			continue
		}
		extra := map[string]interface{}{"hook_type": "postToolUse"}
		if toolName := jsonmap.FirstText(input, "toolName", "tool_name"); toolName != "" {
			extra["tool_name"] = toolName
		}
		ev.Raw = m.raw(record, extra)
		m.append(record, "post_tool.context."+strconv.Itoa(i), ev)
	}
}

func (m *mapper) emitPromptAttachments(record Record) {
	items, _ := record.Data["attachments"].([]interface{})
	for i, item := range items {
		att, _ := item.(map[string]interface{})
		filePath := strings.TrimSpace(jsonmap.FirstText(att, "path"))
		mimeType := strings.TrimSpace(jsonmap.FirstText(att, "mimeType", "mime_type"))
		if filePath == "" {
			continue
		}
		data, ok := readBoundedFile(filePath, asymptoteobserve.MaxMediaScanBytes)
		if !ok {
			continue
		}
		media := asymptoteobserve.DecodeMedia(data, mimeType)
		ev := m.base(record, "session.context", schema.SeverityInfo, "GitHub Copilot CLI prompt attachment exposed to the model")
		asymptoteobserve.ApplyAttachedMedia(&ev, asymptoteobserve.SystemContextSourceTranscript, media)
		extra := media.Summary()
		extra["attachment_path"] = filePath
		if name := jsonmap.FirstText(att, "displayName"); name != "" {
			extra["display_name"] = name
		}
		ev.Raw = m.raw(record, extra)
		m.append(record, "prompt.attachment."+strconv.Itoa(i), ev)
	}
}

func viewedMediaText(call toolCall, record Record) (string, []interface{}) {
	res := jsonmap.FirstMap(record.Data, "result")
	binaries, _ := res["binaryResultsForLlm"].([]interface{})
	if len(binaries) == 0 {
		return "", nil
	}
	var texts []string
	var summaries []interface{}
	defaultPath := pathFromCall(call)
	for _, item := range binaries {
		bin, _ := item.(map[string]interface{})
		if len(bin) == 0 {
			continue
		}
		mimeType := strings.TrimSpace(jsonmap.FirstText(bin, "mimeType", "mime_type"))
		filePath := defaultPath
		if filePath == "" {
			desc := jsonmap.FirstText(bin, "description")
			if _, after, ok := strings.Cut(desc, "at path "); ok {
				filePath = strings.TrimSpace(after)
			}
		}
		if filePath == "" {
			continue
		}
		data, ok := readBoundedFile(filePath, asymptoteobserve.MaxMediaScanBytes)
		if !ok {
			continue
		}
		media := asymptoteobserve.DecodeMedia(data, mimeType)
		summaries = append(summaries, media.Summary())
		if media.Text != "" {
			texts = append(texts, media.Text)
		}
	}
	return strings.Join(texts, "\n"), summaries
}

func readBoundedFile(filePath string, limit int64) ([]byte, bool) {
	cleaned := filepath.Clean(filePath)
	if !filepath.IsAbs(cleaned) {
		return nil, false
	}
	f, err := sessionfs.OpenOwned(cleaned)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil || len(data) == 0 {
		return nil, false
	}
	return data, true
}
