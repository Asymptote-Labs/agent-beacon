package copilotsession

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionfs"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/jsonmap"
)

// mediaScanLimit is the byte limit below which media files are read into memory for text
// extraction. Tests override it to exercise oversized files without allocating 32 MiB on disk.
var mediaScanLimit int64 = asymptoteobserve.MaxMediaScanBytes

// maxMediaHashBytes caps streaming SHA-256 of oversized media files so a multi-gigabyte
// attachment does not stall session sync; larger files report their real size without a digest.
const maxMediaHashBytes int64 = 256 << 20

func (m *mapper) parentSessionID() string {
	return asymptoteobserve.FirstNonEmpty(m.session.ID, m.ref.ID)
}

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
	ev := m.base(record, "session.context", schema.SeverityInfo, "GitHub Copilot CLI system prompt exposed to the model")
	if !asymptoteobserve.ApplyContext(&ev, asymptoteobserve.SystemContextSystemPrompt, asymptoteobserve.SystemContextSourceTranscript, []string{content}) {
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
		res := readMediaFile(filePath, mimeType, record, mediaScanLimit)
		ev := m.base(record, "session.context", schema.SeverityInfo, "GitHub Copilot CLI prompt attachment exposed to the model")
		asymptoteobserve.ApplyAttachedMedia(&ev, asymptoteobserve.SystemContextSourceTranscript, res.media)
		extra := res.summary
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
		fileRes := readMediaFile(filePath, mimeType, record, mediaScanLimit)
		if len(fileRes.summary) > 0 {
			summaries = append(summaries, fileRes.summary)
		}
		if fileRes.media.Text != "" {
			texts = append(texts, fileRes.media.Text)
		}
	}
	return strings.Join(texts, "\n"), summaries
}

type mediaReadResult struct {
	media   asymptoteobserve.Media
	summary map[string]interface{}
}

func recordTimestamp(record Record) (time.Time, bool) {
	at := record.Time
	if strings.TrimSpace(record.OccurredAt) != "" {
		at = record.OccurredAt
	}
	return asymptoteobserve.ParseAnyTimestamp(at)
}

func metadataOnlyMedia(mimeType, reason string) mediaReadResult {
	summary := map[string]interface{}{}
	if mimeType != "" {
		summary["media_type"] = mimeType
	}
	if reason != "" {
		summary["content_omitted"] = reason
	}
	return mediaReadResult{
		media:   asymptoteobserve.Media{MediaType: mimeType},
		summary: summary,
	}
}

// readMediaFile reads a referenced media file only when its mtime proves it has not been modified
// since the journal record was written. Files larger than scanLimit are never truncated into
// DecodeMedia: instead their full size and streamed SHA-256 (up to maxMediaHashBytes) are
// reported with no extracted text.
func readMediaFile(filePath, mimeType string, record Record, scanLimit int64) mediaReadResult {
	mimeType = strings.TrimSpace(mimeType)
	recordTS, hasRecordTS := recordTimestamp(record)
	if !hasRecordTS {
		return metadataOnlyMedia(mimeType, "unverified_mtime")
	}
	cleaned := filepath.Clean(filePath)
	if !filepath.IsAbs(cleaned) {
		return metadataOnlyMedia(mimeType, "non_absolute_path")
	}
	f, err := sessionfs.OpenOwned(cleaned)
	if err != nil {
		return metadataOnlyMedia(mimeType, "file_unreadable")
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 {
		return metadataOnlyMedia(mimeType, "file_unreadable")
	}
	if info.ModTime().After(recordTS) {
		return metadataOnlyMedia(mimeType, "file_modified_after_record")
	}

	if info.Size() <= scanLimit {
		data, err := io.ReadAll(io.LimitReader(f, scanLimit+1))
		if err != nil || len(data) == 0 {
			return metadataOnlyMedia(mimeType, "file_unreadable")
		}
		if int64(len(data)) <= scanLimit {
			media := asymptoteobserve.DecodeMedia(data, mimeType)
			return mediaReadResult{media: media, summary: media.Summary()}
		}
		// File grew past scanLimit during read; finish streaming its real size and digest.
		h := sha256.New()
		_, _ = h.Write(data)
		extra, err := io.Copy(h, io.LimitReader(f, maxMediaHashBytes-int64(len(data))+1))
		if err != nil {
			return metadataOnlyMedia(mimeType, "file_unreadable")
		}
		total := int64(len(data)) + extra
		if total > maxMediaHashBytes {
			summary := map[string]interface{}{"bytes": info.Size(), "truncated": true}
			if mimeType != "" {
				summary["media_type"] = mimeType
			}
			return mediaReadResult{media: asymptoteobserve.Media{MediaType: mimeType}, summary: summary}
		}
		media := asymptoteobserve.Media{
			MediaType: mimeType,
			Bytes:     int(total),
			SHA256:    hex.EncodeToString(h.Sum(nil)),
		}
		return mediaReadResult{media: media, summary: media.Summary()}
	}

	// File exceeds scanLimit: never hash or report only a prefix. Stream the whole file for its
	// real size and digest when within maxMediaHashBytes; otherwise report real size + truncated.
	if info.Size() > maxMediaHashBytes {
		summary := map[string]interface{}{"bytes": info.Size(), "truncated": true}
		if mimeType != "" {
			summary["media_type"] = mimeType
		}
		return mediaReadResult{media: asymptoteobserve.Media{MediaType: mimeType}, summary: summary}
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxMediaHashBytes+1))
	if err != nil || n == 0 {
		return metadataOnlyMedia(mimeType, "file_unreadable")
	}
	if n > maxMediaHashBytes {
		summary := map[string]interface{}{"bytes": info.Size(), "truncated": true}
		if mimeType != "" {
			summary["media_type"] = mimeType
		}
		return mediaReadResult{media: asymptoteobserve.Media{MediaType: mimeType}, summary: summary}
	}
	media := asymptoteobserve.Media{
		MediaType: mimeType,
		Bytes:     int(n),
		SHA256:    hex.EncodeToString(h.Sum(nil)),
	}
	return mediaReadResult{media: media, summary: media.Summary()}
}
