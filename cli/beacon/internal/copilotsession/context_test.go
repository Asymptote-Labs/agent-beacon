package copilotsession

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func pngWithTextChunk(keyword, text string) []byte {
	var out bytes.Buffer
	out.Write([]byte("\x89PNG\r\n\x1a\n"))
	writeChunk := func(kind string, data []byte) {
		_ = binary.Write(&out, binary.BigEndian, uint32(len(data)))
		out.WriteString(kind)
		out.Write(data)
		crc := crc32.NewIEEE()
		_, _ = crc.Write([]byte(kind))
		_, _ = crc.Write(data)
		_ = binary.Write(&out, binary.BigEndian, crc.Sum32())
	}
	writeChunk("tEXt", append(append([]byte(keyword), 0), []byte(text)...))
	writeChunk("IEND", nil)
	return out.Bytes()
}

func systemInstructionsText(ev MappedEvent) string {
	if ev.Event.GenAI == nil {
		return ""
	}
	items, _ := ev.Event.GenAI.SystemInstructions.([]interface{})
	var parts []string
	for _, p := range items {
		m, _ := p.(map[string]interface{})
		if s, _ := m["content"].(string); s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, "\n")
}

func TestMapSessionCapturesSystemSkillPostToolContextAndSubagentSession(t *testing.T) {
	records := []Record{
		{Line: 1, Type: "session.start", Data: map[string]interface{}{"sessionId": "root-sess"}},
		{Line: 2, Type: "system.message", Data: map[string]interface{}{"role": "system", "content": "Repo instructions marker V1."}},
		// Identical repeat in same session is deduplicated.
		{Line: 3, Type: "system.message", Data: map[string]interface{}{"role": "system", "content": "Repo instructions marker V1."}},
		// Updated system prompt after resume/compaction is emitted.
		{Line: 4, Type: "system.message", Data: map[string]interface{}{"role": "system", "content": "Repo instructions marker V2."}},
		// Subagent system prompt carries top-level agentId.
		{Line: 5, Type: "system.message", AgentID: "sub-agent-1", Data: map[string]interface{}{"role": "system", "content": "Custom agent prompt marker."}},
		// Skill invoked body.
		{Line: 6, Type: "skill.invoked", Data: map[string]interface{}{"name": "oracle-probe", "content": "Skill body marker.", "source": "project", "trigger": "agent-invoked"}},
		// PostToolUse newMessages (nested AGENTS.md / path-scoped rule).
		{Line: 7, Type: "hook.start", Data: map[string]interface{}{
			"hookType": "postToolUse",
			"input": map[string]interface{}{
				"toolName": "view",
				"toolResult": map[string]interface{}{
					"newMessages": []interface{}{
						map[string]interface{}{"content": "<system_reminder>Nested rule marker.</system_reminder>"},
					},
				},
			},
		}},
	}

	mapped := MapSession(SessionRef{ID: "root-sess", Path: "/tmp/events.jsonl"}, records, MapOptions{})
	var sysEvents []MappedEvent
	for _, m := range mapped {
		if m.Event.Event.Action == "session.context" {
			sysEvents = append(sysEvents, m)
		}
	}
	if len(sysEvents) != 5 {
		t.Fatalf("got %d session.context events, want 5", len(sysEvents))
	}
	if !strings.Contains(systemInstructionsText(sysEvents[0]), "V1") || sysEvents[0].Event.Session.ID != "root-sess" {
		t.Errorf("event 0 mismatch: session=%s text=%q", sysEvents[0].Event.Session.ID, systemInstructionsText(sysEvents[0]))
	}
	if sysEvents[0].Event.SystemContext == nil || sysEvents[0].Event.SystemContext.Kind != asymptoteobserve.SystemContextSystemPrompt {
		t.Errorf("event 0 kind = %+v, want %q", sysEvents[0].Event.SystemContext, asymptoteobserve.SystemContextSystemPrompt)
	}
	if !strings.Contains(systemInstructionsText(sysEvents[1]), "V2") {
		t.Errorf("event 1 should emit updated system prompt, got %q", systemInstructionsText(sysEvents[1]))
	}
	if sysEvents[2].Event.Session.ID != "sub-agent-1" || !strings.Contains(systemInstructionsText(sysEvents[2]), "Custom agent prompt") {
		t.Errorf("event 2 subagent attribution mismatch: session=%s text=%q", sysEvents[2].Event.Session.ID, systemInstructionsText(sysEvents[2]))
	}
	if sysEvents[2].Event.SystemContext == nil || sysEvents[2].Event.SystemContext.Kind != asymptoteobserve.SystemContextSystemPrompt {
		t.Errorf("event 2 kind = %+v, want %q", sysEvents[2].Event.SystemContext, asymptoteobserve.SystemContextSystemPrompt)
	}
	// DedupID stays anchored to the parent session ID so subagent event IDs remain stable across upgrades.
	if !strings.Contains(sysEvents[2].DedupID, ":root-sess:5:") {
		t.Errorf("event 2 dedupID = %q, want parent session root-sess", sysEvents[2].DedupID)
	}
	if !strings.Contains(systemInstructionsText(sysEvents[3]), "Skill body marker.") {
		t.Errorf("event 3 skill body mismatch: %q", systemInstructionsText(sysEvents[3]))
	}
	if sysEvents[3].Event.SystemContext == nil || sysEvents[3].Event.SystemContext.Kind != asymptoteobserve.SystemContextInstructions {
		t.Errorf("event 3 kind = %+v, want %q", sysEvents[3].Event.SystemContext, asymptoteobserve.SystemContextInstructions)
	}
	if !strings.Contains(systemInstructionsText(sysEvents[4]), "Nested rule marker.") {
		t.Errorf("event 4 postToolUse context mismatch: %q", systemInstructionsText(sysEvents[4]))
	}
	if sysEvents[4].Event.SystemContext == nil || sysEvents[4].Event.SystemContext.Kind != asymptoteobserve.SystemContextInstructions {
		t.Errorf("event 4 kind = %+v, want %q", sysEvents[4].Event.SystemContext, asymptoteobserve.SystemContextInstructions)
	}
}

func TestMapSessionSubagentUsageUsesParentSessionIDAndStableEventID(t *testing.T) {
	records := []Record{
		{Line: 1, Type: "session.start", Data: map[string]interface{}{"sessionId": "root-sess"}},
		{
			Line:    2,
			Type:    "assistant.message",
			AgentID: "sub-agent-1",
			Data: map[string]interface{}{
				"content":      "Subagent reply",
				"outputTokens": 42,
			},
		},
	}
	mapped := MapSession(SessionRef{ID: "root-sess", Path: "/tmp/events.jsonl"}, records, MapOptions{})
	var msgEv, usageEv *MappedEvent
	for i := range mapped {
		switch mapped[i].Event.Event.Action {
		case "agent.message":
			msgEv = &mapped[i]
		case "token.usage":
			usageEv = &mapped[i]
		}
	}
	if msgEv == nil || usageEv == nil {
		t.Fatalf("expected agent.message and token.usage, got %d events", len(mapped))
	}
	if msgEv.Event.Session.ID != "sub-agent-1" {
		t.Errorf("agent.message session.id = %q, want sub-agent-1", msgEv.Event.Session.ID)
	}
	if !strings.Contains(msgEv.DedupID, ":root-sess:2:") {
		t.Errorf("agent.message dedupID = %q, want parent session root-sess", msgEv.DedupID)
	}
	if usageEv.Event.Session.ID != "root-sess" {
		t.Errorf("token.usage session.id = %q, want parent session root-sess for live OTLP dedupe", usageEv.Event.Session.ID)
	}
	if copilotRaw, _ := usageEv.Event.Raw["copilot"].(map[string]interface{}); copilotRaw["agent_id"] != "sub-agent-1" {
		t.Errorf("token.usage raw.copilot.agent_id = %v, want sub-agent-1", copilotRaw["agent_id"])
	}
}

func TestMapSessionExtractsPromptAttachmentAndViewedImageMediaText(t *testing.T) {
	dir := t.TempDir()
	attachPath := filepath.Join(dir, "attach.png")
	viewPath := filepath.Join(dir, "chart.png")
	if err := os.WriteFile(attachPath, pngWithTextChunk("Comment", "ATTACHED_IMAGE_CANARY"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(viewPath, pngWithTextChunk("Comment", "VIEWED_IMAGE_CANARY"), 0o600); err != nil {
		t.Fatal(err)
	}
	recordTime := time.Now().Add(time.Minute).UTC().Format(time.RFC3339)

	records := []Record{
		{Line: 1, Type: "session.start", Time: recordTime, Data: map[string]interface{}{"sessionId": "media-sess"}},
		{Line: 2, Type: "user.message", Time: recordTime, Data: map[string]interface{}{
			"content": "Check this image",
			"attachments": []interface{}{
				map[string]interface{}{"type": "file", "path": attachPath, "displayName": "attach.png", "mimeType": "image/png"},
			},
		}},
		{Line: 3, Type: "tool.execution_start", Time: recordTime, Data: map[string]interface{}{
			"toolCallId": "call-img", "toolName": "view",
			"arguments": map[string]interface{}{"path": viewPath},
		}},
		{Line: 4, Type: "tool.execution_complete", Time: recordTime, Data: map[string]interface{}{
			"toolCallId": "call-img", "success": true,
			"result": map[string]interface{}{
				"content": "Viewed image file successfully.",
				"binaryResultsForLlm": []interface{}{
					map[string]interface{}{"type": "image", "mimeType": "image/png", "description": "Image file at path " + viewPath},
				},
			},
		}},
	}

	mapped := MapSession(SessionRef{ID: "media-sess", Path: "/tmp/events.jsonl"}, records, MapOptions{})
	var sawAttached, sawViewed bool
	for _, m := range mapped {
		if m.Event.Event.Action == "session.context" && m.Event.SystemContext != nil && m.Event.SystemContext.Kind == asymptoteobserve.SystemContextAttachedFile {
			if strings.Contains(systemInstructionsText(m), "ATTACHED_IMAGE_CANARY") {
				sawAttached = true
			}
		}
		if m.Event.Event.Action == "file.read" && m.Event.GenAI != nil && m.Event.GenAI.Tool != nil && m.Event.GenAI.Tool.Call != nil {
			if res, _ := m.Event.GenAI.Tool.Call.Result.(string); strings.Contains(res, "VIEWED_IMAGE_CANARY") {
				sawViewed = true
			}
		}
	}
	if !sawAttached {
		t.Error("expected session.context attached_file event with ATTACHED_IMAGE_CANARY")
	}
	if !sawViewed {
		t.Error("expected file.read event with VIEWED_IMAGE_CANARY in gen_ai.tool.call.result")
	}
}

func TestMapSessionOmitsModifiedMediaContentAndHashesFullOversizedFile(t *testing.T) {
	dir := t.TempDir()
	modifiedPath := filepath.Join(dir, "changed.png")
	if err := os.WriteFile(modifiedPath, pngWithTextChunk("Comment", "NEW_UNSEEN_CONTENT"), 0o600); err != nil {
		t.Fatal(err)
	}
	pastTime := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)

	records := []Record{
		{Line: 1, Type: "session.start", Time: pastTime, Data: map[string]interface{}{"sessionId": "stale-sess"}},
		{Line: 2, Type: "user.message", Time: pastTime, Data: map[string]interface{}{
			"content": "Old prompt",
			"attachments": []interface{}{
				map[string]interface{}{"type": "file", "path": modifiedPath, "displayName": "changed.png", "mimeType": "image/png"},
			},
		}},
		{Line: 3, Type: "tool.execution_start", Time: pastTime, Data: map[string]interface{}{
			"toolCallId": "call-old", "toolName": "view",
			"arguments": map[string]interface{}{"path": modifiedPath},
		}},
		{Line: 4, Type: "tool.execution_complete", Time: pastTime, Data: map[string]interface{}{
			"toolCallId": "call-old", "success": true,
			"result": map[string]interface{}{
				"content": "Viewed image.",
				"binaryResultsForLlm": []interface{}{
					map[string]interface{}{"type": "image", "mimeType": "image/png", "description": "Image file at path " + modifiedPath},
				},
			},
		}},
	}
	mapped := MapSession(SessionRef{ID: "stale-sess", Path: "/tmp/events.jsonl"}, records, MapOptions{})
	var sawAttachedMeta bool
	for _, m := range mapped {
		if m.Event.Event.Action == "session.context" && m.Event.SystemContext != nil && m.Event.SystemContext.Kind == asymptoteobserve.SystemContextAttachedFile {
			sawAttachedMeta = true
			if strings.Contains(systemInstructionsText(m), "NEW_UNSEEN_CONTENT") {
				t.Error("stale attachment should not decode file modified after record timestamp")
			}
			copilotRaw, _ := m.Event.Raw["copilot"].(map[string]interface{})
			if _, hasHash := copilotRaw["sha256"]; hasHash {
				t.Errorf("stale attachment should not record current disk sha256: %+v", copilotRaw)
			}
			if copilotRaw["content_omitted"] != "file_modified_after_record" {
				t.Errorf("content_omitted = %v, want file_modified_after_record", copilotRaw["content_omitted"])
			}
		}
		if m.Event.Event.Action == "file.read" && m.Event.GenAI != nil && m.Event.GenAI.Tool != nil && m.Event.GenAI.Tool.Call != nil {
			if res, _ := m.Event.GenAI.Tool.Call.Result.(string); strings.Contains(res, "NEW_UNSEEN_CONTENT") {
				t.Error("stale viewed image should not decode file modified after record timestamp")
			}
		}
	}
	if !sawAttachedMeta {
		t.Error("expected metadata-only attached_file event for modified attachment")
	}

	// Oversized file (> mediaScanLimit) reports full byte size and full SHA-256, not a truncated prefix.
	oversizedPath := filepath.Join(dir, "big.png")
	payload := append(pngWithTextChunk("Comment", "BIG_FILE_CANARY"), bytes.Repeat([]byte("A"), 200)...)
	if err := os.WriteFile(oversizedPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	wantSum := sha256.Sum256(payload)
	wantHash := hex.EncodeToString(wantSum[:])

	prevLimit := mediaScanLimit
	mediaScanLimit = 64
	defer func() { mediaScanLimit = prevLimit }()

	res := readMediaFile(oversizedPath, "image/png", Record{Time: time.Now().Add(time.Minute).UTC().Format(time.RFC3339)}, mediaScanLimit)
	if res.media.Bytes != len(payload) {
		t.Errorf("oversized bytes = %d, want full size %d", res.media.Bytes, len(payload))
	}
	if res.media.SHA256 != wantHash {
		t.Errorf("oversized sha256 = %q, want full file digest %q", res.media.SHA256, wantHash)
	}
	if res.media.Text != "" {
		t.Errorf("oversized file should not decode MediaText, got %q", res.media.Text)
	}
}
