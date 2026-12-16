package copilotsession

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	if !strings.Contains(systemInstructionsText(sysEvents[1]), "V2") {
		t.Errorf("event 1 should emit updated system prompt, got %q", systemInstructionsText(sysEvents[1]))
	}
	if sysEvents[2].Event.Session.ID != "sub-agent-1" || !strings.Contains(systemInstructionsText(sysEvents[2]), "Custom agent prompt") {
		t.Errorf("event 2 subagent attribution mismatch: session=%s text=%q", sysEvents[2].Event.Session.ID, systemInstructionsText(sysEvents[2]))
	}
	if !strings.Contains(systemInstructionsText(sysEvents[3]), "Skill body marker.") {
		t.Errorf("event 3 skill body mismatch: %q", systemInstructionsText(sysEvents[3]))
	}
	if !strings.Contains(systemInstructionsText(sysEvents[4]), "Nested rule marker.") {
		t.Errorf("event 4 postToolUse context mismatch: %q", systemInstructionsText(sysEvents[4]))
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

	records := []Record{
		{Line: 1, Type: "session.start", Data: map[string]interface{}{"sessionId": "media-sess"}},
		{Line: 2, Type: "user.message", Data: map[string]interface{}{
			"content": "Check this image",
			"attachments": []interface{}{
				map[string]interface{}{"type": "file", "path": attachPath, "displayName": "attach.png", "mimeType": "image/png"},
			},
		}},
		{Line: 3, Type: "tool.execution_start", Data: map[string]interface{}{
			"toolCallId": "call-img", "toolName": "view",
			"arguments": map[string]interface{}{"path": viewPath},
		}},
		{Line: 4, Type: "tool.execution_complete", Data: map[string]interface{}{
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
