package cursorsession

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionfs"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/jsonmap"

	_ "modernc.org/sqlite"
)

const (
	composerDataPrefix = "composerData:"
	composerDataEnd    = "composerData;"
	bubblePrefix       = "bubbleId:"
	contentPrefix      = "composer.content."
	convHeadersPrefix  = "composerConvHeaders:"
)

type Store struct {
	GlobalDBPath string
	ProjectsDir  string
}

func NewStore(globalDBPath, projectsDir string) (*Store, error) {
	if strings.TrimSpace(globalDBPath) == "" {
		globalDBPath = DefaultGlobalDBPath()
	}
	if strings.TrimSpace(projectsDir) == "" {
		projectsDir = DefaultProjectsDir()
	}
	return &Store{GlobalDBPath: globalDBPath, ProjectsDir: projectsDir}, nil
}

func DefaultGlobalDBPath() string {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return ""
	}
	switch runtime.GOOS {
	case "darwin":
		return filepath.Join(home, "Library", "Application Support", "Cursor", "User", "globalStorage", "state.vscdb")
	case "windows":
		if appData := strings.TrimSpace(os.Getenv("APPDATA")); appData != "" {
			return filepath.Join(appData, "Cursor", "User", "globalStorage", "state.vscdb")
		}
		return filepath.Join(home, "AppData", "Roaming", "Cursor", "User", "globalStorage", "state.vscdb")
	default:
		if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
			return filepath.Join(xdg, "Cursor", "User", "globalStorage", "state.vscdb")
		}
		return filepath.Join(home, ".config", "Cursor", "User", "globalStorage", "state.vscdb")
	}
}

func DefaultProjectsDir() string {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return ""
	}
	return filepath.Join(home, ".cursor", "projects")
}

func (s *Store) Exists() bool {
	return fileExists(s.GlobalDBPath) || dirExists(s.ProjectsDir)
}

// List is every trace in both stores, a desktop chat's composer and its agent transcript twin
// alike.
func (s *Store) List() ([]TraceRef, error) {
	return s.list(false)
}

// ListCollected is the traces a sync collects: List without the agent transcripts that are twins
// of a global-storage composer (see withoutTranscriptTwins). Status lists these too, so status and
// sync agree.
func (s *Store) ListCollected() ([]TraceRef, error) {
	return s.list(true)
}

func (s *Store) list(dropTwins bool) ([]TraceRef, error) {
	var refs []TraceRef
	var errs []error
	global, composers, err := s.listGlobalStorage()
	if err != nil {
		errs = append(errs, err)
	}
	refs = append(refs, global...)
	transcripts, err := s.listTranscripts()
	if err != nil {
		errs = append(errs, err)
	}
	if dropTwins {
		transcripts = withoutTranscriptTwins(transcripts, refs, composers)
	}
	refs = append(refs, transcripts...)
	sort.SliceStable(refs, func(i, j int) bool {
		if refs[i].UpdatedAtUnixMS != refs[j].UpdatedAtUnixMS {
			return refs[i].UpdatedAtUnixMS < refs[j].UpdatedAtUnixMS
		}
		return refs[i].ID < refs[j].ID
	})
	return refs, errors.Join(errs...)
}

// withoutTranscriptTwins drops an agent transcript that is the twin of a global-storage composer.
//
// Cursor 3.33 (Grok Build's desktop app) writes each desktop chat, and each subagent one spawns,
// to both stores under one id. Collected from both, the session was recorded twice: once from the
// composer, with its reasoning, tool results and real workspace path, and again from the
// transcript, which has none of those and a workspace decoded from a dash-encoded folder name.
// The composer is kept. Only a subagent's transcript says it is one, so that parent link is
// carried onto the composer kept in its place.
//
// composers holds the composers that are listed or still pending: their headers are known to
// exist (headerLog count > 0) but could not be read this sweep. A pending composer's twin is
// dropped too, or the chat would be recorded from its transcript before its headers are written,
// then again from the composer. A composer this reader can never list keeps its transcript, as
// does a cursor-agent CLI chat, which has no composer.
func withoutTranscriptTwins(transcripts, global []TraceRef, composers map[string]bool) []TraceRef {
	if len(composers) == 0 {
		return transcripts
	}
	listed := make(map[string]int, len(global))
	for i, ref := range global {
		listed[ref.ID] = i
	}
	kept := transcripts[:0:0]
	for _, ref := range transcripts {
		if !composers[ref.ID] {
			kept = append(kept, ref)
			continue
		}
		if i, ok := listed[ref.ID]; ok && ref.RelationshipType != "" {
			global[i].RelatedTo = ref.RelatedTo
			global[i].RelationshipType = ref.RelationshipType
		}
	}
	return kept
}

// listGlobalStorage is the composers with conversation headers, plus the ids of the composers
// that are listed or still pending (see withoutTranscriptTwins).
func (s *Store) listGlobalStorage() ([]TraceRef, map[string]bool, error) {
	if !fileExists(s.GlobalDBPath) {
		return nil, nil, nil
	}
	db, err := sessionsync.OpenSQLite(s.GlobalDBPath, "busy_timeout(1000)")
	if err != nil {
		return nil, nil, fmt.Errorf("open Cursor global storage: %w", err)
	}
	defer db.Close()

	rows, err := db.Query(`SELECT key, value FROM cursorDiskKV WHERE key >= ? AND key < ?`, composerDataPrefix, composerDataEnd)
	if err != nil {
		return nil, nil, fmt.Errorf("read Cursor composers: %w", err)
	}
	defer rows.Close()

	var refs []TraceRef
	var errs []error
	composers := map[string]bool{}
	for rows.Next() {
		var key string
		var value []byte
		if err := rows.Scan(&key, &value); err != nil {
			continue
		}
		id := strings.TrimPrefix(key, composerDataPrefix)
		id = normalizeTraceID(id)
		if id == "" {
			continue
		}
		if len(value) <= 10 {
			continue
		}
		var composer composerData
		if err := json.Unmarshal(value, &composer); err != nil {
			continue
		}
		composer.FullConversationHeadersOnly, err = conversationHeaders(db, id, composer)
		if err != nil {
			composers[id] = true
			errs = append(errs, fmt.Errorf("Cursor composer %s: %w", id, err))
			continue
		}
		if len(composer.FullConversationHeadersOnly) == 0 {
			if log, ok := composer.headerLog(); ok && log.Count > 0 {
				composers[id] = true
			}
			continue
		}
		composers[id] = true
		updated := composer.LastUpdatedAt.Millis
		if updated == 0 {
			updated = composer.CreatedAt.Millis
		}
		preview := composerPreview(composer)
		refs = append(refs, TraceRef{
			ID:              id,
			Kind:            SourceGlobalStorage,
			SourcePath:      "global:" + id,
			Title:           asymptoteobserve.FirstNonEmpty(composer.Name, preview),
			Preview:         preview,
			Workspace:       s.resolveComposerWorkspace(db, id, composer),
			UpdatedAtUnixMS: updated,
			CreatedAtUnixMS: composer.CreatedAt.Millis,
			SizeBytes:       int64(len(value)),
		})
	}
	if err := rows.Err(); err != nil {
		errs = append(errs, fmt.Errorf("read Cursor composers: %w", err))
	}
	return refs, composers, errors.Join(errs...)
}

func (s *Store) listTranscripts() ([]TraceRef, error) {
	if !dirExists(s.ProjectsDir) {
		return nil, nil
	}
	projectDirs, err := sessionfs.ReadDir(s.ProjectsDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read Cursor projects directory: %w", err)
	}
	var refs []TraceRef
	for _, project := range projectDirs {
		if !project.IsDir() {
			continue
		}
		projectPath := filepath.Join(s.ProjectsDir, project.Name())
		transcriptDir := filepath.Join(projectPath, "agent-transcripts")
		for _, entry := range listTranscriptFiles(transcriptDir) {
			preview := transcriptPreview(entry.Path)
			refs = append(refs, TraceRef{
				ID:               normalizeTraceID(entry.TraceID),
				Kind:             SourceTranscript,
				SourcePath:       entry.Path,
				Title:            asymptoteobserve.FirstNonEmpty(preview, "Cursor session "+shortID(entry.TraceID)),
				Preview:          preview,
				Workspace:        resolveDashEncodedProjectDirectory(project.Name()),
				UpdatedAtUnixMS:  entry.Info.ModTime().UnixMilli(),
				CreatedAtUnixMS:  birthUnixMS(entry.Path, entry.Info.ModTime().UnixMilli()),
				SizeBytes:        entry.Info.Size(),
				RelatedTo:        entry.RelatedTo,
				RelationshipType: entry.RelationshipType,
			})
		}
	}
	return refs, nil
}

type transcriptEntry struct {
	TraceID          string
	Path             string
	Info             os.FileInfo
	RelatedTo        string
	RelationshipType string
}

func listTranscriptFiles(dir string) []transcriptEntry {
	entries, err := sessionfs.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []transcriptEntry
	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if info.Mode().IsRegular() && isTranscriptFilename(entry.Name()) {
			out = append(out, transcriptEntry{TraceID: traceIDFromFilename(entry.Name()), Path: path, Info: info})
			continue
		}
		if !entry.IsDir() {
			continue
		}
		children, err := sessionfs.ReadDir(path)
		if err == nil {
			for _, child := range children {
				childPath := filepath.Join(path, child.Name())
				childInfo, err := child.Info()
				if err == nil && childInfo.Mode().IsRegular() && isTranscriptFilename(child.Name()) {
					out = append(out, transcriptEntry{TraceID: traceIDFromFilename(child.Name()), Path: childPath, Info: childInfo})
				}
			}
		}
		out = append(out, listSubagentTranscriptEntries(filepath.Join(path, "subagents"), normalizeTraceID(entry.Name()))...)
	}
	return out
}

func listSubagentTranscriptEntries(dir, parentID string) []transcriptEntry {
	entries, err := sessionfs.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []transcriptEntry
	for _, entry := range entries {
		if !isTranscriptFilename(entry.Name()) {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		out = append(out, transcriptEntry{
			TraceID:          traceIDFromFilename(entry.Name()),
			Path:             path,
			Info:             info,
			RelatedTo:        parentID,
			RelationshipType: "subagent",
		})
	}
	return out
}

func (s *Store) Read(ref TraceRef) ([]Record, error) {
	switch ref.Kind {
	case SourceGlobalStorage:
		return s.readGlobalStorage(ref)
	case SourceTranscript:
		return s.readTranscript(ref)
	default:
		return nil, nil
	}
}

// conversationHeaders is the composer's conversation headers, in order. Composers written before
// Cursor 3.33 hold them inline; later ones leave fullConversationHeadersOnly empty and page them
// into composerConvHeaders keys whose zero-padded chunk suffix sorts in order, with headerLog
// saying how many chunks and headers are current. Only those are read: a key past ChunkCount or a
// header past Count is a leftover of a longer earlier generation of the conversation. A failed
// read of those keys is an error, not an empty conversation.
func conversationHeaders(db *sql.DB, id string, composer composerData) ([]conversationHeader, error) {
	log, ok := composer.headerLog()
	if len(composer.FullConversationHeadersOnly) > 0 || !ok || log.Count <= 0 || log.ChunkCount <= 0 {
		return composer.FullConversationHeadersOnly, nil
	}
	prefix := convHeadersPrefix + id + ":"
	rows, err := db.Query(`SELECT value FROM cursorDiskKV WHERE key >= ? AND key < ? ORDER BY key LIMIT ?`, prefix, convHeadersPrefix+id+";", log.ChunkCount)
	if err != nil {
		return nil, fmt.Errorf("read conversation headers: %w", err)
	}
	defer rows.Close()
	var headers []conversationHeader
	for rows.Next() {
		var value []byte
		if rows.Scan(&value) != nil {
			continue
		}
		var chunk []conversationHeader
		if json.Unmarshal(value, &chunk) != nil {
			continue
		}
		headers = append(headers, chunk...)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read conversation headers: %w", err)
	}
	if len(headers) > log.Count {
		headers = headers[:log.Count]
	}
	return headers, nil
}

func (s *Store) readGlobalStorage(ref TraceRef) ([]Record, error) {
	db, err := sessionsync.OpenSQLite(s.GlobalDBPath, "busy_timeout(1000)")
	if err != nil {
		return nil, fmt.Errorf("open Cursor global storage: %w", err)
	}
	defer db.Close()
	id := strings.TrimPrefix(ref.SourcePath, "global:")
	if id == "" {
		id = ref.ID
	}
	var raw []byte
	if err := db.QueryRow(`SELECT value FROM cursorDiskKV WHERE key = ?`, composerDataPrefix+id).Scan(&raw); err != nil {
		return nil, err
	}
	var composer composerData
	if err := json.Unmarshal(raw, &composer); err != nil {
		return nil, err
	}
	composer.FullConversationHeadersOnly, err = conversationHeaders(db, id, composer)
	if err != nil {
		return nil, err
	}
	records := make([]Record, 0, len(composer.FullConversationHeadersOnly))
	model := ""
	if composer.ModelConfig != nil {
		model = composer.ModelConfig.ModelName
	}
	order := 1
	for _, header := range composer.FullConversationHeadersOnly {
		bubble, ok := readBubble(db, id, header.BubbleID)
		if !ok {
			continue
		}
		ts := bubble.CreatedAt.Millis
		duration := bubble.TurnDurationMS
		used, limit := contextFromAny(bubble, bubble.Context)
		switch bubble.Type {
		case 1:
			if strings.TrimSpace(bubble.Text) != "" {
				records = append(records, Record{Order: order, NativeID: header.BubbleID, Type: "user_message", TimestampMS: ts, ContextUsedTokens: used, ContextLimitTokens: limit, Content: bubble.Text})
				order++
			}
		case 2:
			for i, block := range bubble.AllThinkingBlocks {
				if strings.TrimSpace(block.Thinking) == "" {
					continue
				}
				records = append(records, Record{Order: order, NativeID: fmt.Sprintf("%s:thinking:%d", header.BubbleID, i), Type: "agent_thinking", TimestampMS: ts, DurationMS: duration, ContextUsedTokens: used, ContextLimitTokens: limit, Content: block.Thinking})
				order++
			}
			if bubble.Thinking != nil && strings.TrimSpace(bubble.Thinking.Text) != "" {
				records = append(records, Record{Order: order, NativeID: header.BubbleID + ":thinking", Type: "agent_thinking", TimestampMS: ts, DurationMS: bubble.ThinkingDurationMS, ContextUsedTokens: used, ContextLimitTokens: limit, Content: bubble.Thinking.Text})
				order++
			}
			if bubble.ToolFormerData != nil {
				callID := fmt.Sprintf("%s:tool", header.BubbleID)
				args := decodeArgs(bubble.ToolFormerData.Params)
				if bubble.ToolFormerData.Name == "edit_file_v2" {
					args = s.enrichEditFileV2Args(db, args, bubble.ToolFormerData.Result)
				}
				records = append(records, Record{Order: order, NativeID: header.BubbleID + ":tool_call", Type: "tool_call", TimestampMS: ts, DurationMS: duration, ContextUsedTokens: used, ContextLimitTokens: limit, CallID: callID, ToolName: asymptoteobserve.FirstNonEmpty(bubble.ToolFormerData.Name, "unknown_tool"), Args: args})
				order++
				if output := formatToolFormerResult(bubble.ToolFormerData); output != "" {
					status := "success"
					if bubble.ToolFormerData.Status == "error" {
						status = "error"
					}
					records = append(records, Record{Order: order, NativeID: header.BubbleID + ":tool_result", Type: "tool_result", TimestampMS: ts, DurationMS: duration, ContextUsedTokens: used, ContextLimitTokens: limit, CallID: callID, ToolName: asymptoteobserve.FirstNonEmpty(bubble.ToolFormerData.Name, "unknown_tool"), Args: args, Output: output, Status: status})
					order++
				}
			} else if strings.TrimSpace(bubble.Text) != "" {
				records = append(records, Record{Order: order, NativeID: header.BubbleID, Type: "agent_text", TimestampMS: ts, DurationMS: duration, ContextUsedTokens: used, ContextLimitTokens: limit, Content: bubble.Text, Model: model})
				order++
			}
			if bubble.ErrorDetails != nil && strings.TrimSpace(bubble.ErrorDetails.Message) != "" {
				msg := bubble.ErrorDetails.Message
				if strings.TrimSpace(bubble.ErrorDetails.Title) != "" {
					msg = bubble.ErrorDetails.Title + ": " + msg
				}
				records = append(records, Record{Order: order, NativeID: header.BubbleID + ":error", Type: "error", TimestampMS: ts, DurationMS: duration, ContextUsedTokens: used, ContextLimitTokens: limit, Content: msg})
				order++
			}
		}
	}
	if summary := compactionSummary(composer); summary != nil {
		used, limit := contextFromAny(composer, composer.Context, summary)
		records = append(records, Record{Order: 0, NativeID: "compaction:" + jsonmap.String(summary["compacted_through_id"]), Type: "system_event", Subtype: "compaction", TimestampMS: ref.UpdatedAtUnixMS, ContextUsedTokens: used, ContextLimitTokens: limit, Data: summary})
	}
	return records, nil
}

func readBubble(db *sql.DB, composerID, bubbleID string) (bubbleData, bool) {
	var raw []byte
	err := db.QueryRow(`SELECT value FROM cursorDiskKV WHERE key = ?`, bubblePrefix+composerID+":"+bubbleID).Scan(&raw)
	if err != nil {
		return bubbleData{}, false
	}
	var bubble bubbleData
	if err := json.Unmarshal(raw, &bubble); err != nil {
		return bubbleData{}, false
	}
	return bubble, true
}

func (s *Store) readTranscript(ref TraceRef) ([]Record, error) {
	data, err := sessionfs.ReadFile(ref.SourcePath)
	if err != nil {
		return nil, err
	}
	records := parseTranscriptRecords(data)
	out := make([]Record, 0, len(records))
	order := 1
	pending := map[string]Record{}
	for i, rec := range records {
		ts := parseTranscriptTimestamp(rec, ref.UpdatedAtUnixMS)
		model := asymptoteobserve.FirstNonEmpty(pickString(rec, "modelId", "model", "newModel"), pickNestedString(rec, "data", "model"), pickNestedString(rec, "data", "modelId"))
		typ := strings.ToLower(pickString(rec, "type"))
		role := normalizeRole(pickString(rec, "role"))
		baseID := asymptoteobserve.FirstNonEmpty(pickString(rec, "id"), fmt.Sprintf("entry-%d", i+1))
		used, limit := contextFromAny(rec, rec["data"], rec["message"])
		before := len(out)
		switch {
		case typ == "message":
			msg := asMap(rec["message"])
			if msg == nil {
				msg = map[string]interface{}{
					"role":    role,
					"text":    asymptoteobserve.FirstNonBlank(pickString(rec, "text"), stringFrom(rec["message"])),
					"content": rec["content"],
					"model":   model,
				}
			}
			order = appendTranscriptMessage(outPtr(&out), pending, msg, baseID, ts, role, model, order)
		case typ == "user_message":
			msg := map[string]interface{}{"role": "user", "text": asymptoteobserve.FirstNonBlank(pickString(rec, "text"), stringFrom(rec["message"])), "content": rec["content"]}
			order = appendTranscriptMessage(outPtr(&out), pending, msg, baseID, ts, "user", model, order)
		case typ == "tool_call" || typ == "tool_use" || typ == "function_call":
			call := asMap(firstNonNil(rec["toolCall"], rec["functionCall"], rec["data"], rec))
			r := transcriptToolCall(call, baseID, ts, order)
			pending[r.CallID] = r
			out = append(out, r)
			order++
		case typ == "tool_result" || typ == "tool_output" || typ == "function_call_output":
			result := asMap(firstNonNil(rec["toolResult"], rec["functionResult"], rec["data"], rec))
			r := transcriptToolResult(result, baseID, ts, order, pending)
			out = append(out, r)
			order++
		}
		if len(out) == before && role != "" {
			order = appendTranscriptMessage(outPtr(&out), pending, rec, baseID, ts, role, model, order)
		}
		if used > 0 || limit > 0 {
			for idx := before; idx < len(out); idx++ {
				if out[idx].ContextUsedTokens == 0 {
					out[idx].ContextUsedTokens = used
				}
				if out[idx].ContextLimitTokens == 0 {
					out[idx].ContextLimitTokens = limit
				}
			}
		}
	}
	return out, nil
}

func fileExists(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	info, err := sessionfs.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

func dirExists(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	info, err := sessionfs.Stat(path)
	return err == nil && info.IsDir()
}
