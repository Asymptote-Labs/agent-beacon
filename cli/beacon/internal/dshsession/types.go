// Package dshsession reads DeepSeek Harness' native session store and maps it
// into Beacon endpoint events.
package dshsession

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
)

const (
	Harness      = asymptoteobserve.HarnessDeepSeek
	StateVersion = 1

	// SessionFileZstd and SessionFileJSON are the unversioned spellings, kept for
	// fixtures and for callers that write a record file by hand. What DSH itself
	// writes carries the session *format* version -- session.v3.jsonl.zstd -- so
	// discovery matches the shape (sessionFileName) rather than these strings.
	SessionFileZstd = "session.jsonl.zstd"
	SessionFileJSON = "session.jsonl"

	MaxFiles       = 15000
	MaxDirectories = 4000
	MaxLineBytes   = 8 * 1024 * 1024
)

// sessionFileName matches the name DSH gives a session record file:
//
//	session.jsonl
//	session.jsonl.zstd
//	session.v3.jsonl
//	session.v3.jsonl.zstd
//
// The optional `vN` segment is the session format version, and it is part of the
// filename the store writes. Discovery compared the name for equality against the
// two unversioned constants above, so a store full of `session.v3.jsonl.zstd`
// yielded no sessions at all -- and returned that as success with an empty list,
// which is the part that made it a silent failure rather than a visible error.
//
// The version stays optional and unconstrained: a store written by a future DSH
// should still be discovered, and a record is validated by the decoder rather than
// by the name of the file holding it.
var sessionFileName = regexp.MustCompile(`^session(?:\.v[0-9]+)?\.jsonl(?:\.zstd)?$`)

// classifySessionFile reports whether a directory entry names a session record
// file, and whether its contents are zstd-compressed.
func classifySessionFile(name string) (compressed bool, ok bool) {
	if !sessionFileName.MatchString(name) {
		return false, false
	}
	return strings.HasSuffix(name, ".zstd"), true
}

type Record struct {
	Line   int
	Kind   string
	TimeMS int64
	Data   map[string]interface{}
	Raw    json.RawMessage
	// SurfaceReplace reports a message event that replaces earlier surface nodes rather than
	// appending one (`surfaceOp: {op: "replace", ...}`). Compaction writes these: a pruned tool
	// result is the same call's result again, and a checkpoint stands in for earlier history, so
	// neither is new activity.
	SurfaceReplace bool
}

type SessionRef struct {
	ID            string
	Path          string
	Dir           string
	DSHHome       string
	ModTimeUnixMS int64
	SizeBytes     int64
	Compressed    bool
	Meta          *SessionMeta
}

type SessionMeta struct {
	ID              string
	CWD             string
	ParentSessionID string
	// Origin is "subagent" for a session DSH spawned for delegated work. A fork also names its
	// parent session, but has no origin.
	Origin string
	Title  string
	// FirstPrompt is the first prompt's text, for naming a session DSH has not titled.
	FirstPrompt string
	Model       string
}

type Stats struct {
	Lines        int
	Decoded      int
	Malformed    int
	PartialTail  bool
	PartialFrame bool
	FirstError   error
}

type MapOptions struct {
	MinLine            int
	SkipSessionStarted bool
}

type MappedEvent struct {
	SourceLine int
	DedupID    string
	Event      schema.Event
}

type envelope struct {
	Type      string          `json:"type"`
	Time      interface{}     `json:"time"`
	CreatedAt interface{}     `json:"createdAt"`
	Data      json.RawMessage `json:"data"`
	SurfaceOp json.RawMessage `json:"surfaceOp"`
}

func decodeRecord(line []byte, lineNo int) (*Record, error) {
	var env envelope
	if err := json.Unmarshal(line, &env); err != nil {
		return nil, err
	}
	if strings.TrimSpace(env.Type) == "" {
		return nil, errors.New("dsh record type is empty")
	}
	data := map[string]interface{}{}
	if len(env.Data) > 0 && string(env.Data) != "null" {
		if err := json.Unmarshal(env.Data, &data); err != nil {
			return nil, fmt.Errorf("decode dsh record data: %w", err)
		}
	} else if env.Type == "session" {
		// The session header is not an event: DSH writes its fields (id, cwd, parentSession,
		// origin, delegationDepth, ...) at the top level of the line rather than under `data`.
		if err := json.Unmarshal(line, &data); err != nil {
			return nil, fmt.Errorf("decode dsh session header: %w", err)
		}
		delete(data, "type")
	}
	return &Record{
		Line:   lineNo,
		Kind:   env.Type,
		TimeMS: firstTimeMS(env.Time, env.CreatedAt),
		Data:   data,
		Raw:    append(json.RawMessage(nil), line...),
		// Only the string "append" (or no surfaceOp at all, as on log-only events and older
		// formats) adds a node; the object form replaces existing ones.
		SurfaceReplace: surfaceReplaces(env.SurfaceOp),
	}, nil
}

func surfaceReplaces(op json.RawMessage) bool {
	return strings.HasPrefix(strings.TrimSpace(string(op)), "{")
}

func firstTimeMS(values ...interface{}) int64 {
	for _, value := range values {
		if ms := timeMS(value); ms > 0 {
			return ms
		}
	}
	return 0
}

// timeMS is value as Unix milliseconds by the shared timestamp rule (ParseAnyTimestamp), 0 when it
// names no instant.
func timeMS(value interface{}) int64 {
	if ts, ok := asymptoteobserve.ParseAnyTimestamp(value); ok {
		return ts.UnixMilli()
	}
	return 0
}
