package antigravitysession

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionfs"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
)

const (
	conversationsDirName = "conversations"
	generationsTable     = "gen_metadata"
)

// Generation is what Beacon reads from one row of a conversation's gen_metadata table: the model
// that produced one planner response. The transcripts never name the model; this table, in the
// per-conversation database Antigravity keeps at <root>/conversations/<conversationId>.db, is the
// only place a conversation records it.
type Generation struct {
	// Model is the model id Antigravity requested, as it names it ("gemini-3.6-flash",
	// "gemini-default"). It may be a routing name of Antigravity's own rather than a published
	// model id.
	Model string
	// DisplayName is the name Antigravity's model picker shows ("Gemini 3.6 Flash (High)"),
	// absent for some models.
	DisplayName string
}

// The fields of a gen_metadata row Beacon reads. The row is a protobuf message with no published
// schema; the numbers were read from agy's own databases. Everything else in the row is skipped.
const (
	genFieldMetadata      protowire.Number = 1  // the generation's metadata message
	genFieldModel         protowire.Number = 19 // string: the requested model id
	genFieldLabels        protowire.Number = 20 // repeated {1: key, 2: value}
	genFieldDisplayName   protowire.Number = 21 // string: the model picker's name
	labelKey              protowire.Number = 1
	labelValue            protowire.Number = 2
	labelLastStepIndex                     = "last_step_index"
	maxGenerationRowBytes                  = 4 * 1024 * 1024
)

// generationsPath is the conversation database beside a brain directory, or "" when there is none.
// Some conversations are kept as an opaque .pb file instead; those have no model Beacon can read.
func generationsPath(brainDir, conversationID string) string {
	path := filepath.Join(filepath.Dir(brainDir), conversationsDirName, conversationID+".db")
	if info, err := sessionfs.Stat(path); err != nil || info.IsDir() {
		return ""
	}
	return path
}

// readGenerations reads a conversation's gen_metadata rows, keyed by the step index of the planner
// response each one produced. A row records the last step the model was given (last_step_index),
// and the response it generated is the step after it.
//
// A missing table or a row that does not decode yields fewer generations, not an error: the model
// is added to events the transcript already describes, so the transcript stays collectable without
// it.
func readGenerations(path string) (map[int64]Generation, error) {
	if path == "" {
		return nil, nil
	}
	db, err := sessionsync.OpenSQLite(path, "busy_timeout(1000)")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("open Antigravity conversation database: %w", err)
	}
	defer db.Close()
	columns, err := sessionsync.TableColumns(db, generationsTable)
	if err != nil {
		return nil, fmt.Errorf("read Antigravity generations: %w", err)
	}
	if !columns["data"] {
		return nil, nil
	}
	rows, err := db.Query("SELECT data FROM "+generationsTable+" WHERE length(data) <= ?", maxGenerationRowBytes)
	if err != nil {
		return nil, fmt.Errorf("read Antigravity generations: %w", err)
	}
	defer rows.Close()
	out := map[int64]Generation{}
	for rows.Next() {
		var data []byte
		if err := rows.Scan(&data); err != nil {
			return nil, fmt.Errorf("read Antigravity generations: %w", err)
		}
		step, generation, ok := decodeGeneration(data)
		if !ok {
			continue
		}
		out[step] = generation
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read Antigravity generations: %w", err)
	}
	return out, nil
}

// decodeGeneration reads the planner response's step index and its model from one gen_metadata row.
func decodeGeneration(data []byte) (int64, Generation, bool) {
	metadata, ok := bytesField(data, genFieldMetadata)
	if !ok {
		return 0, Generation{}, false
	}
	var generation Generation
	lastStep := int64(-1)
	ok = eachField(metadata, func(num protowire.Number, typ protowire.Type, value []byte) {
		if typ != protowire.BytesType {
			return
		}
		switch num {
		case genFieldModel:
			generation.Model = strings.TrimSpace(string(value))
		case genFieldDisplayName:
			generation.DisplayName = strings.TrimSpace(string(value))
		case genFieldLabels:
			key, _ := bytesField(value, labelKey)
			if string(key) != labelLastStepIndex {
				return
			}
			raw, _ := bytesField(value, labelValue)
			if n, err := strconv.ParseInt(string(raw), 10, 64); err == nil && n >= 0 {
				lastStep = n
			}
		}
	})
	if !ok || lastStep < 0 || (generation.Model == "" && generation.DisplayName == "") {
		return 0, Generation{}, false
	}
	return lastStep + 1, generation, true
}

// bytesField returns the first length-delimited field num of a message.
func bytesField(message []byte, num protowire.Number) ([]byte, bool) {
	var out []byte
	found := false
	ok := eachField(message, func(n protowire.Number, typ protowire.Type, value []byte) {
		if !found && n == num && typ == protowire.BytesType {
			out, found = value, true
		}
	})
	return out, ok && found
}

// eachField walks a message's fields, giving each length-delimited field its bytes. It reports
// false for a message that does not parse.
func eachField(message []byte, visit func(protowire.Number, protowire.Type, []byte)) bool {
	for len(message) > 0 {
		num, typ, n := protowire.ConsumeTag(message)
		if n < 0 {
			return false
		}
		message = message[n:]
		var value []byte
		if typ == protowire.BytesType {
			v, m := protowire.ConsumeBytes(message)
			if m < 0 {
				return false
			}
			value, n = v, m
		} else {
			n = protowire.ConsumeFieldValue(num, typ, message)
			if n < 0 {
				return false
			}
		}
		visit(num, typ, value)
		message = message[n:]
	}
	return true
}
