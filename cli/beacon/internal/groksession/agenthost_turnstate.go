package groksession

import (
	"database/sql"
	"encoding/hex"
	"errors"
	"path/filepath"
	"regexp"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionfs"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
)

// turnState is what a session's own store says of its newest turn: whether it has ended. It is the
// one sign of a running turn the files give; usage.json only shows the turns that ended, and a turn
// Grok quit in the middle of never shows there either.
type turnState int

const (
	// turnStateUnknown: session.sqlite is missing or does not read as described below.
	turnStateUnknown turnState = iota
	// turnStateEnded: the newest turn the store holds has ended.
	turnStateEnded
	// turnStateRunning: the newest turn has begun and not ended. A turn Grok quit in the middle of
	// reads the same until a later one begins.
	turnStateRunning
)

// session.sqlite is the agent engine's content-addressed store. meta.json's latestRootBlobIdHex names
// the current root, the value of key "agentKv:blob:<hex>" in table cursorDiskKV, a protobuf message
// that lists each turn's blob in order (field 8, 32-byte hashes of blobs in the same table). A turn
// blob holds one message (field 1) whose field 3 is the turn id and whose field 17, a record of the
// turn's end ({1: turn id, 2: status, 3: started ms, 4: ended ms}), is written only once it ends.
// Read from Grok Build 2.0.15: a turn killed mid-run kept its blob in the root with no field 17,
// while every ended turn in ten sessions had one.
const (
	rootFieldTurn  protowire.Number = 8
	turnFieldTurn  protowire.Number = 1
	turnFieldEnded protowire.Number = 17
)

var blobIDPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// readTurnState reads whether the newest turn of the session in sessionDir has ended.
func readTurnState(sessionDir, rootBlobID string) turnState {
	if !blobIDPattern.MatchString(rootBlobID) {
		return turnStateUnknown
	}
	path := filepath.Join(sessionDir, "session.sqlite")
	if _, err := sessionfs.Stat(path); err != nil {
		return turnStateUnknown
	}
	// Read once per sweep of the session; a confined sweep drops its copy when done. Deferred first,
	// it runs after the database is closed.
	defer sessionfs.DropSnapshot(path)
	db, err := sessionsync.OpenSQLite(path, "busy_timeout(1000)")
	if err != nil {
		return turnStateUnknown
	}
	defer db.Close()
	root, ok := readBlob(db, rootBlobID)
	if !ok {
		return turnStateUnknown
	}
	var newest []byte
	if !eachField(root, func(num protowire.Number, value []byte) {
		if num == rootFieldTurn && len(value) == 32 {
			newest = value
		}
	}) || newest == nil {
		return turnStateUnknown
	}
	blob, ok := readBlob(db, hex.EncodeToString(newest))
	if !ok {
		return turnStateUnknown
	}
	turn, ok := firstBytesField(blob, turnFieldTurn)
	if !ok {
		return turnStateUnknown
	}
	if _, ended := firstBytesField(turn, turnFieldEnded); ended {
		return turnStateEnded
	}
	return turnStateRunning
}

func readBlob(db *sql.DB, id string) ([]byte, bool) {
	var value []byte
	err := db.QueryRow(`SELECT value FROM cursorDiskKV WHERE key = ?`, "agentKv:blob:"+id).Scan(&value)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, false
	}
	return value, err == nil && len(value) > 0
}

// firstBytesField returns the first length-delimited field num of a message.
func firstBytesField(message []byte, num protowire.Number) ([]byte, bool) {
	var out []byte
	found := false
	ok := eachField(message, func(n protowire.Number, value []byte) {
		if !found && n == num {
			out, found = value, true
		}
	})
	return out, ok && found
}

// eachField walks a message's length-delimited fields. It reports false for a message that does not
// parse.
func eachField(message []byte, visit func(protowire.Number, []byte)) bool {
	for len(message) > 0 {
		num, typ, n := protowire.ConsumeTag(message)
		if n < 0 {
			return false
		}
		message = message[n:]
		if typ == protowire.BytesType {
			value, m := protowire.ConsumeBytes(message)
			if m < 0 {
				return false
			}
			visit(num, value)
			message = message[m:]
			continue
		}
		m := protowire.ConsumeFieldValue(num, typ, message)
		if m < 0 {
			return false
		}
		message = message[m:]
	}
	return true
}
