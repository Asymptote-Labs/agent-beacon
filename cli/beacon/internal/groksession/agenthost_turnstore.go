package groksession

import (
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionfs"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
)

// listedTurn is one turn as the session's own store (session.sqlite) lists it: the prompt that
// began it, its id, and its end record once it has ended. The store lists every turn that has begun,
// a turn Grok quit in the middle of included, which usage.json (ended turns only) does not.
type listedTurn struct {
	id     string
	prompt string
	// ended is set once the turn's end record is written; endedID is the turn that record names
	// (a /compact turn writes its own end into the blob of the turn ahead of it), endedMS its end.
	ended   bool
	endedID string
	endedMS int64
}

// session.sqlite is the agent engine's content-addressed store. Its manifest (key
// "agentHost:sessionManifest" in table ItemTable, JSON) names the current root as
// latestRootBlobIdHex, as meta.json does; the root is the value of key "agentKv:blob:<hex>" in table
// cursorDiskKV, a protobuf message that lists each turn's blob in order (field 8, 32-byte hashes of
// blobs in the same table). A turn blob holds one message (field 1) with the hash of the blob of the
// prompt that began the turn (field 1; that blob's field 1 is the prompt's text, as the transcript
// has it inside <user_query>), the turn id (field 3), and, written only once the turn ends, its end
// record (field 17: {1: turn id, 2: status, 3: started ms, 4: ended ms}).
//
// Read from Grok Build 2.0.15, in ten sessions: every transcript prompt's text is the prompt of a
// listed turn; every ended turn has an end record naming the turnId usage.json gives it; a turn
// killed mid-run kept its blob with no end record; and the roots written while each turn ran
// already listed it, with none. A /compact turn has no blob of its own: the transcript repeats the
// prompt ahead of it, and its end record lands in that prompt's turn blob.
const (
	rootFieldTurn      protowire.Number = 8
	turnFieldTurn      protowire.Number = 1
	turnFieldPrompt    protowire.Number = 1
	turnFieldID        protowire.Number = 3
	turnFieldEnded     protowire.Number = 17
	promptFieldText    protowire.Number = 1
	endedFieldTurnID   protowire.Number = 1
	endedFieldEndedMS  protowire.Number = 4
	sessionManifestKey                  = "agentHost:sessionManifest"
)

var blobIDPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// storeState is how far readTurnStore got with a session's session.sqlite.
type storeState int

const (
	// storeNone: there is no session.sqlite, or it does not hold what readTurnStore reads (no
	// tables or root named, a blob that does not parse), which no later read changes. Turns are
	// then paired with prompts by time.
	storeNone storeState = iota
	// storeListed: the turns were read.
	storeListed
	// storeBusy: session.sqlite is there but could not be read just now: a confined sweep refused
	// to copy it because Grok wrote it during every attempt, a query failed (the database busy or
	// locked), or the root or a blob it names is not in it yet. A later sweep can read it, so the
	// session waits for one rather than being paired by time.
	storeBusy
)

// readTurnStore lists the turns of the session in sessionDir, oldest first. It takes the root from
// the store's own manifest, read with its blobs in one go, so the root is never older than the
// store it is read from; meta.json, read again now rather than when the session was listed, stands
// in for a store without one.
func readTurnStore(sessionDir string) ([]listedTurn, storeState) {
	path := filepath.Join(sessionDir, "session.sqlite")
	if _, err := sessionfs.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, storeNone
		}
		return nil, storeBusy
	}
	// Read once per sweep of the session; a confined sweep drops its copy when done. Deferred first,
	// it runs after the database is closed.
	defer sessionfs.DropSnapshot(path)
	db, err := sessionsync.OpenSQLite(path, "busy_timeout(1000)")
	if err != nil {
		return nil, openFailure(path, err)
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return nil, openFailure(path, err)
	}
	defer tx.Rollback()
	var tables int
	if err := tx.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name IN ('ItemTable', 'cursorDiskKV')`).Scan(&tables); err != nil {
		return nil, openFailure(path, err)
	}
	if tables != 2 {
		return nil, storeNone
	}
	rootID, err := manifestRoot(tx)
	if err != nil {
		return nil, storeBusy
	}
	if rootID == "" {
		if meta, err := readJSONFile[AgentHostMeta](filepath.Join(sessionDir, "meta.json")); err == nil {
			rootID = meta.LatestRootBlobID
		}
	}
	if !blobIDPattern.MatchString(rootID) {
		return nil, storeNone
	}
	root, state := readBlob(tx, rootID)
	if state != storeListed {
		return nil, state
	}
	var blobIDs [][]byte
	if !eachField(root, func(num protowire.Number, value []byte) {
		if num == rootFieldTurn && len(value) == 32 {
			blobIDs = append(blobIDs, value)
		}
	}) {
		return nil, storeNone
	}
	turns := make([]listedTurn, 0, len(blobIDs))
	for _, blobID := range blobIDs {
		turn, state := readListedTurn(tx, hex.EncodeToString(blobID))
		if state != storeListed {
			return nil, state
		}
		turns = append(turns, turn)
	}
	return turns, storeListed
}

// openFailure tells a store that cannot be opened now from one that is not there: the confined
// copy refused as unstable, or any error but absence, is worth another sweep.
func openFailure(path string, err error) storeState {
	if sessionfs.SnapshotUnstable(path) || !errors.Is(err, os.ErrNotExist) {
		return storeBusy
	}
	return storeNone
}

func readListedTurn(tx *sql.Tx, blobID string) (listedTurn, storeState) {
	blob, state := readBlob(tx, blobID)
	if state != storeListed {
		return listedTurn{}, state
	}
	message, ok := firstBytesField(blob, turnFieldTurn)
	if !ok {
		return listedTurn{}, storeNone
	}
	id, _ := firstBytesField(message, turnFieldID)
	turn := listedTurn{id: strings.TrimSpace(string(id))}
	promptID, ok := firstBytesField(message, turnFieldPrompt)
	if !ok || turn.id == "" || len(promptID) != 32 {
		return listedTurn{}, storeNone
	}
	prompt, state := readBlob(tx, hex.EncodeToString(promptID))
	if state != storeListed {
		return listedTurn{}, state
	}
	text, _ := firstBytesField(prompt, promptFieldText)
	turn.prompt = string(text)
	if ended, ok := firstBytesField(message, turnFieldEnded); ok {
		turn.ended = true
		endedID, _ := firstBytesField(ended, endedFieldTurnID)
		turn.endedID = strings.TrimSpace(string(endedID))
		turn.endedMS = firstVarintField(ended, endedFieldEndedMS)
	}
	return turn, storeListed
}

// manifestRoot reads the root the store's manifest names, or "" when it names none.
func manifestRoot(tx *sql.Tx) (string, error) {
	var raw string
	err := tx.QueryRow(`SELECT CAST(value AS TEXT) FROM ItemTable WHERE key = ?`, sessionManifestKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var manifest struct {
		LatestRootBlobID string `json:"latestRootBlobIdHex"`
	}
	if json.Unmarshal([]byte(raw), &manifest) != nil {
		return "", nil
	}
	return manifest.LatestRootBlobID, nil
}

// readBlob reads one blob of the store: storeListed with its value, storeBusy when it is not in
// the store (yet) or the query failed.
func readBlob(tx *sql.Tx, id string) ([]byte, storeState) {
	var value []byte
	if err := tx.QueryRow(`SELECT value FROM cursorDiskKV WHERE key = ?`, "agentKv:blob:"+id).Scan(&value); err != nil || len(value) == 0 {
		return nil, storeBusy
	}
	return value, storeListed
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

// firstVarintField returns the first varint field num of a message, or 0.
func firstVarintField(message []byte, num protowire.Number) int64 {
	for len(message) > 0 {
		n, typ, size := protowire.ConsumeTag(message)
		if size < 0 {
			return 0
		}
		message = message[size:]
		if n == num && typ == protowire.VarintType {
			v, m := protowire.ConsumeVarint(message)
			if m < 0 {
				return 0
			}
			return int64(v)
		}
		m := protowire.ConsumeFieldValue(n, typ, message)
		if m < 0 {
			return 0
		}
		message = message[m:]
	}
	return 0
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
