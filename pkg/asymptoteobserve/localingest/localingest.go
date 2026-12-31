// Package localingest is the local channel through which processes that are not root hand runtime
// log events to the privileged collector on a system-mode endpoint, instead of appending to the
// shared log themselves.
//
// # Why it exists
//
// A system-mode endpoint has one runtime log, /var/log/beacon-agent/runtime.jsonl, written by the
// root collector and by every logged-in user's hooks. For hooks to append to it, the file has to be
// writable by everyone (0666), and so anyone on the machine can also truncate or rewrite it and read
// every other user's prompts, command output and diffs. The restricted log access mode closes that:
// the collector becomes the only writer, the log becomes 0640 root:beacon-log, and hooks send their
// events here instead.
//
// On Windows the same mode makes the SYSTEM collector the only writer of the log under
// %ProgramData%, whose ACL then grants ordinary users nothing, and hooks send to it here the same
// way.
//
// # The channel
//
// The collector listens on a Unix domain socket in a root-owned directory, or on Windows on a named
// pipe (DefaultSocketPath for both). A connection carries one batch:
//
//	client: "BEACON-INGEST/1\n", a Header line, one event per line, then half-closes its write side
//	server: one JSON Response line, after it has handled every line it read
//
// The header names the log the client means to write. A server refuses a batch meant for another
// log, so an event a writer aimed at some other file -- a test's, a custom path -- is written there
// directly rather than landing in the system log.
//
// The server learns who is on the other end from the kernel (SO_PEERCRED on Linux, LOCAL_PEERCRED
// on macOS, the client's token through ImpersonateNamedPipeClient on Windows), never from the
// event, and StampLine overwrites the event's user with that identity.
// So a user can still describe their own sessions however they like -- their agent runs under their
// control -- but cannot erase, rewrite or read anything already in the log, and cannot write an
// event that claims to be someone else's.
//
// Nothing here touches the network. A Unix socket is a local file, and the client refuses to
// connect to one that is not in a directory only root could have created it in, because a socket a
// user planted there would receive every other user's events. A named pipe could be reached over
// SMB, so the pipe rejects remote clients and its ACL denies network logons; the client refuses a
// pipe that SYSTEM or Administrators did not create, for the same reason as the socket.
package localingest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

const (
	// Preamble opens every connection. It names the protocol version, so a later version can be
	// told apart, and keeps a stray client that happened to connect from having its bytes taken
	// for events.
	Preamble = "BEACON-INGEST/1"

	// MaxLineBytes is the largest event the server accepts, without its newline: the runtime log's
	// own per-event limit, which every writer already enforces before an event gets here, so a
	// line any writer fits is a line the socket takes.
	MaxLineBytes = asymptoteobserve.DefaultMaxEventBytes

	// MaxLinesPerConn bounds one batch. A client with more sends another connection.
	MaxLinesPerConn = 256

	// maxResponseBytes bounds what a client reads back.
	maxResponseBytes = 4096
	// maxHeaderBytes bounds the header line.
	maxHeaderBytes = 4096

	// errLogMismatch is the Response.Error a server gives for a batch meant for another log.
	errLogMismatch = "log mismatch"
)

// Header follows the preamble.
type Header struct {
	// Log is the runtime log the client means to write.
	Log string `json:"log"`
}

// ErrLogMismatch is returned by Send when the collector writes a different log from the one the
// client named: the caller writes its own log directly.
var ErrLogMismatch = errors.New("the collector writes a different runtime log")

// ErrRejected marks a line the server will never accept, however often it is sent: malformed,
// too large, or not a Beacon endpoint event. A client drops such lines rather than spooling them.
var ErrRejected = errors.New("event rejected")

// ErrNoSocket is returned by Send when nothing is listening at the socket path because no socket
// exists there: the endpoint is not in the restricted mode, so the caller writes the log as before.
var ErrNoSocket = errors.New("no ingest socket")

// Peer is who the kernel says is on the other end of a connection.
type Peer struct {
	// UID names the account: its decimal uid on Unix, its SID on Windows. It is what the stamped
	// event's user.uid carries, the same value the account's own hooks write there.
	UID string
	// GID is the primary group where the kernel reports one, and 0 on Windows.
	GID uint32
	// PID is the sending process, or 0 where the platform does not report one.
	PID int32
}

// Response is the server's one reply to a batch.
//
// Lines are handled in order. Processed is how many were handled, each either accepted (written)
// or rejected (dropped for good). A server that hits an error it might not hit next time -- the log
// could not be written, the sender is over its rate -- stops there and reports it in Error, so the
// client keeps lines[Processed:] and tries them again later.
type Response struct {
	Accepted   int    `json:"accepted"`
	Rejected   int    `json:"rejected"`
	Processed  int    `json:"processed"`
	Error      string `json:"error,omitempty"`
	Deidentify bool   `json:"deidentify,omitempty"`
}

// StampLine validates one line a peer sent and returns the line to append to the runtime log, with
// the event's user replaced by the peer's verified identity. An error wrapping ErrRejected means the
// line is not acceptable at all.
//
// The returned line is re-encoded, so whatever bytes the peer sent, exactly one JSON object on one
// line reaches the log: nothing the sender writes can break the log into extra lines or forge a
// second event inside the first. Numbers are kept exactly as sent.
//
// event.id follows the rules in stampEventID. A line that would only exceed MaxLineBytes because
// of the id is written without one, as every writer does with an event at the size limit.
//
// lookupName resolves the peer's account (see Peer.UID) to a name and may be nil; a name it cannot
// resolve is left out rather than taken from the event, which the sender wrote.
func StampLine(line []byte, peer Peer, lookupName func(uid string) string) ([]byte, error) {
	return StampLineWithDeidentifier(line, peer, lookupName, nil)
}

// StampLineWithDeidentifier validates one line a peer sent, stamps the peer's verified account,
// optionally de-identifies the event when deidentifier is non-nil and the event has not already
// been marked de-identified, and returns the line to append to the runtime log.
func StampLineWithDeidentifier(line []byte, peer Peer, lookupName func(uid string) string, deidentifier *asymptoteobserve.Deidentifier) ([]byte, error) {
	line = bytes.TrimSuffix(line, []byte{'\r'})
	if len(line) == 0 {
		return nil, fmt.Errorf("%w: empty line", ErrRejected)
	}
	if len(line) > MaxLineBytes {
		return nil, fmt.Errorf("%w: %d bytes is over the %d byte limit", ErrRejected, len(line), MaxLineBytes)
	}
	event, err := decodeObject(line)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRejected, err)
	}
	info, ok := event["event"].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("%w: event must be an object", ErrRejected)
	}
	// The line is read as the Event it reports and held to what every writer holds its own lines
	// to (Event.Validate), so the socket writes no line netproxy's or the hooks' writer would
	// refuse. The action block is derived again first, as the event's id is: what the sender
	// claims about which action its report describes is not taken on its word, and only the
	// derived block is written back -- everything else stays as the sender spelled it (see above).
	var reported asymptoteobserve.Event
	if err := json.Unmarshal(line, &reported); err != nil {
		return nil, fmt.Errorf("%w: not a Beacon event: %v", ErrRejected, err)
	}
	asymptoteobserve.RederiveAction(&reported)
	if err := reported.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRejected, err)
	}

	sentID, _ := info["id"].(string)
	sentID = strings.TrimSpace(sentID)
	delete(info, "id")
	claimed, err := marshalLine(event)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRejected, err)
	}

	if strings.TrimSpace(peer.UID) == "" {
		return nil, errors.New("the peer has no account")
	}
	user := map[string]interface{}{"uid": peer.UID}
	if lookupName != nil {
		if name := strings.TrimSpace(lookupName(peer.UID)); name != "" {
			user["name"] = name
		}
	}
	event["user"] = user
	// The action block is derived again here, as the event's id is: what the sender claims about
	// which action its report describes is not taken on its word. It is derived after the verified
	// account replaces the one the sender wrote, since an action is scoped by its account.
	if stamped, err := marshalLine(event); err == nil {
		var current asymptoteobserve.Event
		if json.Unmarshal(stamped, &current) == nil {
			asymptoteobserve.RederiveAction(&current)
			if current.Action != nil {
				event["action"] = current.Action
			} else {
				delete(event, "action")
			}
			if deidentifier != nil && (current.Content == nil || current.Content.Retention != asymptoteobserve.ContentRetentionDeidentified) {
				deidentifier.DeidentifyEvent(&current)
				asymptoteobserve.RederiveAction(&current)
				current.Event.ID = ""
				withoutID, err := json.Marshal(current)
				if err != nil {
					return nil, fmt.Errorf("%w: %v", ErrRejected, err)
				}
				if len(withoutID) > MaxLineBytes {
					withoutID, err = asymptoteobserve.FitEventLine(withoutID, MaxLineBytes, nil)
					if err != nil {
						return nil, fmt.Errorf("%w: %v", ErrRejected, err)
					}
				}
				deidObj, err := decodeObject(withoutID)
				if err != nil {
					return nil, fmt.Errorf("%w: %v", ErrRejected, err)
				}
				if deidInfo, ok := deidObj["event"].(map[string]interface{}); ok {
					deidInfo["id"] = stampEventID(sentID, claimed, withoutID, peer)
					out, err := marshalLine(deidObj)
					if err != nil {
						return nil, fmt.Errorf("%w: %v", ErrRejected, err)
					}
					if len(out) <= MaxLineBytes {
						return out, nil
					}
				}
				return withoutID, nil
			}
		}
	}
	withoutID, err := marshalLine(event)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRejected, err)
	}
	if len(withoutID) > MaxLineBytes {
		return nil, fmt.Errorf("%w: %d bytes after stamping is over the %d byte limit", ErrRejected, len(withoutID), MaxLineBytes)
	}
	info["id"] = stampEventID(sentID, claimed, withoutID, peer)
	out, err := marshalLine(event)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRejected, err)
	}
	if len(out) > MaxLineBytes {
		// Forty-odd bytes of identity are not worth an event: the line goes without an id, which
		// is what the hook and CLI writers do with an event at the limit.
		return withoutID, nil
	}
	return out, nil
}

// stampEventID decides the event.id of a stamped line. claimed is the line as the sender wrote it
// and withoutID the stamped line, both without an id.
//
//   - No id, or the id derived from the stamped line: that derived id. This is every hook event
//     whose sender claimed the account it is, and every call-keyed id (EventIDForLine names a tool
//     call by its session, action, target and call id, not by account, so the hook and OTLP paths
//     give one call one id).
//   - The id derived from the sender's own claims but not from the stamped line: the line named an
//     account it is not, so the id is derived again from what is written.
//   - Any other id is one the sender chose, as session-store importers do from their source
//     records. It is kept stable for that account, so a re-swept record keeps its id, but scoped to
//     the verified account, so one account cannot write under an id another account's events carry.
//
// A call-keyed id stays as strong as the session and call ids it is built from: an account that
// knows another session's ids can name the same call, as it could over the loopback OTLP port.
func stampEventID(sentID string, claimed, withoutID []byte, peer Peer) string {
	derived := asymptoteobserve.EventIDForLine(withoutID)
	switch {
	case sentID == "" || sentID == derived:
		return derived
	case sentID == asymptoteobserve.EventIDForLine(claimed):
		return derived
	default:
		return scopedEventID(peer.UID, sentID)
	}
}

// scopedIDNamespace scopes a sender-chosen event.id to the account that sent it. Like the event id
// namespace, it is a contract: changing it renames every scoped id written through the socket.
var scopedIDNamespace = [16]byte{0x6b, 0x2d, 0x1f, 0x9a, 0x4c, 0x37, 0x4e, 0x0b, 0x9f, 0x51, 0x8e, 0x2a, 0x77, 0xc3, 0x05, 0xd4}

// scopedEventID is a version 5 UUID of the account (Peer.UID: a decimal uid or a SID) and the id
// the sender chose, joined by a 0 byte so no uid and id pair can spell another.
func scopedEventID(uid string, sentID string) string {
	return asymptoteobserve.NamespacedUUID(scopedIDNamespace, uid+"\x00"+sentID)
}

func decodeObject(line []byte) (map[string]interface{}, error) {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	var event map[string]interface{}
	if err := asymptoteobserve.DecodeOnly(dec, &event); err != nil {
		return nil, fmt.Errorf("not a JSON object: %v", err)
	}
	if event == nil {
		return nil, errors.New("not a JSON object")
	}
	return event, nil
}

func marshalLine(event map[string]interface{}) ([]byte, error) {
	return json.Marshal(event)
}
