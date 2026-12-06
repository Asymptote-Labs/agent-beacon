package beaconevent

import (
	"sync"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// maxContextListings bounds how many entries ContextListings remembers. Past it the oldest is
// forgotten, which costs at most one more record of that tool or system prompt section if its
// session is still running. A session's system prompt is about a hundred sections and its tools a
// few dozen, so the bound holds the context of over a hundred sessions.
const maxContextListings = 16384

// ContextListings remembers what model context each session has already been sent from Claude
// Code's API request bodies: each tool, MCP or Claude Code's own, and each section of the system
// prompt. Claude Code sends its whole system prompt and tools array with every model request, so
// without it each request would record all of them again, and a poisoned description or
// instruction would raise its alert on every one of them.
//
// An entry is a session, a key and a digest. A tool's key is its name and its digest that of its
// text, so a tool is recorded again when its text changes. A system prompt section's key is its own
// digest, so a request records only the sections its session has not been sent, and a section that
// changes is a new one. A tool's digest is of its whole redacted text, never of the stored copy:
// that is cut at DefaultStringLimit, and a change past the cut, where an instruction keeps its
// excerpt, must be recorded again. An entry with no digest is never taken for a repeat.
//
// It is held by the claude_api_body processor, so each destination is sent a tool or section once,
// and by each exporter, which keeps a pipeline without the processor to the same rule. It lasts as
// long as the collector process: a restart forgets it, which costs one more record of each on the
// next request. The zero value is ready to use, and a nil one treats everything as new.
type ContextListings struct {
	mu    sync.Mutex
	seen  map[string]string
	order []string
}

// Key prefixes keep tools and system prompt sections apart within a session.
const (
	toolListingKey    = "tool\x00"
	sectionListingKey = "section\x00"
	contextListingKey = "context\x00"
)

// Listed reports whether a session was already sent the entry key names with digest.
func (l *ContextListings) Listed(session, key, digest string) bool {
	if l == nil || digest == "" {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.listedLocked(session+"\x00"+key, digest)
}

// Fresh reports whether a session has not yet been sent the entry key names with digest, and
// remembers that it now has.
//
// The processor uses it as it hands a record on. The batch processor after it exports later and
// keeps export errors to itself, so there is no later point at which the processor could learn that
// an entry was not delivered.
func (l *ContextListings) Fresh(session, key, digest string) bool {
	if l == nil || digest == "" {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	full := session + "\x00" + key
	if l.listedLocked(full, digest) {
		return false
	}
	l.rememberLocked(full, digest)
	return true
}

// Filter drops the events recording context a session was already sent, and repeats of one
// within events: an mcp.tool_listed for a tool and description already listed, and a
// session.context read from an API request with the same text as one already recorded. Every other
// event passes through in order.
//
// It does not remember the events it keeps. An exporter calls Remember for the ones it wrote or
// sent, so an event whose write or send failed is recorded again on the session's next request
// rather than taken for one already delivered.
func (l *ContextListings) Filter(events []Event) []Event {
	if l == nil {
		return events
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	kept := make([]Event, 0, len(events))
	inBatch := map[string]string{}
	for _, event := range events {
		if key, digest, ok := eventListingKey(event); ok {
			previous, listed := inBatch[key]
			if !listed {
				previous, listed = l.seen[key]
			}
			if listed && previous == digest {
				continue
			}
			inBatch[key] = digest
		}
		kept = append(kept, event)
	}
	return kept
}

// Remember records the context events among events as sent. Exporters call it once they have
// written or sent them.
func (l *ContextListings) Remember(events ...Event) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, event := range events {
		if key, digest, ok := eventListingKey(event); ok {
			l.rememberLocked(key, digest)
		}
	}
}

// eventListingKey is the session and key an event is remembered under, and its digest: the hash
// of the whole redacted text it records. ok is false for an event that records no such context,
// or one without a hash.
func eventListingKey(event Event) (key, digest string, ok bool) {
	if event.Content == nil || event.Content.Hash == "" {
		return "", "", false
	}
	session := ""
	if event.Session != nil {
		session = event.Session.ID
	}
	switch {
	case event.Event.Action == "mcp.tool_listed" && event.GenAI != nil && event.GenAI.Tool != nil:
		key = toolListingKey + event.GenAI.Tool.Name
	case event.Event.Action == "session.context" && event.SystemContext != nil &&
		event.SystemContext.Source == asymptoteobserve.SystemContextSourceAPIRequest:
		// The event holds several tools or sections, so the whole text is its identity.
		key = contextListingKey + event.SystemContext.Kind + "\x00" + event.Content.Hash
	default:
		return "", "", false
	}
	return session + "\x00" + key, event.Content.Hash, true
}

func (l *ContextListings) listedLocked(key, digest string) bool {
	previous, ok := l.seen[key]
	return ok && previous == digest
}

func (l *ContextListings) rememberLocked(key, digest string) {
	if l.seen == nil {
		l.seen = map[string]string{}
	}
	if _, ok := l.seen[key]; !ok {
		l.order = append(l.order, key)
	}
	l.seen[key] = digest
	for len(l.seen) > maxContextListings {
		delete(l.seen, l.order[0])
		l.order = l.order[1:]
	}
}
