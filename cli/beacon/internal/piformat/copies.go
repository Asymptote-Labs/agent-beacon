package piformat

import (
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionfs"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// copies finds the entries of a transcript that a fork or branch copied from the sessions it
// continues, and the session each was first written in.
//
// A branch (`/tree`, `/fork`) and `--fork` start a new session file under a new session id with a
// header whose parentSession names the parent's transcript, and copy the parent's entries -- the
// path to the branch point, or the whole file -- ahead of the session's own, each keeping its
// entry id and timestamp. An entry id is eight hex digits, kept unique only within one file, so an
// entry is taken as a copy when an entry with its id and its timestamp is in a transcript up the
// parentSession chain; the furthest one holding it is where it was first written, so a copy of a
// copy names the one original. parentSession is the parent's path in Pi; a value that is not a
// file is looked up as a session id among paths, the transcripts the sweep listed by session id.
// A session started with a parent but nothing copied (`/new` after a handoff) has no copies.
func (s *Store) copies(ref SessionRef, entries []Entry, paths map[string]string) map[int]string {
	parent := stringValue(ref.Header["parentSession"])
	if parent == "" {
		return nil
	}
	origins := map[string]string{}
	seen := map[string]bool{ref.Path: true}
	for parent != "" {
		path := parent
		if _, err := sessionfs.Stat(path); err != nil {
			path = paths[parent]
		}
		if path == "" || seen[path] {
			break
		}
		seen[path] = true
		ancestor, _, err := s.Read(SessionRef{Path: path})
		if err != nil {
			// A parent that was deleted or cannot be read tells nothing about what was copied.
			break
		}
		session, next := sessionIDFromPath(path), ""
		var keys []string
		for _, entry := range ancestor {
			if stringValue(entry.Data["type"]) == "session" {
				session = asymptoteobserve.FirstNonEmpty(stringValue(entry.Data["id"]), session)
				next = stringValue(entry.Data["parentSession"])
				continue
			}
			if key := entryKey(entry.Data); key != "" {
				keys = append(keys, key)
			}
		}
		for _, key := range keys {
			origins[key] = session
		}
		parent = next
	}
	if len(origins) == 0 {
		return nil
	}
	out := map[int]string{}
	for _, entry := range entries {
		if origin := origins[entryKey(entry.Data)]; origin != "" {
			out[entry.Line] = origin
		}
	}
	return out
}

// entryKey is what a copied entry keeps of its original: its id and its timestamp.
func entryKey(data map[string]interface{}) string {
	id, timestamp := stringValue(data["id"]), stringValue(data["timestamp"])
	if id == "" || timestamp == "" {
		return ""
	}
	return id + "\x00" + timestamp
}
