package sessionsync

import "strconv"

// EventCoordinate names one event mapped from a session's transcript by where it sits in the
// session: the session id, the record's position in the transcript (its line, for a JSONL file),
// and a suffix telling apart the events one record yields. A collector derives the event's id from
// it under its own namespace, so mapping the same record again always yields the same id, and a
// resend after a sweep stopped partway through is the same event rather than a second one.
//
// The coordinate never holds the transcript's path. A store that moves -- a renamed home, a synced
// directory mounted somewhere else, an agent directory pointed elsewhere by its environment --
// still holds the same sessions, and an id keyed by the path would make every event of every
// session in it new again.
func EventCoordinate(sessionID string, position int, suffix string) string {
	return sessionID + ":" + strconv.Itoa(position) + ":" + suffix
}
