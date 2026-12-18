package cmd

import (
	"cmp"
	"slices"
)

// The WTS_CONNECTSTATE_CLASS values of a session a person may be signed in to: connected, or
// disconnected with the person still signed in (a closed Remote Desktop window, a user switched
// away from). Every other state (listening, idle, between connections) holds nobody.
const (
	wtsActive       = 0
	wtsDisconnected = 4
)

// windowsSession is one entry of the machine's session list.
type windowsSession struct {
	ID    uint32
	State uint32
}

// orderWindowsSessions is the order a system install sets up the people signed in to a Windows
// machine: the session at the physical console first, since that is the person activeConsoleUser
// answers with, then connected sessions, then disconnected ones, each by id. Session 0 runs services
// and never holds a person, and sessions in no state a person can be signed in to are left out.
//
// Written apart from the Windows calls so the order is tested on every platform.
func orderWindowsSessions(sessions []windowsSession, console uint32) []windowsSession {
	rank := func(s windowsSession) int {
		switch {
		case s.ID == console:
			return 0
		case s.State == wtsActive:
			return 1
		default:
			return 2
		}
	}
	var kept []windowsSession
	for _, s := range sessions {
		if s.ID == 0 || (s.State != wtsActive && s.State != wtsDisconnected) {
			continue
		}
		kept = append(kept, s)
	}
	slices.SortStableFunc(kept, func(a, b windowsSession) int {
		if c := cmp.Compare(rank(a), rank(b)); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})
	return kept
}
