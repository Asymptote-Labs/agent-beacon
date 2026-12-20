package cmd

import (
	"reflect"
	"testing"
)

func TestOrderWindowsSessions(t *testing.T) {
	const (
		connected = 1 // WTSConnected: a client is connected, nobody is signed in yet
		listen    = 6 // WTSListen: the Remote Desktop listener
	)
	tests := []struct {
		name     string
		sessions []windowsSession
		console  uint32
		want     []uint32
	}{
		{
			// A desktop people reach only by Remote Desktop: the console shows the sign-in
			// screen, so the sessions that count are the Remote Desktop ones.
			name: "remote desktop only",
			sessions: []windowsSession{
				{ID: 0, State: wtsDisconnected},
				{ID: 1, State: connected},
				{ID: 3, State: wtsActive},
				{ID: 2, State: wtsDisconnected},
				{ID: 65536, State: listen},
			},
			console: 1,
			want:    []uint32{3, 2},
		},
		{
			name: "console first, then connected, then disconnected, each by id",
			sessions: []windowsSession{
				{ID: 5, State: wtsDisconnected},
				{ID: 4, State: wtsActive},
				{ID: 2, State: wtsActive},
				{ID: 3, State: wtsDisconnected},
				{ID: 1, State: wtsActive},
			},
			console: 4,
			want:    []uint32{4, 1, 2, 3, 5},
		},
		{
			// A person who switched away from the console is still signed in there.
			name:     "disconnected console session still comes first",
			sessions: []windowsSession{{ID: 2, State: wtsActive}, {ID: 1, State: wtsDisconnected}},
			console:  1,
			want:     []uint32{1, 2},
		},
		{
			name:     "session 0 runs services and never counts",
			sessions: []windowsSession{{ID: 0, State: wtsActive}},
			console:  0,
			want:     nil,
		},
		{
			name:     "no console session",
			sessions: []windowsSession{{ID: 2, State: wtsActive}},
			console:  0xFFFFFFFF,
			want:     []uint32{2},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []uint32
			for _, s := range orderWindowsSessions(tt.sessions, tt.console) {
				got = append(got, s.ID)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("order = %v, want %v", got, tt.want)
			}
		})
	}
}
