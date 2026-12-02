package service

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"syscall"
	"testing"
)

func TestStatusUnknownIfDenied(t *testing.T) {
	tests := []struct {
		name        string
		err         error
		wantUnknown bool
	}{
		{"permission sentinel", fmt.Errorf("open the service: %w", fs.ErrPermission), true},
		{"EACCES in a path error", &fs.PathError{Op: "open", Path: "x", Err: syscall.EACCES}, true},
		{"EPERM", fmt.Errorf("query: %w", syscall.EPERM), true},
		{"service absent", errors.New("service does not exist"), false},
		{"other failure", errors.New("connection refused"), false},
		{"no error", nil, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st := Status{Label: "svc", Loaded: true, Running: true}
			if got := st.UnknownIfDenied(tc.err); got != tc.wantUnknown {
				t.Fatalf("UnknownIfDenied = %t, want %t", got, tc.wantUnknown)
			}
			if st.Unknown != tc.wantUnknown {
				t.Fatalf("Unknown = %t, want %t", st.Unknown, tc.wantUnknown)
			}
			if !tc.wantUnknown {
				if !st.Loaded || !st.Running || st.Message != "" {
					t.Fatalf("a status that was not denied must be left alone: %+v", st)
				}
				return
			}
			if st.Loaded || st.Running || !strings.Contains(st.Message, tc.err.Error()) {
				t.Fatalf("a denied status reads neither loaded nor running and says why: %+v", st)
			}
		})
	}
}

func TestStatusUnknownJSON(t *testing.T) {
	unknown := Status{Label: "svc"}
	unknown.UnknownIfDenied(fs.ErrPermission)
	known, _ := json.Marshal(Status{Label: "svc"})
	denied, _ := json.Marshal(unknown)
	if strings.Contains(string(known), "unknown") {
		t.Fatalf("a status that was read must not carry unknown: %s", known)
	}
	for _, want := range []string{`"loaded":false`, `"running":false`, `"unknown":true`, `"message":`} {
		if !strings.Contains(string(denied), want) {
			t.Fatalf("denied status JSON missing %s: %s", want, denied)
		}
	}
}
