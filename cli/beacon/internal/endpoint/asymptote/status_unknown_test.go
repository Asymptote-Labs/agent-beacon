package asymptote

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

func TestStatusUnknownWhenTheEnrollmentCannotBeRead(t *testing.T) {
	denied := &fs.PathError{Op: "open", Path: "enrollment.json", Err: fs.ErrPermission}
	tests := []struct {
		name        string
		enroll      bool
		readErr     error
		statErr     error
		wantUnknown bool
		wantEnabled bool
		wantMessage string
	}{
		{name: "enrollment unreadable", readErr: denied, wantUnknown: true, wantMessage: "enrollment.json"},
		{name: "vector config unreadable", enroll: true, statErr: &fs.PathError{Op: "CreateFile", Path: "vector.toml", Err: fs.ErrPermission}, wantUnknown: true, wantMessage: "vector.toml"},
		{name: "not enrolled", readErr: fmt.Errorf("%w", ErrNotEnrolled)},
		{name: "enrollment read fails otherwise", readErr: errors.New("disk on fire"), wantMessage: "disk on fire"},
		{name: "enrolled", enroll: true, wantEnabled: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			testenv.SetHome(t, t.TempDir())
			if tc.enroll {
				if err := SaveEnrollment(true, Enrollment{DeviceID: "dev-1", IngestURL: "https://ingest.example.test"}); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(VectorConfigPath(true), []byte("# vector\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			oldRead, oldStat := readFile, statFile
			t.Cleanup(func() { readFile, statFile = oldRead, oldStat })
			if tc.readErr != nil {
				readFile = func(string) ([]byte, error) { return nil, tc.readErr }
			}
			if tc.statErr != nil {
				statFile = func(string) (os.FileInfo, error) { return nil, tc.statErr }
			}

			status := Status(true, StatusOptions{SkipCredentialCheck: true})
			if status.Unknown != tc.wantUnknown || status.Enabled != tc.wantEnabled {
				t.Fatalf("unknown=%t enabled=%t, want unknown=%t enabled=%t (%+v)", status.Unknown, status.Enabled, tc.wantUnknown, tc.wantEnabled, status)
			}
			if !strings.Contains(status.Message, tc.wantMessage) {
				t.Fatalf("message %q does not contain %q", status.Message, tc.wantMessage)
			}
			encoded, _ := json.Marshal(status)
			if got := strings.Contains(string(encoded), `"unknown":true`); got != tc.wantUnknown {
				t.Fatalf("JSON carries unknown=%t, want %t: %s", got, tc.wantUnknown, encoded)
			}
		})
	}
}
