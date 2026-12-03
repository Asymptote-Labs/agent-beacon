package diagnostics

import (
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"
)

// A permission error is the account's limit, not the file's state, so it must not read as the
// file being missing or the check failing.
func TestFileChecksReportUnknownWhenStatIsDenied(t *testing.T) {
	denied := &fs.PathError{Op: "CreateFile", Path: "runtime.jsonl", Err: fs.ErrPermission}
	dir := t.TempDir()
	file := dir + "/runtime.jsonl"
	if err := os.WriteFile(file, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(file)
	_, missing := os.Stat(dir + "/absent")

	tests := []struct {
		name       string
		check      Check
		wantStatus string
		wantProof  string
	}{
		{"required file denied", fileCheck("config", "p", true, nil, denied), StatusUnknown, "permission_denied"},
		{"optional file denied", fileCheck("runtime_log", "p", false, nil, denied), StatusUnknown, "permission_denied"},
		{"log permissions denied", logPermissionsCheck("p", false, nil, denied), StatusUnknown, "permission_denied"},
		{"optional file missing", fileCheck("runtime_log", "p", false, nil, missing), StatusWarn, "missing_optional_file"},
		{"required file missing", fileCheck("config", "p", true, nil, missing), StatusFail, "stat_failed"},
		{"other stat error", fileCheck("config", "p", true, nil, errors.New("i/o error")), StatusFail, "stat_failed"},
		{"file present", fileCheck("runtime_log", file, false, info, nil), StatusOK, "file_exists"},
		{"log missing", logPermissionsCheck("p", false, nil, missing), StatusWarn, "runtime_log_missing"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.check.Status != tc.wantStatus || tc.check.Evidence != tc.wantProof {
				t.Fatalf("got status=%q evidence=%q, want %q %q (%+v)", tc.check.Status, tc.check.Evidence, tc.wantStatus, tc.wantProof, tc.check)
			}
			if tc.wantStatus == StatusUnknown && !strings.Contains(tc.check.Message, "Access") && !strings.Contains(tc.check.Message, "permission denied") {
				t.Fatalf("an unknown check must carry the reason, got %q", tc.check.Message)
			}
		})
	}
}
