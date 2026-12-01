package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/antigravitysession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/spf13/cobra"
)

func TestEndpointAntigravityStatusJSONIncludesDefaultBrainDirs(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	savedAntigravity, savedEndpoint := endpointAntigravityOpts, endpointOpts
	t.Cleanup(func() { endpointAntigravityOpts, endpointOpts = savedAntigravity, savedEndpoint })
	endpointAntigravityOpts.brainDir = ""
	endpointAntigravityOpts.statePath = filepath.Join(home, "state.json")
	endpointOpts.userMode, endpointOpts.systemMode, endpointOpts.jsonOutput = true, false, true

	var output bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&output)
	if err := runEndpointAntigravityStatus(cmd, nil); err != nil {
		t.Fatal(err)
	}
	var report struct {
		BrainDirs []string `json:"brain_dirs"`
	}
	if err := json.Unmarshal(output.Bytes(), &report); err != nil {
		t.Fatalf("status --json is not JSON: %v\n%s", err, output.String())
	}
	want := antigravitysession.DefaultBrainDirs()
	if len(report.BrainDirs) != len(want) || report.BrainDirs[0] != want[0] || report.BrainDirs[1] != want[1] {
		t.Fatalf("brain_dirs = %v, want %v", report.BrainDirs, want)
	}
}

func TestEndpointAntigravityStatusErrorNamesTheFailingDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		// Reading a regular file as a directory is not-exist there, which List treats as no conversations.
		t.Skip("a file in place of the brain directory reads as not-exist on Windows")
	}
	home := t.TempDir()
	testenv.SetHome(t, home)
	brain := filepath.Join(home, "not-a-directory")
	if err := os.WriteFile(brain, []byte("file"), 0o644); err != nil {
		t.Fatal(err)
	}
	savedAntigravity, savedEndpoint := endpointAntigravityOpts, endpointOpts
	t.Cleanup(func() { endpointAntigravityOpts, endpointOpts = savedAntigravity, savedEndpoint })
	endpointAntigravityOpts.brainDir = brain
	endpointOpts.userMode, endpointOpts.systemMode = true, false

	err := runEndpointAntigravityStatus(&cobra.Command{}, nil)
	if err == nil || !strings.HasPrefix(err.Error(), brain+": ") {
		t.Fatalf("status error = %v, want it to start with the failing directory", err)
	}
}

func TestReportAntigravitySweepNamesCheckedDirectoriesWhenEmpty(t *testing.T) {
	savedAntigravity, savedEndpoint := endpointAntigravityOpts, endpointOpts
	t.Cleanup(func() { endpointAntigravityOpts, endpointOpts = savedAntigravity, savedEndpoint })
	endpointAntigravityOpts.print = false
	endpointOpts.jsonOutput = false
	var output bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&output)
	dirs := []string{"/first/brain", "/second/brain"}
	reportAntigravitySweep(cmd, antigravitysession.SummaryResult{}, dirs)
	if !strings.Contains(output.String(), "  checked: "+strings.Join(dirs, ", ")+"\n") {
		t.Fatalf("output = %q, want checked directories", output.String())
	}
}
