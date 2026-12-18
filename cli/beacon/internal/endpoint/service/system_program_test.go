package service

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A system unit runs its program as root, so install refuses one another account could replace:
// the Homebrew beacon sudo finds first on PATH, or the collector beside it.
func TestCheckSystemProgramRefusesAProgramAnotherAccountControls(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("system services on Windows run what the MSI installed; the check is a no-op there")
	}
	program := filepath.Join(t.TempDir(), "beacon")
	if err := os.WriteFile(program, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(program, 4242, 4242); err != nil {
			t.Fatal(err)
		}
	}
	old := geteuid
	t.Cleanup(func() { geteuid = old })

	geteuid = func() int { return 0 }
	err := CheckSystemProgram(false, program)
	if err == nil || !strings.Contains(err.Error(), "would run as root") {
		t.Fatalf("CheckSystemProgram(system) = %v, want a refusal", err)
	}
	if err := CheckSystemProgram(true, program); err != nil {
		t.Fatalf("a user unit runs as its user: %v", err)
	}
	if err := CheckSystemProgram(false, "/usr/bin/env"); err != nil {
		t.Fatalf("a program root owns: %v", err)
	}

	// Only root can install a system unit, so an ordinary account's tests are not checked.
	geteuid = func() int { return 501 }
	if err := CheckSystemProgram(false, program); err != nil {
		t.Fatalf("not root: %v", err)
	}
}

// Every WriteUnit of a system unit asks the check before it writes anything.
func TestSystemWriteUnitsAskTheCheckFirst(t *testing.T) {
	refused := errors.New("refused")
	var asked []string
	old := checkSystemProgram
	t.Cleanup(func() { checkSystemProgram = old })
	checkSystemProgram = func(userMode bool, program string) error {
		if userMode {
			return nil
		}
		asked = append(asked, program)
		return refused
	}

	if _, err := (Manager{Kind: KindSupervised}).WriteUnit("/x/beacon-otelcol", "/x/config.yaml"); !errors.Is(err, refused) {
		t.Errorf("collector WriteUnit = %v, want the refusal", err)
	}
	if job := (InventoryManager{}).job(); job.Supported() {
		if _, err := job.WriteUnit("/x/beacon", ""); !errors.Is(err, refused) {
			t.Errorf("inventory WriteUnit = %v, want the refusal", err)
		}
	}
	if job := (SessionSyncManager{}).job(); job.Supported() {
		if _, err := job.WriteUnit("/x/beacon", ""); !errors.Is(err, refused) {
			t.Errorf("session sync WriteUnit = %v, want the refusal", err)
		}
	}
	if m := (ForwarderManager{}); m.Supported() {
		if _, err := m.WriteUnit("/x/vector", "/x/vector.toml"); !errors.Is(err, refused) {
			t.Errorf("forwarder WriteUnit = %v, want the refusal", err)
		}
	}
	if m := (UpdaterManager{}); m.Supported() {
		if _, err := m.WriteUnit("/x/beacon"); !errors.Is(err, refused) {
			t.Errorf("updater WriteUnit = %v, want the refusal", err)
		}
	}
	if len(asked) == 0 {
		t.Fatal("no WriteUnit asked the check")
	}
}
