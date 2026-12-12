package selfupdate

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The updater runs as root, and sudo's PATH can name a directory an ordinary account writes. A
// pkgutil, installer, dpkg or gpgv there must never be the one it runs.
func TestSystemToolsAreNeverTakenFromPATH(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the updater runs msiexec by its System32 path on Windows")
	}
	dir := t.TempDir()
	for name := range systemTools {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	for name := range systemTools {
		path, err := systemToolPath(name)
		if err != nil {
			continue // not installed on this machine
		}
		if !filepath.IsAbs(path) || strings.HasPrefix(path, dir) {
			t.Errorf("systemToolPath(%s) = %s, want a path in %v", name, path, systemToolDirs)
		}
		if parent := filepath.Dir(path); !strings.Contains(strings.Join(systemToolDirs, "\n"), parent) {
			t.Errorf("systemToolPath(%s) = %s, outside %v", name, path, systemToolDirs)
		}
	}
	if path, err := verifierPath("gpgv"); err == nil && strings.HasPrefix(path, dir) {
		t.Errorf("verifierPath(gpgv) = %s, from PATH", path)
	}
	// execRun runs the resolved path: with PATH holding only the planted copies, a tool missing
	// from the system directories fails instead of running the plant.
	for name := range systemTools {
		if _, err := systemToolPath(name); err == nil {
			continue
		}
		if _, err := execRun(t.Context(), name, "--version"); err == nil || !strings.Contains(err.Error(), "executable file not found in") {
			t.Errorf("execRun(%s) = %v, want not found", name, err)
		}
	}
}
