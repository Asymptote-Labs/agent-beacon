package selfupdate

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// systemToolDirs are the only directories the updater takes a system tool from. The updater runs
// as root, often under sudo, whose PATH can name directories an ordinary account writes (a
// Homebrew prefix, ~/bin); a pkgutil, installer, dpkg or gpgv found there would run as root. These
// directories are root's own on macOS and Linux.
var systemToolDirs = []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"}

// systemTools are the programs the updater runs by name. execRun resolves each to its path in
// systemToolDirs and never through PATH. The runner seam still sees the bare name, so tests that
// stand in for these programs are unchanged.
var systemTools = map[string]bool{
	"pkgutil":   true,
	"stapler":   true,
	"spctl":     true,
	"installer": true,
	"dpkg":      true,
	"rpm":       true,
	"gpgv":      true,
	"sqv":       true,
}

// systemToolPath is the path of a system tool in systemToolDirs. On Windows, which has none of
// these tools, and for any other name, it is the name unchanged.
func systemToolPath(name string) (string, error) {
	if runtime.GOOS == "windows" || !systemTools[name] {
		return name, nil
	}
	for _, dir := range systemToolDirs {
		path := filepath.Join(dir, name)
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
			return path, nil
		}
	}
	// Worded as exec.LookPath words it, which staplerUnavailable recognizes.
	return "", fmt.Errorf("%s: executable file not found in %s", name, strings.Join(systemToolDirs, ":"))
}

// hasSystemTool reports whether a system tool is installed in systemToolDirs.
func hasSystemTool(name string) bool {
	_, err := systemToolPath(name)
	return err == nil
}
