//go:build windows

package cmd

import (
	"path/filepath"
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/launchpkg"
	"golang.org/x/sys/windows"
)

// inventoryScanPrivileged reports whether the inventory scan of home must be confined: this
// process runs as LocalSystem (the system inventory task) or with an elevated token, and home is
// not its own profile. The console user can plant junctions and symlinks in their profile; read
// unconfined, those would put SYSTEM-only files into the inventory log.
var inventoryScanPrivileged = func(home string) bool {
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil {
		return true
	}
	if !token.IsElevated() && !user.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return false
	}
	own, err := token.GetUserProfileDirectory()
	if err != nil {
		return true
	}
	return !strings.EqualFold(filepath.Clean(own), filepath.Clean(home))
}

// packagesAsUser resolves packages in this process: Windows has no way here to run the resolver
// as the console user. The answer is only which package and registry a server names, never file
// contents, and it reads launcher config the way the unconfined scan did before the scan was
// confined; a confined scan given no resolver would hold every package back as private.
func packagesAsUser(_ int, _ string) (packageResolver, error) {
	return func(env launchpkg.RegistryEnv, queries []launchpkg.Query) ([]launchpkg.Answer, error) {
		return launchpkg.ResolveAll(env, queries), nil
	}, nil
}
