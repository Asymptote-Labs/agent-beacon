package hooks

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/sysacl"
)

// secureManagedCodexPaths gives the managed Codex hooks file's folder and the hooks binary's the
// protected DACL of Beacon's system tree (SYSTEM and Administrators full control, Users read and
// run), before either is written. By default every account may create files under %ProgramData%,
// and both are run for every account by Codex: a hooks.json or a beacon-hooks.exe another account
// could change would run that account's command as everyone who opens Codex.
//
// %ProgramData%\OpenAI\Codex is Codex's own system folder, so its contents are kept unless they are
// unsafe, which sysacl.SecureSystemTree resets (and links in it are removed). Its parent,
// %ProgramData%\OpenAI, is left as it is, but no account other than an administrator may own it or
// hold a right on it that would let them remove or rename what is in it, or change its DACL or
// owner (sysacl.ReplaceableBy): any of those could swap the secured Codex folder for one of their
// own. A standard user who created it before the install keeps Full Control through its CREATOR
// OWNER entry even after `takeown`, so the error names both fixes.
func secureManagedCodexPaths(hooksDir, logPath string) error {
	return secureManagedFolder("the hooks Codex runs", hooksDir, logPath, nil)
}

// secureManagedFolder is secureManagedCodexPaths for any runtime's administrator folder dir, which
// holds what (in the refusal's words) for every account: dir gets the protected DACL of Beacon's
// system tree, its parent must be one no other account can replace dir in, and Beacon's own tree,
// which holds the hooks binary, is secured again. Pinned runtime telemetry
// (SecureManagedSettingsFolder) uses it for Codex's requirements.toml and Claude Code's
// managed-settings.d.
//
// With own nil, everything in dir is held to Beacon's rules (sysacl.SecureSystemTree, which removes
// links), as for Codex's system folder, where Beacon has always written. With own set, only dir's
// own access list and Beacon's files named there are changed (sysacl.SecureFolderFor), and a link
// is refused rather than removed: Claude Code's managed-settings.d holds an administrator's own
// drop-ins, which may be links on purpose.
func secureManagedFolder(what, dir, logPath string, own []string) error {
	parent := filepath.Dir(dir)
	obj, err := sysacl.ReadObject(parent)
	switch {
	case err == nil:
		if problems := codexParentProblems(obj); len(problems) > 0 {
			return fmt.Errorf("%s is not safe to hold %s for every account: %s, so another account could replace %s. "+
				"Give it to Administrators and reset its access list, then install again: "+
				"takeown /a /f %q && icacls %q /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX",
				parent, what, strings.Join(problems, "; "), dir, parent, parent)
		}
	case !errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("read the security of %s: %w", parent, err)
	}
	secure := func() error { return sysacl.SecureSystemTree(dir) }
	if own != nil {
		secure = func() error { return sysacl.SecureFolderFor(dir, own...) }
	}
	if err := secure(); err != nil {
		return fmt.Errorf("secure %s: %w", dir, err)
	}
	// The binary lives in Beacon's own tree, which install secures; a standalone hooks install
	// secures it again. The log directory has its own ACL (sysacl.SecureLogDir) and is skipped.
	root := sysacl.SystemRoot(endpointconfig.SystemBaseDir())
	return sysacl.SecureSystemTree(root, filepath.Dir(logPath))
}

// codexParentProblems says why another account could replace the Codex folder inside the folder
// obj describes; empty when none could.
func codexParentProblems(obj sysacl.Object) []string {
	var problems []string
	if !obj.OwnedByAdministrators() {
		problems = append(problems, "it is owned by "+obj.Owner)
	}
	if sids := sysacl.ReplaceableBy(obj); len(sids) > 0 {
		problems = append(problems, "its access list lets "+strings.Join(sids, ", ")+" remove, rename or re-permission what is in it")
	}
	return problems
}
