package hooks

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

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
// %ProgramData%\OpenAI, is left as it is, but must be owned by an administrator: whoever owns it
// could replace the Codex folder with one of their own after Beacon secured it.
func secureManagedCodexPaths(hooksDir, logPath string) error {
	parent := filepath.Dir(hooksDir)
	obj, err := sysacl.ReadObject(parent)
	switch {
	case err == nil && !obj.OwnedByAdministrators():
		return fmt.Errorf("%s is owned by %s, not an administrator, who could replace %s and the hooks Codex runs for every account; give it to Administrators (takeown /a /f %q) and install again", parent, obj.Owner, hooksDir, parent)
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("read the security of %s: %w", parent, err)
	}
	if err := sysacl.SecureSystemTree(hooksDir); err != nil {
		return fmt.Errorf("secure %s: %w", hooksDir, err)
	}
	// The binary lives in Beacon's own tree, which install secures; a standalone hooks install
	// secures it again. The log directory has its own ACL (sysacl.SecureLogDir) and is skipped.
	root := sysacl.SystemRoot(endpointconfig.SystemBaseDir())
	return sysacl.SecureSystemTree(root, filepath.Dir(logPath))
}
