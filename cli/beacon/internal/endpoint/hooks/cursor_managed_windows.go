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

// secureManagedCursorPaths gives %ProgramData%\Cursor and Beacon's system hooks tree the protected
// DACL (SYSTEM and Administrators full control, Users read and execute) before writing. Because
// standard accounts may create folders directly under %ProgramData%, an existing %ProgramData%\Cursor
// owned by or replaceable by a non-administrator is refused before any write.
func secureManagedCursorPaths(hooksDir, logPath string) error {
	obj, err := sysacl.ReadObject(hooksDir)
	switch {
	case err == nil:
		if problems := codexParentProblems(obj); len(problems) > 0 {
			return fmt.Errorf("%s is not safe to hold the hooks Cursor runs for every account: %s. "+
				"Give it to Administrators and reset its access list, then install again: "+
				"takeown /a /f %q && icacls %q /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX",
				hooksDir, strings.Join(problems, "; "), hooksDir, hooksDir)
		}
	case !errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("read the security of %s: %w", hooksDir, err)
	}
	if err := sysacl.SecureSystemTree(hooksDir); err != nil {
		return fmt.Errorf("secure %s: %w", hooksDir, err)
	}
	root := sysacl.SystemRoot(endpointconfig.SystemBaseDir())
	return sysacl.SecureSystemTree(root, filepath.Dir(logPath))
}
