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

// secureManagedCopilotPaths gives Copilot CLI's policy.d folder and Beacon's system hooks tree the
// protected DACL (SYSTEM and Administrators full control, Users read and execute) before writing.
// Both %ProgramData%\GitHub and %ProgramData%\GitHub\Copilot must be owned by Administrators and
// non-replaceable by standard users so no unprivileged account can swap out policy.d.
func secureManagedCopilotPaths(hooksDir, logPath string) error {
	copilotParent := filepath.Dir(hooksDir)
	vendorParent := filepath.Dir(copilotParent)
	for _, ancestor := range []string{vendorParent, copilotParent} {
		obj, err := sysacl.ReadObject(ancestor)
		switch {
		case err == nil:
			if problems := codexParentProblems(obj); len(problems) > 0 {
				return fmt.Errorf("%s is not safe to hold the policy hooks GitHub Copilot CLI runs for every account: %s, so another account could replace %s. "+
					"Give it to Administrators and reset its access list, then install again: "+
					"takeown /a /f %q && icacls %q /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX",
					ancestor, strings.Join(problems, "; "), hooksDir, ancestor, ancestor)
			}
		case !errors.Is(err, fs.ErrNotExist):
			return fmt.Errorf("read the security of %s: %w", ancestor, err)
		}
	}
	if err := sysacl.SecureSystemTree(hooksDir); err != nil {
		return fmt.Errorf("secure %s: %w", hooksDir, err)
	}
	root := sysacl.SystemRoot(endpointconfig.SystemBaseDir())
	return sysacl.SecureSystemTree(root, filepath.Dir(logPath))
}
