//go:build !unix

package textscan

import "os"

func openPlan(path string) (*os.File, error) { return os.Open(path) }

// trustedPlanFile accepts any plan on a platform without POSIX owners: a Windows system store
// lives under %ProgramData%, whose ACL the installer sets.
func trustedPlanFile(os.FileInfo, int) error { return nil }
