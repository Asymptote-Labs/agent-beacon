package systemfile

import "os"

// Owner is nil on Windows, where an ACL, not an owner and group, decides who reads the file.
func Owner(os.FileInfo) *OwnerIDs { return nil }
