//go:build windows

package asymptote

import (
	"fmt"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/loggroup"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/sysacl"
)

// writeSystemMetadataHashKey replaces the system key file with data, readable as the log is: by
// Users beside a shared log, by the readers group beside a restricted one, and in both cases
// controlled by SYSTEM and Administrators alone (sysacl.ReadableSecretFileDACL).
func writeSystemMetadataHashKey(path string, data []byte, restricted bool) error {
	readers, err := metadataHashKeyReaders(restricted)
	if err != nil {
		return err
	}
	return sysacl.WriteReadableSecretFile(path, data, readers)
}

// setSystemMetadataHashKeyAccess gives the existing key file at path the DACL
// writeSystemMetadataHashKey would, without reading or rewriting the file.
func setSystemMetadataHashKeyAccess(path string, restricted bool) error {
	readers, err := metadataHashKeyReaders(restricted)
	if err != nil {
		return err
	}
	return sysacl.SetReadableSecretFileDACL(path, readers)
}

func metadataHashKeyReaders(restricted bool) (string, error) {
	if !restricted {
		return sysacl.SharedLogReadersSID, nil
	}
	sid, found, err := loggroup.SID(loggroup.Name)
	if err != nil {
		return "", err
	}
	if !found {
		return "", fmt.Errorf("the %s group does not exist", loggroup.Name)
	}
	return sid, nil
}
