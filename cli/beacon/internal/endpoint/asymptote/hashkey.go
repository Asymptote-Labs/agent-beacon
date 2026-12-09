package asymptote

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/sysacl"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/managedprivacy"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// MetadataHashKeyFileName is the file, in the endpoint's base directory, that holds the key keyed
// and omit metadata hashing use (asymptoteobserve.MetadataDigest): 64 hex digits on a line, the
// format Vector's directory secret backend reads. The name is the secret's name in vector.toml.
//
// It lives beside config.json rather than in the asymptote directory, which only root (SYSTEM)
// can open, because `beacon share` and the diagnostics bundle run as the person and must write the
// same keyed values forwarding does. It is readable by exactly the accounts that can read the
// runtime log, who hold the content the key protects anyway: everyone for a shared system log
// (0644, root-owned; Users on Windows), root and the readers group for a restricted one (0640
// root:beacon-log; the group's SID on Windows), the account itself in user mode (0600). Only root
// (SYSTEM, Administrators) can write it.
//
// It is made the first time keyed or omit is chosen and is never sent anywhere. It lives as long
// as the install id: a re-connect, which rotates the device key, keeps it, so event ids stay
// stable across reconnects; disconnect without --keep-credentials and uninstall remove both, and
// the next connect is a new device with a new key.
const MetadataHashKeyFileName = "metadata-hash-key"

// metadataHashSecretBackend is the Vector secret backend that reads the key's directory.
const metadataHashSecretBackend = "beacon_metadata"

// MetadataHashKeyPath is the key file for the selected endpoint mode.
func MetadataHashKeyPath(userMode bool) string {
	return filepath.Join(endpointconfig.BaseDir(userMode), MetadataHashKeyFileName)
}

// metadataHashKeyed reports whether forwarding in privacyMode with metadataHash needs the key:
// only Metadata-only output keys anything, and plain keys nothing.
func metadataHashKeyed(privacyMode, metadataHash string) bool {
	return privacyMode == managedprivacy.MetadataOnly && metadataHash != asymptoteobserve.MetadataHashPlain
}

// ReadMetadataHashKey reads the key file at path. Its errors never quote the file.
func ReadMetadataHashKey(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	key, err := asymptoteobserve.ParseMetadataHashKey(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return key, nil
}

// EnsureMetadataHashKey makes sure the endpoint has its key, minting one when there is none, and
// gives the file the access the runtime log at logPath has (see MetadataHashKeyFileName). A key
// that is there is checked and left as written. A file that holds no key is an error, never
// replaced: the key names every event this endpoint has forwarded.
func EnsureMetadataHashKey(userMode bool, logPath string) error {
	path := MetadataHashKeyPath(userMode)
	restricted := logAccessRestricted(userMode, logPath)
	_, err := ReadMetadataHashKey(path)
	switch {
	case err == nil:
		if userMode {
			return nil
		}
		return setSystemMetadataHashKeyAccess(path, restricted)
	case !errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("read the metadata hash key: %w; remove it to make a new one, which changes the id of every event forwarded from now on", err)
	}
	minted, err := asymptoteobserve.NewMetadataHashKey()
	if err != nil {
		return fmt.Errorf("make the metadata hash key: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data := []byte(minted + "\n")
	if userMode {
		err = sysacl.WriteUserSecretFile(path, data)
	} else {
		err = writeSystemMetadataHashKey(path, data, restricted)
	}
	if err != nil {
		return fmt.Errorf("write the metadata hash key %s: %w", path, err)
	}
	return nil
}

// SettleMetadataHashKeyAccess gives the system endpoint's key file, when there is one, the access
// the runtime log at logPath has now. It changes only the file's mode and group (its DACL on
// Windows): it never reads, checks or rewrites the key, so a key that is damaged still gets the
// log's access, and only the forwarder's reconcile reports it. Whatever changes the log's access
// calls it right after, so the key is never readable by an account the log has stopped letting in.
// A user endpoint's key is private to its account whatever the log's access.
func SettleMetadataHashKeyAccess(userMode bool, logPath string) error {
	if userMode {
		return nil
	}
	err := setSystemMetadataHashKeyAccess(MetadataHashKeyPath(userMode), logAccessRestricted(userMode, logPath))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func logAccessRestricted(userMode bool, logPath string) bool {
	return !userMode && asymptoteobserve.RuntimeLogAccessRestricted(logPath)
}

// removeMetadataHashKey deletes the key, with the install id it belongs to.
func removeMetadataHashKey(userMode bool) error {
	if err := os.Remove(MetadataHashKeyPath(userMode)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
