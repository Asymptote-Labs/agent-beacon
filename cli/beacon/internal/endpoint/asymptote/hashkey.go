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
// gives the file the access the runtime log at logPath has (see MetadataHashKeyFileName). A file
// that holds no key is an error, never replaced: the key names every event this endpoint has
// forwarded.
func EnsureMetadataHashKey(userMode bool, logPath string) (created bool, err error) {
	return settleMetadataHashKey(MetadataHashKeyPath(userMode), userMode, logAccessRestricted(userMode, logPath), true)
}

// SettleMetadataHashKeyAccess gives the endpoint's key, when it has one, the access the runtime log
// at logPath has now, and makes none. Whatever changes the log's access calls it right after, so the
// key is never readable by an account the log has stopped letting in.
func SettleMetadataHashKeyAccess(userMode bool, logPath string) error {
	_, err := settleMetadataHashKey(MetadataHashKeyPath(userMode), userMode, logAccessRestricted(userMode, logPath), false)
	return err
}

func logAccessRestricted(userMode bool, logPath string) bool {
	return !userMode && asymptoteobserve.RuntimeLogAccessRestricted(logPath)
}

// settleMetadataHashKey rewrites the key at path with the access userMode and restricted call for,
// minting it first when it is missing and mint is set; a missing key without mint is left missing.
func settleMetadataHashKey(path string, userMode, restricted, mint bool) (created bool, err error) {
	key, err := ReadMetadataHashKey(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if !mint {
			return false, nil
		}
		minted, mintErr := asymptoteobserve.NewMetadataHashKey()
		if mintErr != nil {
			return false, fmt.Errorf("make the metadata hash key: %w", mintErr)
		}
		key, created = []byte(minted), true
	case err != nil:
		return false, fmt.Errorf("read the metadata hash key: %w; remove it to make a new one, which changes the id of every event forwarded from now on", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false, err
	}
	data := append(key, '\n')
	if userMode {
		err = sysacl.WriteUserSecretFile(path, data)
	} else {
		err = writeSystemMetadataHashKey(path, data, restricted)
	}
	if err != nil {
		return false, fmt.Errorf("write the metadata hash key %s: %w", path, err)
	}
	return created, nil
}

// removeMetadataHashKey deletes the key, with the install id it belongs to.
func removeMetadataHashKey(userMode bool) error {
	if err := os.Remove(MetadataHashKeyPath(userMode)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
