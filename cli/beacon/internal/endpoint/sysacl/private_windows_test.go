//go:build windows

package sysacl

import (
	"path/filepath"
	"testing"
)

// A file only this account and SYSTEM can open is private; the same bytes are refused once the
// ExposedTo rules (tested on every platform) find another account on it, which this test cannot set
// up without privilege, so it checks the accepted case and the size bound.
func TestReadPrivateFileReadsAUserSecretFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "headers")
	secret := "authorization=Bearer s3cret\r\n"
	if err := WriteUserSecretFile(path, []byte(secret)); err != nil {
		t.Fatal(err)
	}
	got, err := ReadPrivateFile(path, 1024)
	if err != nil || string(got) != secret {
		t.Fatalf("ReadPrivateFile = %q, %v", got, err)
	}
	if _, err := ReadPrivateFile(path, 4); err == nil {
		t.Fatal("an oversized file was read")
	}
	got, err = ReadTrustedFile(path, 1024)
	if err != nil || string(got) != secret {
		t.Fatalf("ReadTrustedFile = %q, %v", got, err)
	}
}
