//go:build !windows

package sysacl

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestReadPrivateFileRefusesWhatOthersCanRead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "headers")
	secret := "authorization=Bearer s3cret\n"
	if err := os.WriteFile(path, []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadPrivateFile(path, 1024)
	if err != nil || string(got) != secret {
		t.Fatalf("ReadPrivateFile(0600) = %q, %v", got, err)
	}

	for _, mode := range []os.FileMode{0o640, 0o604, 0o620, 0o644} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		_, err := ReadPrivateFile(path, 1024)
		if err == nil || !strings.Contains(err.Error(), "open to other accounts") {
			t.Fatalf("ReadPrivateFile(%04o) = %v, want it refused", mode, err)
		}
		if strings.Contains(err.Error(), "s3cret") {
			t.Fatalf("the error carries the file's content: %v", err)
		}
	}
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPrivateFile(path, 10); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("an oversized file = %v, want it refused", err)
	}
	if _, err := ReadPrivateFile(dir, 1024); err == nil {
		t.Fatal("a directory was read")
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err == nil {
		if _, err := ReadPrivateFile(fifo, 1024); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("a FIFO = %v, want it refused without blocking", err)
		}
	}
	if _, err := ReadPrivateFile(filepath.Join(dir, "missing"), 1024); !os.IsNotExist(err) {
		t.Fatalf("a missing file = %v, want not exist", err)
	}
}

func TestReadTrustedFileAllowsReadOnlyAndRefusesWritableByOthers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vector.toml")
	body := "[sources.in]\ntype = \"demo_logs\"\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []os.FileMode{0o600, 0o640, 0o644, 0o444} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		got, err := ReadTrustedFile(path, 1024)
		if err != nil || string(got) != body {
			t.Fatalf("ReadTrustedFile(%04o) = %q, %v", mode, got, err)
		}
	}
	for _, mode := range []os.FileMode{0o660, 0o664, 0o602, 0o666} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		_, err := ReadTrustedFile(path, 1024)
		if err == nil || !strings.Contains(err.Error(), "writable by other accounts") {
			t.Fatalf("ReadTrustedFile(%04o) = %v, want it refused", mode, err)
		}
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadTrustedFile(path, 5); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("an oversized file = %v, want it refused", err)
	}
}
