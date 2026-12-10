//go:build windows

package ca

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The directory is created with a protected access list naming only SYSTEM, Administrators and, for
// an account that is neither, the running account, and the files written into it inherit exactly
// that.
func TestLoadOrCreateKeepsTheCAPrivateOnWindows(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "netd")
	if _, err := LoadOrCreate(dir, "Test CA", month, testDomains); err != nil {
		t.Fatal(err)
	}
	me, err := currentUser()
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{dir, filepath.Join(dir, KeyFile), filepath.Join(dir, CertFile)} {
		sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		if err := judge(path, sd, path == dir, true, me); err != nil {
			t.Errorf("%s: %v (%s)", path, err, sd)
		}
		if path == dir && !strings.HasPrefix(dacl(sd), "D:P") {
			t.Errorf("%s: the access list is not protected: %s", path, sd)
		}
	}
}

// A CA an administrator creates (the CLI runs `beacon-netd init` elevated) is one the service,
// running as SYSTEM, accepts: nothing in it names the administrator's own account.
func TestACAAnAdministratorCreatesIsOneSystemAccepts(t *testing.T) {
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		t.Fatal(err)
	}
	if admin, err := windows.Token(0).IsMember(admins); err != nil || !admin {
		t.Skip("not running as an administrator")
	}
	dir := filepath.Join(t.TempDir(), "netd")
	if _, err := LoadOrCreate(dir, "Test CA", month, testDomains); err != nil {
		t.Fatal(err)
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{dir, filepath.Join(dir, KeyFile), filepath.Join(dir, CertFile)} {
		sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		if err := judge(path, sd, path == dir, true, system); err != nil {
			t.Errorf("%s: SYSTEM would refuse it: %v (%s)", path, err, sd)
		}
	}
}

// The rules on a security descriptor, whatever the running account may set on a real file.
func TestJudgeRefusesOtherOwnersAndOpenAccess(t *testing.T) {
	me, err := currentUser()
	if err != nil {
		t.Fatal(err)
	}
	mine := "(A;OICI;FA;;;" + me.String() + ")"
	for _, c := range []struct {
		name          string
		sddl          string
		dir, private  bool
		wantRefused   bool
		wantInMessage string
	}{
		{"system and administrators", "O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", true, true, false, ""},
		{"owned by administrators", "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" + mine, true, true, false, ""},
		{"owned by me", "O:" + me.String() + "D:P(A;OICI;FA;;;SY)" + mine, true, true, false, ""},
		{"owned by Users", "O:BUD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", true, true, true, "owned by another account"},
		{"owned by Everyone", "O:WDD:P(A;;FA;;;SY)", false, true, true, "owned by another account"},
		{"no access list", "O:SYD:NO_ACCESS_CONTROL", false, true, true, "no access list"},
		{"directory that inherits", "O:SYD:(A;OICI;FA;;;SY)", true, true, true, "not protected"},
		{"file that inherits from a protected directory", "O:SYD:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)", false, true, false, ""},
		{"readable by Users", "O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FR;;;BU)", true, true, true, "accessible to other accounts"},
		{"key readable by Users", "O:SYD:P(A;;FA;;;SY)(A;;FR;;;BU)", false, true, true, "accessible to other accounts"},
		{"key readable by Everyone", "O:SYD:P(A;;FA;;;SY)(A;;GR;;;WD)", false, true, true, "accessible to other accounts"},
		{"certificate readable by Users", "O:SYD:P(A;;FA;;;SY)(A;;FR;;;BU)", false, false, false, ""},
		{"certificate writable by Users", "O:SYD:P(A;;FA;;;SY)(A;;FW;;;BU)", false, false, true, "accessible to other accounts"},
		{"certificate deletable by Users", "O:SYD:P(A;;FA;;;SY)(A;;SD;;;BU)", false, false, true, "accessible to other accounts"},
		{"denying Users is fine", "O:SYD:P(D;;FA;;;BU)(A;;FA;;;SY)", false, true, false, ""},
		{"an inherit-only entry still reaches what is created", "O:SYD:P(A;OICI;FA;;;SY)(A;OICIIO;FA;;;BU)", true, true, true, "accessible to other accounts"},
	} {
		sd, err := windows.SecurityDescriptorFromString(c.sddl)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		err = judge(`C:\x`, sd, c.dir, c.private, me)
		if refused := err != nil; refused != c.wantRefused || (err != nil && !strings.Contains(err.Error(), c.wantInMessage)) {
			t.Errorf("%s: judge = %v, want refused %v (%q)", c.name, err, c.wantRefused, c.wantInMessage)
		}
	}
}

// A directory that already grants access to others, or that takes its access from its parent, is
// refused before anything is written into it.
func TestLoadOrCreateRefusesADirectoryOthersCanReachOnWindows(t *testing.T) {
	me, err := currentUser()
	if err != nil {
		t.Fatal(err)
	}
	open := filepath.Join(t.TempDir(), "open")
	createDir(t, open, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;"+me.String()+")(A;OICI;FR;;;BU)")
	inherits := filepath.Join(t.TempDir(), "inherits")
	if err := os.Mkdir(inherits, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{open, inherits} {
		if _, err := LoadOrCreate(dir, "Test CA", month, testDomains); err == nil {
			t.Fatalf("%s was used", dir)
		}
		if entries, _ := os.ReadDir(dir); len(entries) != 0 {
			t.Fatalf("wrote %d files into the refused directory %s", len(entries), dir)
		}
	}
}

// A key someone gave Users access to is no longer loaded.
func TestLoadOrCreateRefusesAKeyUsersCanRead(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "netd")
	if _, err := LoadOrCreate(dir, "Test CA", month, testDomains); err != nil {
		t.Fatal(err)
	}
	me, err := currentUser()
	if err != nil {
		t.Fatal(err)
	}
	setDACL(t, filepath.Join(dir, KeyFile), "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;"+me.String()+")(A;;FR;;;BU)")
	if _, err := LoadOrCreate(dir, "Test CA", month, testDomains); err == nil || !strings.Contains(err.Error(), "accessible to other accounts") {
		t.Fatalf("a key readable by Users: %v", err)
	}
}

// A key owned by another account is not loaded. Giving a file away needs SeRestorePrivilege, which
// an elevated administrator (as on CI) has; elsewhere the rule is covered by
// TestJudgeRefusesOtherOwnersAndOpenAccess.
func TestLoadOrCreateRefusesAKeyOwnedByAnotherAccount(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "netd")
	if _, err := LoadOrCreate(dir, "Test CA", month, testDomains); err != nil {
		t.Fatal(err)
	}
	if !enablePrivilege("SeRestorePrivilege") {
		t.Skip("cannot give a file to another account without SeRestorePrivilege")
	}
	users, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(filepath.Join(dir, KeyFile), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION, users, nil, nil, nil); err != nil {
		t.Skipf("cannot give the key to Users: %v", err)
	}
	if _, err := LoadOrCreate(dir, "Test CA", month, testDomains); err == nil || !strings.Contains(err.Error(), "owned by another account") {
		t.Fatalf("a key owned by Users: %v", err)
	}
}

// A directory that is a junction, a key that is a symbolic link, and a key with another name
// elsewhere are refused.
func TestLoadOrCreateRefusesLinksOnWindows(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if _, err := LoadOrCreate(real, "Test CA", month, testDomains); err != nil {
		t.Fatal(err)
	}

	junction := filepath.Join(base, "junction")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", junction, real).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v: %s", err, out)
	}
	if _, err := LoadOrCreate(junction, "Test CA", month, testDomains); err == nil || !strings.Contains(err.Error(), "not a plain directory") {
		t.Fatalf("a junction to the CA directory: %v", err)
	}

	hard := filepath.Join(base, "hard")
	if err := makePrivateDir(hard); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(real, KeyFile), filepath.Join(hard, KeyFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(real, CertFile), filepath.Join(hard, CertFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreate(hard, "Test CA", month, testDomains); err == nil || !strings.Contains(err.Error(), "hard links") {
		t.Fatalf("a hard-linked key: %v", err)
	}

	linked := filepath.Join(base, "linked")
	if err := makePrivateDir(linked); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(real, KeyFile), filepath.Join(linked, KeyFile)); err != nil {
		t.Skipf("symbolic links need a privilege or developer mode: %v", err)
	}
	if _, err := LoadOrCreate(linked, "Test CA", month, testDomains); err == nil || !strings.Contains(err.Error(), "not a plain file") {
		t.Fatalf("a symbolically linked key: %v", err)
	}
}

func createDir(t *testing.T, dir, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		t.Fatal(err)
	}
	err = windows.CreateDirectory(p, sa)
	runtime.KeepAlive(sd)
	if err != nil {
		t.Fatal(err)
	}
}

func setDACL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	runtime.KeepAlive(sd)
}

// enablePrivilege asks to enable a privilege in the process's token.
func enablePrivilege(name string) bool {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &token); err != nil {
		return false
	}
	defer token.Close()
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr(name), &luid); err != nil {
		return false
	}
	privileges := windows.Tokenprivileges{PrivilegeCount: 1}
	privileges.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	// AdjustTokenPrivileges also succeeds for a privilege the token does not hold, without
	// enabling it; the caller finds out when the privileged call fails.
	return windows.AdjustTokenPrivileges(token, false, &privileges, 0, nil, nil) == nil
}

// dacl is the DACL part of a security descriptor's string form.
func dacl(sd *windows.SECURITY_DESCRIPTOR) string {
	s := sd.String()
	if i := strings.Index(s, "D:"); i >= 0 {
		return s[i:]
	}
	return ""
}
