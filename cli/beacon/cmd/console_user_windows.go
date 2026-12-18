//go:build windows

package cmd

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// windowsActiveConsoleUsers resolves the people whose runtime configuration a system install
// should reach.
//
// This is the gap that made the Linux package install useless: a system endpoint configured the
// *installing* account's Claude Code and Codex settings, which for a package install is root rather
// than the person at the keyboard, so the collector was healthy and captured nothing. Windows has no
// SUDO_USER to answer it with, and the shape of the question is different enough to be worth stating.
//
// A privileged run -- LocalSystem (an MSI custom action, the scheduled inventory task, a fleet
// management agent) or an elevated administrator -- sets up everyone signed in to the machine: the
// person at the console and everyone in a Remote Desktop session, connected or disconnected. The
// account running it is not the answer even when elevated: "Run as administrator" with a separate
// administrator account, and a remote PowerShell session, are not the person who uses the machine,
// and an administrator elevating in their own session is signed in, so is found anyway.
//
// An unprivileged run (the SCCM guide's per-user application, which runs as each person) can only
// write its own profile, so it answers with the account running it.
func windowsActiveConsoleUsers() ([]consoleUserInfo, error) {
	privileged, err := windowsSetsUpOthers()
	if err != nil {
		return nil, err
	}
	if !privileged {
		info, ok, err := currentWindowsUser()
		if err != nil || !ok {
			return nil, err
		}
		return []consoleUserInfo{info}, nil
	}
	return windowsSignedInUsers()
}

// windowsActiveConsoleUser is the first of windowsActiveConsoleUsers: the person at the console
// when someone is signed in there, otherwise the first person in a Remote Desktop session.
func windowsActiveConsoleUser() (consoleUserInfo, bool, error) {
	users, err := windowsActiveConsoleUsers()
	if len(users) == 0 {
		return consoleUserInfo{}, false, err
	}
	return users[0], true, nil
}

// windowsSetsUpOthers reports whether this process may write other people's profiles: it runs as
// LocalSystem or with an elevated token.
func windowsSetsUpOthers() (bool, error) {
	isSystem, err := runningAsLocalSystem()
	if err != nil || isSystem {
		return isSystem, err
	}
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return false, fmt.Errorf("open this process's access token: %w", err)
	}
	defer token.Close()
	return token.IsElevated(), nil
}

// windowsRunsAsSignedInPerson reports whether the account running this process is one of the
// people signed in to the machine, so a privileged install may set up its own runtimes as well:
// an administrator elevating in their own session is, while LocalSystem, a service account, a
// separate administrator account and a remote PowerShell session's account are not.
func windowsRunsAsSignedInPerson() bool {
	if isSystem, err := runningAsLocalSystem(); err != nil || isSystem {
		return false
	}
	current, ok, err := currentWindowsUser()
	if err != nil || !ok {
		return false
	}
	users, _ := windowsSignedInUsers()
	for _, info := range users {
		if strings.EqualFold(info.Username, current.Username) {
			return true
		}
	}
	return false
}

// runningAsLocalSystem reports whether this process's own account is LocalSystem.
//
// Compared by SID rather than by name: the account renders as "NT AUTHORITY\SYSTEM" in English and
// differently in every other display language, and a name comparison would quietly take the wrong
// branch on a localized machine.
func runningAsLocalSystem() (bool, error) {
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return false, fmt.Errorf("open this process's access token: %w", err)
	}
	defer token.Close()

	user, err := token.GetTokenUser()
	if err != nil {
		return false, fmt.Errorf("read the account this process runs as: %w", err)
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return false, fmt.Errorf("resolve the LocalSystem security identifier: %w", err)
	}
	return user.User.Sid.Equals(system), nil
}

// currentWindowsUser describes the account this process is already running as.
func currentWindowsUser() (consoleUserInfo, bool, error) {
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return consoleUserInfo{}, false, fmt.Errorf("open this process's access token: %w", err)
	}
	defer token.Close()
	return describeTokenUser(token)
}

// windowsSignedInUsers is everyone signed in to the machine, each once, in orderWindowsSessions'
// order. Like the Linux lookup, a session whose person cannot be resolved is skipped, and an error
// is returned only when nobody could be.
func windowsSignedInUsers() ([]consoleUserInfo, error) {
	console := windows.WTSGetActiveConsoleSessionId()
	sessions, err := listWindowsSessions()
	if err != nil {
		// Without the list, the console session still answers for the person at the keyboard.
		info, ok, consoleErr := windowsSessionUser(console)
		if ok {
			return []consoleUserInfo{info}, nil
		}
		return nil, errors.Join(err, consoleErr)
	}
	var users []consoleUserInfo
	var errs []error
	seen := map[string]bool{}
	for _, session := range orderWindowsSessions(sessions, console) {
		info, ok, err := windowsSessionUser(session.ID)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		key := strings.ToLower(info.Username)
		if !ok || seen[key] {
			continue
		}
		seen[key] = true
		users = append(users, info)
	}
	if len(users) == 0 && len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return users, nil
}

// listWindowsSessions lists the sessions on this machine: the console's, each Remote Desktop
// session, and session 0, where services run.
func listWindowsSessions() ([]windowsSession, error) {
	var infos *windows.WTS_SESSION_INFO
	var count uint32
	if err := windows.WTSEnumerateSessions(0, 0, 1, &infos, &count); err != nil {
		return nil, fmt.Errorf("list the signed-in sessions: %w", err)
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(infos)))
	sessions := make([]windowsSession, 0, count)
	for _, info := range unsafe.Slice(infos, count) {
		sessions = append(sessions, windowsSession{ID: info.SessionID, State: info.State})
	}
	return sessions, nil
}

// windowsSessionUser finds whoever is signed in to one session.
//
// LocalSystem reads the account and profile directory from the session's own token. An elevated
// administrator may not ask for that token (it takes SeTcbPrivilege, which only LocalSystem holds),
// so it reads the session's account name and resolves the account. A session nobody is signed in
// to -- the console at the sign-in screen, or one that ended since the list was taken -- is an
// absence, not an error to fail an install over.
func windowsSessionUser(id uint32) (consoleUserInfo, bool, error) {
	if id == 0xFFFFFFFF {
		// No session is attached to the console: a headless machine, or the console mid-boot.
		return consoleUserInfo{}, false, nil
	}
	var token windows.Token
	err := windows.WTSQueryUserToken(id, &token)
	if err == nil {
		defer token.Close()
		return describeTokenUser(token)
	}
	if !errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD) {
		return consoleUserInfo{}, false, nil
	}
	return windowsSessionUserByName(id)
}

// windowsSessionUserByName resolves a session's person from the account name the session reports.
func windowsSessionUserByName(id uint32) (consoleUserInfo, bool, error) {
	name := wtsSessionString(id, wtsUserName)
	if name == "" {
		return consoleUserInfo{}, false, nil
	}
	account := qualifiedAccountName(wtsSessionString(id, wtsDomainName), name)
	// The account's SID, then its profile. Not os/user.Lookup: it also reads the account's primary
	// group with NetUserGetInfo, which fails for accounts that are not local, such as Microsoft Entra
	// ID accounts, and would leave those people set up by nobody.
	sid, _, _, err := windows.LookupSID("", account)
	if err != nil {
		return consoleUserInfo{}, false, fmt.Errorf("resolve %s, signed in to session %d: %w", account, id, err)
	}
	// The name as Windows renders it for the SID, as a session read through its token is named, so
	// one person is never listed twice under two spellings.
	if acct, domain, _, err := sid.LookupAccount(""); err == nil && acct != "" {
		account = qualifiedAccountName(domain, acct)
	}
	// A profile that is not there would have its runtimes configured in a directory nobody uses.
	home := profileImagePath(sid.String())
	if home == "" {
		return consoleUserInfo{}, false, nil
	}
	if info, err := os.Stat(home); err != nil || !info.IsDir() {
		return consoleUserInfo{}, false, nil
	}
	return consoleUserInfo{Username: account, HomeDir: home}, true, nil
}

// profileImagePath is the profile directory Windows records for an account SID, or "" when it has
// none.
func profileImagePath(sid string) string {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\`+sid, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer key.Close()
	value, _, err := key.GetStringValue("ProfileImagePath")
	if err != nil {
		return ""
	}
	path, err := registry.ExpandString(value)
	if err != nil {
		return ""
	}
	return path
}

// WTS_INFO_CLASS values for WTSQuerySessionInformationW.
const (
	wtsUserName   = 5
	wtsDomainName = 7
)

var procWTSQuerySessionInformationW = windows.NewLazySystemDLL("wtsapi32.dll").NewProc("WTSQuerySessionInformationW")

// wtsSessionString reads one text property of a session, or "" when it has none.
func wtsSessionString(id uint32, class uint32) string {
	var buf *uint16
	var size uint32
	// WTS_CURRENT_SERVER_HANDLE is 0.
	r, _, _ := procWTSQuerySessionInformationW.Call(0, uintptr(id), uintptr(class),
		uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&size)))
	if r == 0 || buf == nil {
		return ""
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(buf)))
	return strings.TrimSpace(windows.UTF16PtrToString(buf))
}

// describeTokenUser reads the account name and profile directory out of an access token.
//
// The profile directory comes from the token rather than from %SystemDrive%\Users\<name>. That
// convention is a default, not a rule: profiles can be redirected, roam, live on another volume, or
// carry a suffix when a name collides with an existing profile directory. Assembling the path by hand
// would configure a directory the person does not use, and the failure would be silence.
func describeTokenUser(token windows.Token) (consoleUserInfo, bool, error) {
	user, err := token.GetTokenUser()
	if err != nil {
		return consoleUserInfo{}, false, fmt.Errorf("read the account from the access token: %w", err)
	}
	account, domain, _, err := user.User.Sid.LookupAccount("")
	if err != nil {
		return consoleUserInfo{}, false, fmt.Errorf("resolve a name for the account: %w", err)
	}
	home, err := token.GetUserProfileDirectory()
	if err != nil {
		return consoleUserInfo{}, false, fmt.Errorf("read the profile directory for %s: %w", account, err)
	}
	if account == "" || home == "" {
		// Nothing to configure, and saying so beats returning a half-identified user that a caller
		// would then use to build paths.
		return consoleUserInfo{}, false, nil
	}
	return consoleUserInfo{Username: qualifiedAccountName(domain, account), HomeDir: home}, true, nil
}

// qualifiedAccountName renders DOMAIN\user, which is how Windows names an account and how an operator
// reading `endpoint status` will recognize it. The domain is omitted when there is none to report.
func qualifiedAccountName(domain, account string) string {
	if domain == "" {
		return account
	}
	return domain + `\` + account
}
