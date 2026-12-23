package asymptoteobserve

import (
	"os"
	"os/user"
	"sync"
	"sync/atomic"
)

// ProcessUser is the account a writer records its events under: the person a cloud agent run
// names (BEACON_CLOUD_USER_ID_HASH, then BEACON_CLOUD_USER_ID), and otherwise the account the
// process runs as -- its numeric uid on POSIX, its SID on Windows -- named by $USER, $USERNAME or
// the account's own name.
//
// Every writer records it, so one person's reports agree on user.uid whichever capture path wrote
// them, as a restricted-mode socket peer's and a peer-attributed export's do from the account the
// kernel verified. An action is scoped by it (ActionOf): a report from another account never joins
// an action this account's reports name.
//
// While RecordAs is in effect it returns that account instead: a system sweep runs as root and
// reads another person's session store, and the events it writes are that person's.
func ProcessUser() UserInfo {
	if account := recordedAs.Load(); account != nil {
		return *account
	}
	name := FirstNonEmpty(os.Getenv("USER"), os.Getenv("USERNAME"))
	uid := FirstNonEmpty(os.Getenv("BEACON_CLOUD_USER_ID_HASH"), os.Getenv("BEACON_CLOUD_USER_ID"))
	if uid == "" || name == "" {
		if current, err := processAccount(); err == nil {
			uid = FirstNonEmpty(uid, current.Uid)
			name = FirstNonEmpty(name, current.Username)
		}
	}
	return UserInfo{Name: name, UID: uid}
}

// ProcessUserMap is ProcessUser as an event built as a map carries it -- the hook adapter's events
// -- so an action derived from the map is scoped by the same account as the line the writer
// appends.
func ProcessUserMap() map[string]interface{} {
	account := ProcessUser()
	user := map[string]interface{}{"name": account.Name}
	if account.UID != "" {
		user["uid"] = account.UID
	}
	return user
}

// processAccount is looked up once: the account a process runs as does not change, and a hook
// writes several events per run.
var processAccount = sync.OnceValues(user.Current)

// recordedAs is the account RecordAs set, nil when none is.
var recordedAs atomic.Pointer[UserInfo]

// RecordAs makes ProcessUser, and so NewEvent, name account until restore is called: a privileged
// session sweep reading a console user's session store records the sessions under that user, not
// under root. It is process-wide, like the home a sweep swaps in, and restore puts back whatever
// was in effect before.
func RecordAs(account UserInfo) (restore func()) {
	previous := recordedAs.Swap(&account)
	return func() { recordedAs.Store(previous) }
}
