package agentproc

import (
	"bytes"
	"os"
	"strconv"
	"strings"
)

func inspect(pid int) (process, bool) {
	dir := "/proc/" + strconv.Itoa(pid)
	stat, err := os.ReadFile(dir + "/stat")
	if err != nil {
		return process{}, false
	}
	// pid (comm) state ppid ...: comm can itself hold spaces and parentheses.
	fields := bytes.Fields(stat[bytes.LastIndexByte(stat, ')')+1:])
	if len(fields) < 2 {
		return process{}, false
	}
	parent, err := strconv.Atoi(string(fields[1]))
	if err != nil {
		return process{}, false
	}
	// An agent that updated itself while running has had its program unlinked.
	executable, _ := os.Readlink(dir + "/exe")
	args, _ := os.ReadFile(dir + "/cmdline")
	trimmed := strings.TrimSuffix(executable, " (deleted)")
	return process{executable: trimmed, args: fields0(args), parent: parent, replaced: trimmed != executable}, true
}

func codexProcesses() []int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	uid := []byte("\nUid:\t" + strconv.Itoa(os.Getuid()) + "\t")
	var pids []int
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		if comm, err := os.ReadFile("/proc/" + entry.Name() + "/comm"); err != nil || !bytes.HasPrefix(comm, []byte("codex")) {
			continue
		}
		// The directory's owner is root for a process that made itself private; status names its account.
		if status, err := os.ReadFile("/proc/" + entry.Name() + "/status"); err == nil && bytes.Contains(status, uid) {
			pids = append(pids, pid)
		}
	}
	return pids
}

func environ(pid int) []string {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/environ")
	if err != nil {
		return nil
	}
	return fields0(data)
}

// fields0 splits a NUL-terminated list.
func fields0(data []byte) []string {
	data = bytes.TrimRight(data, "\x00")
	if len(data) == 0 {
		return nil
	}
	return strings.Split(string(data), "\x00")
}
