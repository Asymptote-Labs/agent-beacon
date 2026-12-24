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
	return process{executable: strings.TrimSuffix(executable, " (deleted)"), parent: parent}, true
}
