package agentproc

import (
	"bytes"
	"os"

	"golang.org/x/sys/unix"
)

func inspect(pid int) (process, bool) {
	info, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return process{}, false
	}
	p := process{parent: int(info.Eproc.Ppid)}
	if buf, err := unix.SysctlRaw("kern.procargs2", pid); err == nil {
		p.executable, p.args, _ = parseProcArgs(buf, false)
	}
	return p, true
}

func codexProcesses() []int {
	processes, err := unix.SysctlKinfoProcSlice("kern.proc.uid", os.Getuid())
	if err != nil {
		return nil
	}
	var pids []int
	for i := range processes {
		if bytes.HasPrefix(processes[i].Proc.P_comm[:], []byte("codex")) {
			pids = append(pids, int(processes[i].Proc.P_pid))
		}
	}
	return pids
}

func environ(pid int) []string {
	buf, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil {
		return nil
	}
	_, _, env := parseProcArgs(buf, true)
	return env
}
