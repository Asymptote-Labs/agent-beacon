package agentproc

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

func inspect(pid int) (process, bool) {
	parent, ok := parentOf(uint32(pid))
	if !ok {
		return process{}, false
	}
	p := process{parent: int(parent)}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return p, true
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	size := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &size) == nil {
		p.executable = windows.UTF16ToString(buf[:size])
	}
	// Windows keeps the parent's id after the parent exits and can give it to a new process. A
	// parent that started after its child is not its parent.
	if started, ok := startTime(h); ok {
		if ph, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, parent); err == nil {
			defer windows.CloseHandle(ph)
			if parentStarted, ok := startTime(ph); ok && parentStarted > started {
				p.parent = 0
			}
		}
	}
	return p, true
}

func startTime(h windows.Handle) (int64, bool) {
	var created, exited, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &created, &exited, &kernel, &user); err != nil {
		return 0, false
	}
	return created.Nanoseconds(), true
}

func parentOf(pid uint32) (uint32, bool) {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return 0, false
	}
	defer windows.CloseHandle(snapshot)
	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err = windows.Process32First(snapshot, &entry); err == nil; err = windows.Process32Next(snapshot, &entry) {
		if entry.ProcessID == pid {
			return entry.ParentProcessID, true
		}
	}
	return 0, false
}

// Codex's shared background server runs only on Unix.
func codexProcesses() []int { return nil }

func environ(int) []string { return nil }
