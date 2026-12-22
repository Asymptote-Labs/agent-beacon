package hooks

import (
	"encoding/json"
	"path/filepath"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/userfile"
)

// maxHookConfigBytes bounds what TargetWritesTo reads of one file. Every hook config and plugin
// Beacon writes is a few kilobytes; a larger file is not one of them.
const maxHookConfigBytes = 8 << 20

// TargetWritesTo reports whether target's Beacon hooks at opts' level write to logPath, and the
// file that holds them. A system install configures each person's runtimes with hooks whose
// --log is the system log, and a system uninstall removes exactly those: a person's own user-mode
// endpoint writes to a log under their home, and its hooks stay. A runtime holds one set of
// Beacon's hooks per file (installing replaces them), so the log one of them names is the log
// they all write to.
//
// Codex is asked of the person's own hooks.json, never of the managed copy CodexHookStatus may
// report in its place. Every other target is asked of the file its Path names (each file of it,
// when that is a plugin directory), whether or not its status calls it installed: for the plugins
// and extensions "installed" also means reachable (the home's hooks binary exists and the file
// names it), and a copy whose binary is gone or moved still names the log and is still Beacon's to
// remove. What is read is whether a --log in it names logPath, in any of the ways Beacon writes
// one (a quoted shell word, an argv element, a JSON or TOML string); which entries are Beacon's is
// left to the target's own uninstall, which checks its marker as it removes them.
//
// Nothing here calls a target's Status: root runs this in every account's home before deciding
// whether to start a child as that account, and Status reads with plain os calls (a FIFO or a link
// to /dev/zero planted at a config path would hang it or exhaust its memory) and for some runtimes
// does more than read. The one read is hookFilesWriteTo's, through userfile.
func TargetWritesTo(target Target, opts RuntimeOptions, logPath string) (string, bool) {
	if logPath == "" || target.Path == nil {
		return "", false
	}
	path, err := target.Path(opts.Level)
	if err != nil || path == "" {
		return "", false
	}
	if target.Name == "codex" {
		return path, CodexUserHooksWriteTo(path, logPath)
	}
	return path, hookFilesWriteTo(path, logPath)
}

// hookFilesWriteTo reports whether the regular file at path, or a regular file directly inside
// the directory at path, names logPath as a hook's --log. Files are read through userfile, so a
// privileged caller cannot be led out of the account's home by a link.
func hookFilesWriteTo(path, logPath string) bool {
	info, err := userfile.Lstat(path)
	if err != nil {
		return false
	}
	if info.Mode().IsRegular() {
		return hookFileWritesTo(path, info.Size(), logPath)
	}
	if !info.IsDir() {
		return false
	}
	entries, err := userfile.ReadDir(path)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}
		child, err := entry.Info()
		if err != nil {
			continue
		}
		if hookFileWritesTo(filepath.Join(path, entry.Name()), child.Size(), logPath) {
			return true
		}
	}
	return false
}

func hookFileWritesTo(path string, size int64, logPath string) bool {
	if size > maxHookConfigBytes {
		return false
	}
	data, err := userfile.ReadFileLimit(path, maxHookConfigBytes)
	if err != nil {
		return false
	}
	return textNamesLog(string(data), logPath)
}

// textNamesLog reports whether text has a --log flag whose value is logPath: the flag, then only
// quotes, spaces, commas or a colon (how a shell word, an argv array and a JSON string separate
// them), then the path, ending at a quote, a space, a comma, a bracket or the end. The path is
// matched as written, as a JSON string escapes it, and with a Windows path's forward slashes
// (anyWindowsHookShell).
func textNamesLog(text, logPath string) bool {
	spellings := []string{logPath}
	if encoded, err := json.Marshal(logPath); err == nil {
		if escaped := string(encoded[1 : len(encoded)-1]); escaped != logPath {
			spellings = append(spellings, escaped)
		}
	}
	if hooksOnWindows {
		if slashed := strings.ReplaceAll(logPath, `\`, "/"); slashed != logPath {
			spellings = append(spellings, slashed)
		}
	}
	const flag = "--log"
	for rest := text; ; {
		i := strings.Index(rest, flag)
		if i < 0 {
			return false
		}
		rest = rest[i+len(flag):]
		value := strings.TrimLeft(rest, " \t\"',:\\")
		if len(value) == len(rest) && rest != "" {
			// --log-path, --logfile and the like are other flags.
			continue
		}
		for _, spelling := range spellings {
			if !strings.HasPrefix(value, spelling) {
				continue
			}
			after := value[len(spelling):]
			if after == "" || strings.ContainsAny(after[:1], "'\"\\ \t\r\n,]") {
				return true
			}
		}
	}
}
