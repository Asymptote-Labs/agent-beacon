package shellcmd

import (
	"path"
	"strings"
)

// RelativeDir returns the literal relative directory in which Commands[index] runs when a
// single cd or pushd changed it from the command line's unknown starting directory. It reports
// false for an absolute or unknown target, an isolated change, or more than one directory change.
// Command.Dir remains reserved for absolute directories or relative changes from a known Dir.
func (l Line) RelativeDir(index int) (string, bool) {
	if index < 0 || index >= len(l.Commands) {
		return "", false
	}
	command := &l.Commands[index]
	if !command.AfterCD || command.Dir != "" || !command.dirSet {
		return "", false
	}
	for i := index - 1; i >= 0; i-- {
		change := &l.Commands[i]
		if change.source != command.source || change.shell != command.shell || change.Nested || change.InScript || change.execEnd != 0 {
			continue
		}
		switch change.unwrapped.program {
		case "cd", "pushd":
		default:
			if change.unwrapped.program == "popd" {
				return "", false
			}
			continue
		}
		if change.AfterCD || change.Dir != "" || change.scopeEnd != 0 || i < len(l.Earlier) && (len(l.Earlier[i]) != 0 || len(l.Later[i]) != 0) {
			return "", false
		}
		target, ok := relativeDirectoryTarget(change)
		if !ok {
			return "", false
		}
		return target, true
	}
	return "", false
}

// DirChanged reports whether a cd, pushd or popd earlier in the line changed the directory the
// command runs in. Unlike AfterCD, a change inside a subshell or substitution that ended before
// the command does not count.
func (c Command) DirChanged() bool {
	return c.dirSet
}

func relativeDirectoryTarget(command *Command) (string, bool) {
	words, ok := command.Unwrapped()
	if !ok {
		return "", false
	}
	var target *Word
	for i := 1; i < len(words); i++ {
		word := &words[i]
		if word.Known && word.Text == "--" && target == nil {
			if i+1 < len(words) {
				target = &words[i+1]
			}
			break
		}
		if word.Known && strings.HasPrefix(word.Text, "-") && len(word.Text) > 1 {
			continue
		}
		target = word
		break
	}
	if target == nil || !target.Known || target.Text == "" || target.Text == "-" || strings.HasPrefix(target.Text, "+") || path.IsAbs(target.Text) {
		return "", false
	}
	// A drive letter (C:/x, C:x) or a backslash is a Windows path a POSIX clean cannot read.
	if strings.Contains(target.Text, `\`) || len(target.Text) >= 2 && target.Text[1] == ':' {
		return "", false
	}
	return path.Clean(target.Text), true
}
