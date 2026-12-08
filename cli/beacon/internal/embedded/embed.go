package embedded

import (
	"embed"
	"io/fs"
	"runtime"
	"sync"
)

// hooksFiles holds hooks.bin, the hooks binary for the platform this build targets, which the
// build writes in place (make build-hooks-current, GoReleaser, CI). It is gitignored, so the
// pattern also matches hooks.bin.README, which is tracked: a checkout that never built the hooks
// binary still compiles, and HasEmbeddedBinary reports that it has none.
//
//go:embed hooks.bin*
var hooksFiles embed.FS

const hooksBinaryName = "hooks.bin"

// HooksBinary returns the embedded hooks binary, or nil when the build embedded none. It is read
// once, on first use, so commands that never install hooks do not copy it.
var HooksBinary = sync.OnceValue(func() []byte {
	data, err := hooksFiles.ReadFile(hooksBinaryName)
	if err != nil {
		return nil
	}
	return data
})

// BinaryStem is the hook binary's name without any platform extension.
//
// Detection matches on this rather than on GetBinaryName. A command containing
// "beacon-hooks.exe" also contains "beacon-hooks", so the stem recognizes both spellings, while
// the platform-specific name recognizes only one -- which meant a Windows Beacon could not see a
// hook command written without the extension, and would neither repair nor remove it. Settings
// files are synced between machines and written by older builds, so both spellings genuinely occur.
//
// Writing still uses GetBinaryName: what we install must be the name this platform can execute.
const BinaryStem = "beacon-hooks"

// GetBinaryName returns the appropriate binary name for the current platform
func GetBinaryName() string {
	if runtime.GOOS == "windows" {
		return "beacon-hooks.exe"
	}
	return "beacon-hooks"
}

// HasEmbeddedBinary reports whether the build embedded a real hooks binary: none when hooks.bin
// was never built, and not the PLACEHOLDER text an older `make clean` left in its place.
func HasEmbeddedBinary() bool {
	info, err := fs.Stat(hooksFiles, hooksBinaryName)
	return err == nil && info.Size() > 100
}
