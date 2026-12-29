package agentproc

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// maxEditorAncestors bounds the walk to the editor: the agent, a wrapper and its script, then the
// extension host and the editor's own processes above it.
const maxEditorAncestors = 16

// maxProductBytes bounds the read of an editor's product.json, which is tens of kilobytes.
const maxProductBytes = 1 << 20

// editorVersion matches the version an editor gives itself (1.151.1, 3.29.0-insider).
var editorVersion = regexp.MustCompile(`^[0-9]+(\.[0-9]+){1,3}([-+][0-9A-Za-z.-]+)?$`)

// EditorVersion is the version of ide, a name LaunchFor gives, when one of this hook's ancestors is
// that editor's program, and "" otherwise. An editor's extension runs the agent from the editor's
// extension host with nothing in its environment that says the version; the editor's product.json
// does, and it is the version the editor's terminals put in TERM_PROGRAM_VERSION.
func EditorVersion(ide string) string {
	mu.Lock()
	defer mu.Unlock()
	version, ok := editorVersions[ide]
	if !ok {
		version = live.editorVersion(ide, os.Getppid())
		editorVersions[ide] = version
	}
	return version
}

// editorVersions keeps EditorVersion's answers, under mu: a hook writes several events.
var editorVersions = map[string]string{}

func (s system) editorVersion(ide string, pid int) string {
	if ide == "" {
		return ""
	}
	for i := 0; i < maxEditorAncestors && pid > 1; i++ {
		p, ok := s.inspect(pid)
		if !ok {
			return ""
		}
		if filepath.IsAbs(p.executable) && asymptoteobserve.IDEOfProgram(p.executable) == ide {
			return productVersion(p.executable)
		}
		pid = p.parent
	}
	return ""
}

// productVersion reads the version from the product.json of the editor installation holding
// program: <name>.app/Contents/Resources/app on macOS, resources/app beside the program on Linux and
// Windows, and beside the node of a remote window's server.
func productVersion(program string) string {
	var candidates []string
	if lower := strings.ToLower(program); len(lower) == len(program) {
		if i := strings.Index(lower, ".app/contents/"); i >= 0 {
			candidates = append(candidates, filepath.Join(program[:i+len(".app/contents/")], "Resources", "app", "product.json"))
		}
	}
	dir := filepath.Dir(program)
	candidates = append(candidates, filepath.Join(dir, "resources", "app", "product.json"), filepath.Join(dir, "product.json"))
	for _, candidate := range candidates {
		if version := readProductVersion(candidate); version != "" {
			return version
		}
	}
	return ""
}

func readProductVersion(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return ""
	}
	var product struct {
		Version string `json:"version"`
	}
	if err := json.NewDecoder(io.LimitReader(f, maxProductBytes)).Decode(&product); err != nil {
		return ""
	}
	if len(product.Version) > 64 || !editorVersion.MatchString(product.Version) {
		return ""
	}
	return product.Version
}
