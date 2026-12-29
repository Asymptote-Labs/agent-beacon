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

// maxProductBytes bounds the read of an editor's product.json, which is tens of kilobytes.
const maxProductBytes = 1 << 20

// editorVersion matches the version an editor gives itself (1.151.1, 3.29.0-insider).
var editorVersion = regexp.MustCompile(`^[0-9]+(\.[0-9]+){1,3}([-+][0-9A-Za-z.-]+)?$`)

// EditorVersion is the version of ide, a name LaunchFor gives, when the process that started
// harness's agent that ran this hook is that editor's program, and "" otherwise. An editor's
// extension runs the agent from the editor's extension host with nothing in its environment that
// says the version; the editor's product.json does, and it is the version the editor's terminals
// put in TERM_PROGRAM_VERSION.
func EditorVersion(harness, ide string) string {
	agent := Find(harness)
	mu.Lock()
	defer mu.Unlock()
	key := harness + "\x00" + ide
	version, ok := editorVersions[key]
	if !ok {
		version = live.editorVersionOf(ide, agent.launcher)
		editorVersions[key] = version
	}
	return version
}

// editorVersions keeps EditorVersion's answers, under mu: a hook writes several events.
var editorVersions = map[string]string{}

// editorVersionOf is the version of ide when launcher, the process that started the agent, is its
// program. Only that process counts: an editor further up (one whose terminal started the editor
// that runs the agent) is not the one running it. A program replaced since it started has another
// version on disk than the one running.
func (s system) editorVersionOf(ide string, launcher int) string {
	if ide == "" || launcher <= 1 {
		return ""
	}
	p, ok := s.inspect(launcher)
	if !ok || p.replaced || !filepath.IsAbs(p.executable) || asymptoteobserve.IDEOfProgram(p.executable) != ide {
		return ""
	}
	return productVersion(p.executable)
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
