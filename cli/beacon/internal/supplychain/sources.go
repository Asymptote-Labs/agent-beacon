package supplychain

import (
	"bufio"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/launchpkg"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/shellcmd"
)

// Environment is where FromLine looks for the registry and index settings a package manager
// reads besides its command line: the environment it inherits and its config files.
type Environment struct {
	// Registries is what npm, pnpm, yarn, bun, pip, pipx and uv read (launchpkg.LocalRegistries),
	// and where cargo's config is found: the home, the working directory and the environment.
	Registries launchpkg.RegistryEnv
	// GoEnvFile is the file `go env -w` writes, "" when there is none.
	GoEnvFile string
	// DirUnknown says Registries.WorkingDir is not where the command ran (a recorded command
	// whose directory was not recorded or is not on this machine), so a project config there
	// cannot be read and every npm, PyPI and cargo package is held back.
	DirUnknown bool
}

// CurrentEnvironment is this process's: a command checked here runs with its environment, in
// its working directory.
func CurrentEnvironment() Environment {
	env := Environment{Registries: launchpkg.CurrentRegistryEnv()}
	vars := environMap(env.Registries.Environ)
	switch v, set := vars["GOENV"]; {
	case set && v == "off":
	case set && v != "":
		env.GoEnvFile = v
	default:
		if dir, err := os.UserConfigDir(); err == nil {
			env.GoEnvFile = filepath.Join(dir, "go", "env")
		}
	}
	return env
}

// sources says which packages of a command line may come from somewhere other than their
// ecosystem's public registry although the line names no other registry: because the
// environment, an assignment on the line, a config file the package manager reads, or an option
// the install command passes says so. Such a package's name may be private, so it is not sent.
type sources struct {
	env Environment
	// environ is the inherited environment followed by every assignment on the line, which
	// wins over it.
	environ []string
	base    launchpkg.Registries
	byDir   map[string]launchpkg.Registries
	// goAll holds back every Go module; goPatterns are GOPRIVATE, GONOPROXY, GONOSUMDB and
	// GOINSECURE, whose modules are private.
	goAll      bool
	goPatterns []string
	// cargoAll holds back every crate: the environment points cargo at another registry.
	cargoAll bool
	cargoDir map[string]bool
}

// goPrivateKeys are the go settings whose patterns name private modules.
var goPrivateKeys = []string{"GOPRIVATE", "GONOPROXY", "GONOSUMDB", "GOINSECURE"}

func newSources(env Environment, read shellcmd.Line) *sources {
	s := &sources{env: env, byDir: map[string]launchpkg.Registries{}, cargoDir: map[string]bool{}}
	s.environ = append([]string(nil), env.Registries.Environ...)
	var lineUnknown []string
	for _, c := range read.Commands {
		for _, a := range c.Env {
			s.environ = append(s.environ, a.Name+"="+assignValue(a.Value))
			if !a.Value.Known {
				lineUnknown = append(lineUnknown, a.Name)
			}
		}
		// export, declare, env and the like take assignments as words.
		for _, w := range c.Argv {
			text := w.Unquoted
			if w.Known {
				text = w.Text
			}
			if name, _, ok := strings.Cut(text, "="); ok && (isEnvName(name) || strings.HasPrefix(name, "npm_config_")) {
				s.environ = append(s.environ, text)
				if !w.Known {
					lineUnknown = append(lineUnknown, name)
				}
			}
		}
	}
	reg := env.Registries
	reg.Environ = s.environ
	s.base = launchpkg.LocalRegistries(reg)

	// Go: `go env -w` settings, under the environment, under the line.
	goVars := map[string]string{}
	if env.GoEnvFile != "" {
		lines, err := readLines(env.GoEnvFile)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			s.goAll = true
		}
		for _, line := range lines {
			if k, v, ok := strings.Cut(line, "="); ok {
				goVars[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
	}
	for k, v := range environMap(s.environ) {
		goVars[k] = v
	}
	for _, name := range lineUnknown {
		if strings.HasPrefix(name, "GO") {
			s.goAll = true
		}
	}
	if _, ok := goVars["GOENV"]; ok && goVars["GOENV"] != "off" && goVars["GOENV"] != env.GoEnvFile {
		s.goAll = true
	}
	if proxy := goVars["GOPROXY"]; proxy != "" {
		first := strings.FieldsFunc(proxy, func(r rune) bool { return r == ',' || r == '|' })
		if len(first) == 0 || strings.TrimRight(strings.TrimSpace(first[0]), "/") != "https://proxy.golang.org" {
			s.goAll = true
		}
	}
	for _, key := range goPrivateKeys {
		if v := goVars[key]; v != "" {
			s.goPatterns = append(s.goPatterns, v)
		}
	}

	// Cargo: an environment variable that sets the default registry, names one, or replaces a source.
	for k := range environMap(s.environ) {
		if k == "CARGO_REGISTRY_DEFAULT" || strings.HasPrefix(k, "CARGO_REGISTRIES_") || strings.HasPrefix(k, "CARGO_SOURCE_") ||
			k == "CARGO_HOME" && containsName(lineUnknown, k) {
			s.cargoAll = true
		}
	}
	return s
}

// private reports whether p, which command c installs, may come from another registry.
func (s *sources) private(c shellcmd.Command, p shellcmd.PackageInstall) bool {
	if commandSetsSource(c, p.Ecosystem) {
		return true
	}
	dir, known := s.env.Registries.WorkingDir, !s.env.DirUnknown
	if c.AfterCD {
		// A directory that is not here has no project config to read.
		dir, known = c.Dir, c.Dir != "" && isDir(c.Dir)
	}
	switch p.Ecosystem {
	case shellcmd.EcosystemNPM, shellcmd.EcosystemPyPI:
		if !known {
			return true
		}
		return s.registries(dir).Private(p.Ecosystem, p.Name)
	case shellcmd.EcosystemGolang:
		return s.goAll || matchesGoPatterns(s.goPatterns, p.Name)
	case shellcmd.EcosystemCargo:
		return s.cargoAll || !known || s.cargoConfigured(dir)
	}
	return true
}

func (s *sources) registries(dir string) launchpkg.Registries {
	if dir == s.env.Registries.WorkingDir {
		return s.base
	}
	if reg, ok := s.byDir[dir]; ok {
		return reg
	}
	env := s.env.Registries
	env.Environ, env.WorkingDir = s.environ, dir
	reg := launchpkg.LocalRegistries(env)
	s.byDir[dir] = reg
	return reg
}

// cargoConfigured reports whether cargo's config, in CARGO_HOME or in a directory cargo walks up
// through from dir, replaces crates.io, sets a default registry or names one.
func (s *sources) cargoConfigured(dir string) bool {
	if v, ok := s.cargoDir[dir]; ok {
		return v
	}
	vars := environMap(s.environ)
	cargoHome := vars["CARGO_HOME"]
	if cargoHome == "" && s.env.Registries.Home != "" {
		cargoHome = filepath.Join(s.env.Registries.Home, ".cargo")
	}
	var files []string
	if cargoHome != "" {
		files = append(files, filepath.Join(cargoHome, "config.toml"), filepath.Join(cargoHome, "config"))
	}
	if dir != "" {
		for d := filepath.Clean(dir); ; d = filepath.Dir(d) {
			files = append(files, filepath.Join(d, ".cargo", "config.toml"), filepath.Join(d, ".cargo", "config"))
			if filepath.Dir(d) == d {
				break
			}
		}
	}
	configured := false
	for _, f := range files {
		lines, err := readLines(f)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			configured = true
		}
		for _, line := range lines {
			if isCargoRegistryLine(line) {
				configured = true
			}
		}
	}
	s.cargoDir[dir] = configured
	return configured
}

func isCargoRegistryLine(line string) bool {
	t := strings.TrimSpace(line)
	if strings.HasPrefix(t, "[source") || strings.HasPrefix(t, "[registries") || strings.HasPrefix(t, "registries.") ||
		strings.HasPrefix(t, "source.") {
		return true
	}
	key, _, ok := strings.Cut(t, "=")
	key = strings.TrimSpace(key)
	return ok && (key == "replace-with" || key == "default" || key == "registry.default")
}

// sourceOptions are, per ecosystem, the options of an install command (or a wrapper of it) that
// point it at another registry or index, or at config or a project other than the one Beacon
// read, besides the --registry and --index-url shellcmd records. A short option is given as
// its two characters, and matches with its value attached (-fwheels).
var sourceOptions = map[string]map[string]bool{
	shellcmd.EcosystemNPM: setOf("--userconfig", "--globalconfig", "--prefix", "-C", "--config", "-c", "--use-yarnrc",
		"--cwd", "--dir", "--workspace-dir"),
	shellcmd.EcosystemPyPI:  setOf("--extra-index-url", "--find-links", "-f", "--pip-args", "--config-file", "--directory", "--project"),
	shellcmd.EcosystemCargo: setOf("--config", "--manifest-path"),
}

// commandSetsSource reports whether c passes an option that may point a package of ecosystem at
// another registry or index. Every npm-family option naming a registry counts
// (--@scope:registry=..., --config.registry=...), since npm takes any config key as an option.
func commandSetsSource(c shellcmd.Command, ecosystem string) bool {
	options := sourceOptions[ecosystem]
	for _, w := range c.Argv {
		text := w.Raw
		if w.Known {
			text = w.Text
		}
		if !strings.HasPrefix(text, "-") || text == "-" || text == "--" {
			continue
		}
		name := text
		if strings.HasPrefix(text, "--") {
			name, _, _ = strings.Cut(text, "=")
		} else {
			name = text[:2]
		}
		if options[name] {
			return true
		}
		if ecosystem == shellcmd.EcosystemNPM && strings.HasPrefix(name, "--") && name != "--registry" &&
			(strings.Contains(strings.ToLower(name), "registry") || strings.HasPrefix(name, "--config.")) {
			return true
		}
	}
	return false
}

// matchesGoPatterns reports whether a module path matches any comma-separated glob of patterns,
// as the go command matches GOPRIVATE: each glob against as many leading path elements as it
// has. A glob that does not parse matches, so it holds the module back.
func matchesGoPatterns(patterns []string, target string) bool {
	for _, globs := range patterns {
		for _, glob := range strings.Split(globs, ",") {
			glob = strings.TrimSuffix(strings.TrimSpace(glob), "/")
			if glob == "" {
				continue
			}
			n := strings.Count(glob, "/")
			prefix := target
			for i := 0; i < len(target); i++ {
				if target[i] == '/' {
					if n == 0 {
						prefix = target[:i]
						break
					}
					n--
				}
			}
			if n > 0 {
				continue
			}
			if matched, err := path.Match(glob, prefix); matched || err != nil {
				return true
			}
		}
	}
	return false
}

// assignValue is an assignment's value as text: as the shell passes it when known, and as
// written otherwise, which never reads as a public registry.
func assignValue(w shellcmd.Word) string {
	if w.Known {
		return w.Text
	}
	if w.Unquoted != "" {
		return w.Unquoted
	}
	return w.Raw
}

func environMap(environ []string) map[string]string {
	vars := make(map[string]string, len(environ))
	for _, kv := range environ {
		if k, v, ok := strings.Cut(kv, "="); ok {
			vars[k] = v
		}
	}
	return vars
}

func isEnvName(name string) bool {
	if name == "" || name[0] >= '0' && name[0] <= '9' {
		return false
	}
	for _, r := range name {
		if !(r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

func containsName(names []string, name string) bool {
	for _, n := range names {
		if n == name {
			return true
		}
	}
	return false
}

func setOf(values ...string) map[string]bool {
	m := make(map[string]bool, len(values))
	for _, v := range values {
		m[v] = true
	}
	return m
}

const maxConfigBytes = 1 << 20

func readLines(name string) ([]string, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	switch {
	case err != nil:
		return nil, err
	case info.IsDir():
		return nil, nil
	case !info.Mode().IsRegular():
		return nil, errors.New("not a regular file")
	case info.Size() > maxConfigBytes:
		return nil, errors.New("config file too large")
	}
	var lines []string
	sc := bufio.NewScanner(io.LimitReader(f, maxConfigBytes))
	sc.Buffer(make([]byte, 64*1024), maxConfigBytes)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	return lines, sc.Err()
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}
