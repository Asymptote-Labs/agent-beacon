package shellcmd

import (
	"regexp"
	"strings"
)

// This file reads which packages a command asks a package manager to install: the npm, pnpm,
// yarn and bun commands that add a package, pip and the Python tools that install one (uv,
// poetry, pipx), cargo add and cargo install, and go get and go install.
//
// Only packages the command names are listed. An install from a manifest or a lockfile
// (`npm ci`, `npm install` alone, `pip install -r requirements.txt`) names none, and the
// dependencies a named package pulls in are not on the command line. A package whose word is
// not a literal (`npm i "$PKG"`) is left out, since its name is not known; a rule that must
// see it reads the command's text.
//
// Each package manager's options that take a value are listed, so that a value is never read as
// a package. Every other option is read as a flag: package managers add options often, and most
// new ones are flags. A word that does not read as a package of its ecosystem is left out.

// Ecosystems of a PackageInstall, named as package URLs name them.
const (
	EcosystemNPM    = "npm"
	EcosystemPyPI   = "pypi"
	EcosystemCargo  = "cargo"
	EcosystemGolang = "golang"
)

// Sources of a PackageInstall: where the package manager fetches it from.
const (
	SourceRegistry = "registry"
	SourceGit      = "git"
	SourceURL      = "url"
	SourcePath     = "path"
)

// PackageInstall is one package a command asks a package manager to install.
type PackageInstall struct {
	// Ecosystem is npm, pypi, cargo or golang.
	Ecosystem string
	// Spec is the word that names the package, without its quotes: express@^4, requests>=2,
	// git+https://host/repo.git.
	Spec string
	// Name is the package's name, as its registry compares names: a PyPI name is normalized
	// (lowercase, each run of -, _ and . one -), any other is as written. It is "" for a
	// package fetched from a git repository, a URL or a path whose spec does not name it.
	Name string
	// Version is the version, range or tag the spec asks for, as written (^4, >=2,<3, v1.2.0,
	// latest), and "" when it asks for none.
	Version string
	// Source is registry, git, url or path.
	Source string
	// Registry is the registry or index the command names (--registry, --index-url, cargo's
	// --registry or --index), as written, and "" when it names none.
	Registry string
}

// packageInstalls returns the packages c installs, or nil when it installs none.
func packageInstalls(c *Command) []PackageInstall {
	words, ok := c.Unwrapped()
	if !ok || len(words) < 2 {
		return nil
	}
	program, args := c.unwrapped.program, words[1:]
	switch {
	case program == "npm":
		return nodeInstalls(args, npmGlobalValues, npmInstallValues, "install", "i", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal", "isntall", "add")
	case program == "pnpm":
		return nodeInstalls(args, pnpmGlobalValues, pnpmInstallValues, "add", "install", "i")
	case program == "yarn":
		return nodeInstalls(args, yarnGlobalValues, yarnInstallValues, "add", "global")
	case program == "bun":
		return nodeInstalls(args, bunGlobalValues, bunInstallValues, "add", "a", "install", "i")
	case pipProgram.MatchString(program):
		return pipInstalls(args)
	case pythonProgram.MatchString(program):
		return pythonModuleInstalls(args)
	case program == "uv":
		return uvInstalls(args)
	case program == "poetry":
		return pythonSubcommandInstalls(args, poetryGlobalValues, poetryAddValues, "add")
	case program == "pipx":
		return pythonSubcommandInstalls(args, valueOptions{}, pipxInstallValues, "install")
	case program == "cargo":
		return cargoInstalls(args)
	case program == "go":
		return goInstalls(args)
	}
	return nil
}

var (
	pipProgram    = regexp.MustCompile(`^pip[0-9.]*$`)
	pythonProgram = regexp.MustCompile(`^(python[0-9.]*|py)$`)
)

// valueOptions names the options of one command that take a value: short letters, and long
// names with their dashes.
type valueOptions struct {
	short string
	long  []string
}

// option reads the option at words[i], which is option text: its name (a long name with its
// dashes, a short one as "-x"), its value when it takes one, and the index of the last word it
// used. A long option's value follows = or is the next word. A short cluster is read as getopt
// reads it: its letters are flags up to the first that takes a value, whose value is the rest
// of the cluster (-rfile) or else the next word (-r file, -qr file). An option that takes no
// value has no name here.
func (v valueOptions) option(words []Word, i int) (name string, value Word, hasValue bool, last int) {
	w := words[i]
	text := w.Unquoted
	if strings.HasPrefix(text, "--") {
		long, attached, ok := strings.Cut(text, "=")
		switch {
		case ok:
			return long, attachedValue(w, attached), true, i
		case !isOneOf(long, v.long...):
			return "", Word{}, false, i
		case i+1 < len(words):
			return long, words[i+1], true, i + 1
		}
		return long, Word{}, false, i
	}
	for j := 1; j < len(text); j++ {
		if !w.Known && (text[j] == '$' || text[j] == '`') {
			break // what follows in an unknown word is not option letters
		}
		if strings.IndexByte(v.short, text[j]) < 0 {
			continue
		}
		name = "-" + string(text[j])
		if j+1 < len(text) {
			return name, attachedValue(w, text[j+1:]), true, i
		}
		if i+1 < len(words) {
			return name, words[i+1], true, i + 1
		}
		return name, Word{}, false, i
	}
	return "", Word{}, false, i
}

// argItem is one operand (name "") or one option's value, in the order the command names them.
type argItem struct {
	name string
	word Word
}

// installArgs are the words of an install command before or after its subcommand: its operands
// and the values of its options, by option name (long names keep their dashes, short ones are
// "-x"), and both in command order.
type installArgs struct {
	operands []Word
	values   map[string][]Word
	items    []argItem
}

// value is the last value given to any of the options names, as these package managers read
// an option given twice: the last one wins.
func (a installArgs) value(names ...string) (Word, bool) {
	for i := len(a.items) - 1; i >= 0; i-- {
		if item := a.items[i]; item.name != "" && isOneOf(item.name, names...) {
			return item.word, true
		}
	}
	return Word{}, false
}

// first is the first value given to any of the options names.
func (a installArgs) first(names ...string) (Word, bool) {
	for _, item := range a.items {
		if item.name != "" && isOneOf(item.name, names...) {
			return item.word, true
		}
	}
	return Word{}, false
}

func (a *installArgs) addValue(name string, w Word) {
	if a.values == nil {
		a.values = map[string][]Word{}
	}
	a.values[name] = append(a.values[name], w)
	a.items = append(a.items, argItem{name: name, word: w})
}

func (a *installArgs) addOperand(w Word) {
	a.operands = append(a.operands, w)
	a.items = append(a.items, argItem{word: w})
}

// splitInstallArgs splits words into operands and option values, reading options anywhere, as
// these package managers do. Everything after -- is an operand.
func splitInstallArgs(words []Word, opts valueOptions) installArgs {
	var a installArgs
	for i := 0; i < len(words); i++ {
		text := words[i].Unquoted
		switch {
		case text == "--":
			for _, w := range words[i+1:] {
				a.addOperand(w)
			}
			return a
		case !isOptionText(text):
			a.addOperand(words[i])
		default:
			name, value, ok, last := opts.option(words, i)
			if ok {
				a.addValue(name, value)
			}
			i = last
		}
	}
	return a
}

// subcommand returns a command's first operand, the words after it, and the values of the global
// options before it. ok is false when there is none or it is not a literal.
func subcommand(words []Word, global valueOptions) (sub string, rest []Word, globals installArgs, ok bool) {
	for i := 0; i < len(words); i++ {
		text := words[i].Unquoted
		switch {
		case text == "--":
			return "", nil, globals, false
		case isOptionText(text):
			name, value, ok, last := global.option(words, i)
			if ok {
				globals.addValue(name, value)
			}
			i = last
		default:
			if !words[i].Known {
				return "", nil, globals, false
			}
			return words[i].Text, words[i+1:], globals, true
		}
	}
	return "", nil, globals, false
}

func isOneOf(s string, list ...string) bool {
	for _, item := range list {
		if s == item {
			return true
		}
	}
	return false
}

// The options of the JavaScript package managers that take a value, before the subcommand
// (global) and after it.
var (
	npmGlobalValuesOnly  = valueOptions{short: "wC", long: []string{"--prefix", "--userconfig", "--globalconfig", "--cache", "--loglevel", "--workspace", "--registry", "--location", "--script-shell", "--otp"}}
	npmInstallValues     = valueOptions{short: "wC", long: []string{"--registry", "--prefix", "--workspace", "--tag", "--omit", "--include", "--install-strategy", "--cache", "--userconfig", "--globalconfig", "--loglevel", "--before", "--save-prefix", "--otp", "--location", "--cpu", "--os", "--libc", "--script-shell", "--scope", "--node-options", "--fetch-retries", "--fetch-timeout"}}
	pnpmGlobalValuesOnly = valueOptions{short: "CF", long: []string{"--dir", "--filter", "--filter-prod", "--workspace-dir", "--loglevel", "--reporter", "--store-dir", "--registry", "--config"}}
	pnpmInstallValues    = valueOptions{short: "CF", long: []string{"--dir", "--filter", "--filter-prod", "--registry", "--store-dir", "--virtual-store-dir", "--reporter", "--loglevel", "--workspace-dir", "--save-catalog-name", "--allow-build", "--config"}}
	yarnGlobalValuesOnly = valueOptions{long: []string{"--cwd", "--registry", "--cache-folder", "--global-folder", "--modules-folder", "--network-timeout", "--mutex", "--link-folder", "--preferred-cache-folder", "--use-yarnrc"}}
	yarnInstallValues    = valueOptions{long: []string{"--cwd", "--registry", "--cache-folder", "--global-folder", "--modules-folder", "--network-timeout", "--mutex", "--link-folder", "--preferred-cache-folder", "--use-yarnrc", "--mode"}}
	bunGlobalValuesOnly  = valueOptions{short: "c", long: []string{"--cwd", "--config", "--registry", "--cache-dir", "--backend"}}
	bunInstallValues     = valueOptions{short: "c", long: []string{"--cwd", "--config", "--registry", "--cache-dir", "--backend", "--concurrent-scripts", "--network-concurrency", "--filter", "--omit", "--linker", "--cpu", "--os", "--minimum-release-age"}}
)

// The options before a JavaScript package manager's subcommand: its install options, which it
// reads there too (npm --tag beta install x), with the global ones.
var (
	npmGlobalValues  = mergeValues(npmGlobalValuesOnly, npmInstallValues)
	pnpmGlobalValues = mergeValues(pnpmGlobalValuesOnly, pnpmInstallValues)
	yarnGlobalValues = mergeValues(yarnGlobalValuesOnly, yarnInstallValues)
	bunGlobalValues  = mergeValues(bunGlobalValuesOnly, bunInstallValues)
)

func mergeValues(a, b valueOptions) valueOptions {
	merged := valueOptions{short: a.short, long: append([]string(nil), a.long...)}
	for i := 0; i < len(b.short); i++ {
		if strings.IndexByte(merged.short, b.short[i]) < 0 {
			merged.short += string(b.short[i])
		}
	}
	for _, name := range b.long {
		if !isOneOf(name, merged.long...) {
			merged.long = append(merged.long, name)
		}
	}
	return merged
}

// nodeInstalls reads the packages of an npm, pnpm, yarn or bun command whose subcommand is one of
// subs.
func nodeInstalls(args []Word, global, values valueOptions, subs ...string) []PackageInstall {
	sub, rest, globals, ok := subcommand(args, global)
	if ok && sub == "global" && isOneOf("global", subs...) {
		// yarn global add: global's options come before add.
		var more installArgs
		sub, rest, more, ok = subcommand(rest, global)
		globals.items = append(globals.items, more.items...)
		for name, vs := range more.values {
			for _, v := range vs {
				globals.addValue(name, v)
			}
		}
	}
	if !ok || sub == "global" || !isOneOf(sub, subs...) {
		return nil
	}
	a := splitInstallArgs(rest, values)
	registry := ""
	if w, ok := a.value("--registry"); ok {
		registry = w.Unquoted
	} else if w, ok := globals.value("--registry"); ok {
		registry = w.Unquoted
	}
	var out []PackageInstall
	for _, w := range a.operands {
		if !w.Known {
			continue
		}
		if p, ok := npmSpec(w.Text); ok {
			p.Registry = registry
			out = append(out, p)
		}
	}
	return out
}

var npmName = regexp.MustCompile(`^(@[A-Za-z0-9~][A-Za-z0-9._~-]*/)?[A-Za-z0-9~][A-Za-z0-9._~-]*$`)

// npmRepo is the user/repo shorthand npm reads as a GitHub repository.
var npmRepo = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(#.*)?$`)

// npmSpec reads one package spec of an npm-style install: <name>, <name>@<version, range or
// tag>, <alias>@npm:<name>[@<version>], a git, GitHub or URL spec, or a path or tarball.
func npmSpec(spec string) (PackageInstall, bool) {
	p := PackageInstall{Ecosystem: EcosystemNPM, Spec: spec, Source: SourceRegistry}
	name, version := spec, ""
	if strings.HasPrefix(spec, "@") {
		if at := strings.Index(spec[1:], "@"); at >= 0 {
			name, version = spec[:at+1], spec[at+2:]
		}
	} else if at := strings.Index(spec, "@"); at >= 0 {
		name, version = spec[:at], spec[at+1:]
	}
	switch {
	case isGitSpec(spec) || isGitSpec(version):
		p.Source = SourceGit
		if isGitSpec(version) && npmName.MatchString(name) {
			p.Name = name
		}
		return p, true
	case isURL(spec) || isURL(version):
		p.Source = SourceURL
		if isURL(version) && npmName.MatchString(name) {
			p.Name = name
		}
		return p, true
	case isLocalSpec(spec) || strings.HasPrefix(version, "file:") || strings.HasPrefix(version, "link:") ||
		strings.HasPrefix(version, "workspace:") || isArchive(version):
		p.Source = SourcePath
		if version != "" && npmName.MatchString(name) {
			p.Name = name
		}
		return p, true
	case strings.HasPrefix(version, "npm:"):
		// An alias installs the package after npm: under another name.
		aliased, ok := npmSpec(strings.TrimPrefix(version, "npm:"))
		if !ok || aliased.Source != SourceRegistry {
			return PackageInstall{}, false
		}
		aliased.Spec = spec
		return aliased, true
	case !strings.HasPrefix(spec, "@") && npmRepo.MatchString(spec):
		p.Source = SourceGit
		return p, true
	}
	if !npmName.MatchString(name) || len(name) > 214 {
		return PackageInstall{}, false
	}
	p.Name, p.Version = name, version
	return p, true
}

func isGitSpec(s string) bool {
	lower := strings.ToLower(s)
	for _, prefix := range []string{"git+", "git:", "ssh://", "github:", "gitlab:", "bitbucket:", "gist:"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	// git@host.tld:owner/repo is a git URL in scp form; git@latest and git@npm:x are the npm
	// package named git.
	return scpGit.MatchString(s)
}

var scpGit = regexp.MustCompile(`^(?i)git@[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}:`)

// isURL reports whether s is an http or https URL, in any case of the scheme, as the package
// managers read it.
func isURL(s string) bool {
	lower := strings.ToLower(s)
	return strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")
}

// isLocalSpec reports whether a spec names a file or directory rather than a package.
func isLocalSpec(s string) bool {
	return s == "." || s == ".." || strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") ||
		strings.HasPrefix(s, "/") || strings.HasPrefix(s, "~") || strings.HasPrefix(s, "file:") ||
		strings.HasPrefix(s, "link:") || strings.HasPrefix(s, "workspace:") || strings.Contains(s, `\`) || isArchive(s)
}

var archiveSuffixes = []string{".tgz", ".tar.gz", ".tar.bz2", ".tar.xz", ".zip", ".whl", ".egg", ".crate"}

func isArchive(s string) bool {
	for _, suffix := range archiveSuffixes {
		if strings.HasSuffix(strings.ToLower(s), suffix) {
			return true
		}
	}
	return false
}

// The options of pip install, and uv's pip install, that take a value. -e (--editable) is read
// apart: its value is a package.
var pipInstallValues = valueOptions{short: "rcifteCp", long: []string{
	"--requirement", "--constraint", "--editable", "--index-url", "--extra-index-url", "--find-links", "--target",
	"--prefix", "--root", "--src", "--upgrade-strategy", "--platform", "--python-version", "--implementation", "--abi",
	"--config-settings", "--config-setting", "--global-option", "--no-binary", "--only-binary", "--progress-bar", "--log",
	"--log-file", "--cache-dir", "--cert", "--client-cert", "--proxy", "--retries", "--timeout", "--exists-action",
	"--trusted-host", "--report", "--root-user-action", "--python", "--keyring-provider", "--use-feature",
	"--use-deprecated", "--group", "--python-platform", "--index-strategy", "--resolution", "--prerelease",
	"--exclude-newer", "--link-mode", "--default-index", "--index", "--reinstall-package", "--upgrade-package",
	"--no-build-package", "--no-binary-package", "--refresh-package", "--config-file", "--color", "--directory",
	"--project", "--extra", "--torch-backend", "--overrides", "--build-constraints", "--exclude",
}}

// pipGlobalValues are pip's general options that take a value, which may come before install.
var pipGlobalValues = valueOptions{long: []string{"--log", "--log-file", "--proxy", "--retries", "--timeout",
	"--exists-action", "--trusted-host", "--cert", "--client-cert", "--cache-dir", "--python", "--use-feature",
	"--use-deprecated", "--keyring-provider", "--progress-bar"}}

func pipInstalls(args []Word) []PackageInstall {
	sub, rest, _, ok := subcommand(args, pipGlobalValues)
	if !ok || sub != "install" {
		return nil
	}
	return pythonInstalls(rest, pipInstallValues)
}

// pythonModuleInstalls reads `python -m pip install ...`, after the interpreter's own options
// (-W and -X take a value).
func pythonModuleInstalls(args []Word) []PackageInstall {
	for i := 0; i+1 < len(args); i++ {
		text := args[i].Unquoted
		if text == "-m" && args[i+1].Known && args[i+1].Text == "pip" {
			return pipInstalls(args[i+2:])
		}
		if !isOptionText(text) || text == "-c" {
			return nil // a script, or code to run: not pip
		}
		if text == "-W" || text == "-X" {
			i++ // a warning filter or an implementation option: the next word is its value
		}
	}
	return nil
}

// uvInstallValues are pip install's options that take a value with those of uv add and uv tool
// install, and uv's own spellings: -b (--build-constraints), -P (--upgrade-package), -w (--with)
// and the other names of its requirements-file options (--requirements, --constraints,
// --build-constraint, --override, --excludes).
var uvInstallValues = valueOptions{short: pipInstallValues.short + "mbPw", long: append([]string{
	"--optional", "--bounds", "--marker", "--rev", "--tag", "--branch", "--script", "--package", "--with",
	"--with-requirements", "--with-editable", "--from", "--requirements", "--constraints", "--build-constraint",
	"--override", "--excludes",
}, pipInstallValues.long...)}

var (
	uvGlobalValues     = valueOptions{long: []string{"--directory", "--project", "--config-file", "--cache-dir", "--color", "--python"}}
	poetryGlobalValues = valueOptions{short: "CP", long: []string{"--directory", "--project"}}
	poetryAddValues    = valueOptions{short: "GECP", long: []string{"--group", "--extras", "--source", "--python", "--platform", "--markers", "--directory", "--project"}}
	pipxInstallValues  = valueOptions{short: "i", long: []string{"--python", "--index-url", "--pip-args", "--suffix", "--global-option", "--preinstall", "--backend", "--spec"}}
)

func uvInstalls(args []Word) []PackageInstall {
	sub, rest, _, ok := subcommand(args, uvGlobalValues)
	if !ok {
		return nil
	}
	switch sub {
	case "add":
		return pythonInstalls(rest, uvInstallValues)
	case "pip", "tool":
		if inner, rest, _, ok := subcommand(rest, uvGlobalValues); ok && inner == "install" {
			return pythonInstalls(rest, uvInstallValues)
		}
	}
	return nil
}

func pythonSubcommandInstalls(args []Word, global, values valueOptions, sub string) []PackageInstall {
	got, rest, _, ok := subcommand(args, global)
	if !ok || got != sub {
		return nil
	}
	return pythonInstalls(rest, values)
}

// pythonPackageOptions are the options whose value is a package to install: pip's -e
// (--editable), uv's --from, --with (-w) and --with-editable, and pipx's --spec and --preinstall.
var pythonPackageOptions = []string{"-e", "--editable", "--from", "--with", "-w", "--with-editable", "--spec", "--preinstall"}

// pythonInstalls reads the packages of a Python install's words after its subcommand: its
// operands and the values of the options that name a package (pythonPackageOptions).
func pythonInstalls(words []Word, values valueOptions) []PackageInstall {
	a := splitInstallArgs(words, values)
	registry := ""
	// --extra-index-url adds an index beside the default one rather than replacing it, so it is
	// not the install's registry.
	// uv's --index takes precedence over the default index and, given twice, the first one is
	// tried first; pip's and uv's --index-url (-i) and --default-index, and poetry's --source,
	// replace the default, the last one given.
	if w, ok := a.first("--index"); ok {
		registry = w.Unquoted
	} else if w, ok := a.value("--index-url", "-i", "--default-index", "--source"); ok {
		registry = w.Unquoted
	}
	var out []PackageInstall
	for _, item := range a.items {
		if item.name != "" && !isOneOf(item.name, pythonPackageOptions...) {
			continue
		}
		w := item.word
		if !w.Known {
			continue
		}
		if p, ok := pypiSpec(w.Text); ok {
			p.Registry = registry
			out = append(out, p)
		}
	}
	return out
}

var pypiName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)

// pypiSeparators are the runs PEP 503 folds into one -.
var pypiSeparators = regexp.MustCompile(`[-_.]+`)

// pypiSpec reads one PEP 508 requirement (name[extras]<specifier>, name @ url), poetry's and
// uv's name@version, a git or URL spec, or a path, wheel or sdist.
func pypiSpec(spec string) (PackageInstall, bool) {
	p := PackageInstall{Ecosystem: EcosystemPyPI, Spec: spec, Source: SourceRegistry}
	trimmed := strings.TrimSpace(spec)
	// A name (with extras) and @: a PEP 508 direct reference (name @ url), or poetry's and uv's
	// name@version. The name is kept, and what follows the @ says where it comes from.
	if m := pypiAtRef.FindStringSubmatch(trimmed); m != nil {
		p.Name = pypiNormal(m[1])
		ref := strings.TrimSpace(m[2])
		if source, ok := pypiLocation(ref); ok {
			p.Source = source
		} else {
			p.Version = ref
		}
		return p, true
	}
	// Otherwise a spec that is a whole git spec, URL or path is read as one, whatever @ it holds
	// (a ref, a user): git+https://host/repo.git@v1, git+ssh://git@host/repo, https://user@host/x.
	if source, ok := pypiLocation(trimmed); ok {
		p.Source = source
		return p, true
	}
	if strings.Contains(trimmed, "/") {
		p.Source = SourcePath
		return p, true
	}
	name, rest := trimmed, ""
	if cut := strings.IndexAny(trimmed, "[=<>!~;, "); cut >= 0 {
		name, rest = trimmed[:cut], trimmed[cut:]
	}
	if !pypiName.MatchString(name) || len(name) > 100 {
		return PackageInstall{}, false
	}
	if strings.HasPrefix(rest, "[") {
		if end := strings.Index(rest, "]"); end >= 0 {
			rest = rest[end+1:]
		}
	}
	if marker := strings.Index(rest, ";"); marker >= 0 {
		rest = rest[:marker]
	}
	p.Name, p.Version = pypiNormal(name), strings.TrimSpace(rest)
	return p, true
}

// pypiLocation reports where a spec or a reference that is a git spec, a URL or a path fetches
// from: a git spec is git, a scheme:// URL a url (an archive's included) unless it is file:,
// which is a path, as is a path written as one (., ./x, ../x, /x, ~/x, a backslash) or a local
// archive. Anything else (a name, a version such as ~2.31) is none of them.
func pypiLocation(s string) (string, bool) {
	switch {
	case isGitSpec(s):
		return SourceGit, true
	case strings.HasPrefix(strings.ToLower(s), "file:"):
		return SourcePath, true
	case schemeURL.MatchString(s):
		return SourceURL, true
	case s == "." || s == ".." || s == "~" || strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") ||
		strings.HasPrefix(s, "/") || strings.HasPrefix(s, "~/") || strings.Contains(s, `\`) || isArchive(s):
		return SourcePath, true
	}
	return "", false
}

// pypiAtRef is a PyPI name, its extras, and what follows an @.
var pypiAtRef = regexp.MustCompile(`^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*@\s*(\S.*)$`)

// schemeURL is a URL of any scheme: what starts scheme://.
var schemeURL = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)

// pypiNormal is a PyPI name as the index compares names (PEP 503).
func pypiNormal(name string) string {
	return strings.ToLower(pypiSeparators.ReplaceAllString(name, "-"))
}

var (
	cargoGlobalValues = valueOptions{short: "CZ", long: []string{"--config", "--color", "--manifest-path"}}
	cargoAddValues    = valueOptions{short: "Fp", long: []string{"--git", "--branch", "--tag", "--rev", "--path", "--registry",
		"--rename", "--features", "--package", "--manifest-path", "--target", "--lockfile-path", "--config", "--color"}}
	cargoInstallValues = valueOptions{short: "Fj", long: []string{"--version", "--vers", "--git", "--branch", "--tag", "--rev",
		"--path", "--registry", "--index", "--root", "--target", "--features", "--jobs", "--profile", "--target-dir", "--config",
		"--color", "--bin", "--example"}}
)

var crateName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)

func cargoInstalls(args []Word) []PackageInstall {
	// A toolchain (+nightly) comes before cargo's subcommand.
	for len(args) > 0 && strings.HasPrefix(args[0].Unquoted, "+") {
		args = args[1:]
	}
	sub, rest, _, ok := subcommand(args, cargoGlobalValues)
	if !ok {
		return nil
	}
	var a installArgs
	switch sub {
	case "add":
		a = splitInstallArgs(rest, cargoAddValues)
	case "install":
		a = splitInstallArgs(rest, cargoInstallValues)
	default:
		return nil
	}
	source := SourceRegistry
	from := ""
	if w, ok := a.value("--git"); ok {
		source, from = SourceGit, w.Unquoted
	} else if w, ok := a.value("--path"); ok {
		source, from = SourcePath, w.Unquoted
	}
	registry := ""
	if w, ok := a.value("--registry", "--index"); ok {
		registry = w.Unquoted
	}
	version := ""
	if w, ok := a.value("--version", "--vers"); ok && w.Known {
		version = w.Text
	}
	var out []PackageInstall
	for _, w := range a.operands {
		if !w.Known {
			continue
		}
		name, v, _ := strings.Cut(w.Text, "@")
		if !crateName.MatchString(name) || len(name) > 64 {
			continue
		}
		if v == "" {
			v = version
		}
		p := PackageInstall{Ecosystem: EcosystemCargo, Spec: w.Text, Name: name, Version: v, Source: source, Registry: registry}
		if source != SourceRegistry {
			p.Version = ""
		}
		out = append(out, p)
	}
	if len(out) == 0 && source != SourceRegistry && sub == "install" {
		// cargo install --git <url> or --path <dir> without a crate name installs what is there.
		out = append(out, PackageInstall{Ecosystem: EcosystemCargo, Spec: from, Source: source, Registry: registry})
	}
	return out
}

// goBuildValues are the go command's build flags that take a value (go help build), which go get
// and go install accept.
var goBuildValues = []string{"-C", "-p", "-asmflags", "-buildmode", "-buildvcs", "-compiler", "-gccgoflags", "-gcflags",
	"-installsuffix", "-ldflags", "-mod", "-modfile", "-overlay", "-pgo", "-pkgdir", "-tags", "-toolexec", "-exec", "-o"}

var goModulePath = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~/-]*$`)

func goInstalls(args []Word) []PackageInstall {
	// go reads -C before its subcommand; its value is a directory.
	sub, rest, _, ok := subcommand(args, valueOptions{short: "C"})
	if !ok || (sub != "get" && sub != "install") {
		return nil
	}
	var out []PackageInstall
	for i := 0; i < len(rest); i++ {
		w := rest[i]
		text := w.Unquoted
		if text == "--" {
			continue
		}
		if isOptionText(text) {
			// Go reads -flag and --flag alike; a value is attached with = or is the next word.
			name := "-" + strings.TrimLeft(text, "-")
			if !strings.Contains(name, "=") && isOneOf(name, goBuildValues...) {
				i++
			}
			continue
		}
		if !w.Known {
			continue
		}
		path, version, _ := strings.Cut(w.Text, "@")
		p := PackageInstall{Ecosystem: EcosystemGolang, Spec: w.Text, Name: path, Version: version, Source: SourceRegistry}
		switch {
		case path == "all" || path == "std" || path == "cmd":
			continue // patterns for many packages, none of them named
		case isLocalSpec(path) || path == "...":
			p.Name, p.Version, p.Source = "", "", SourcePath
		case !goModulePath.MatchString(path) || !strings.Contains(strings.SplitN(path, "/", 2)[0], "."):
			continue // a module path's first element is a domain name
		}
		out = append(out, p)
	}
	return out
}

// InstallCommand reports whether argv, a command's words as given, runs a package manager this
// package reads in a subcommand that installs, by name (the packages packageInstalls lists) or
// from a manifest or lockfile (npm ci, pip install -r, uv sync, poetry install). The program is
// named as packageInstalls names it (ProgramName, with no case folding), and the subcommand is
// found past the same global options, so a command it accepts is one packageInstalls reads.
func InstallCommand(argv []string) bool {
	if len(argv) < 2 {
		return false
	}
	words := make([]Word, len(argv)-1)
	for i, a := range argv[1:] {
		words[i] = Word{Text: a, Raw: a, Known: true, Unquoted: a}
	}
	is := func(global valueOptions, subs ...string) bool {
		sub, _, _, ok := subcommand(words, global)
		return ok && isOneOf(sub, subs...)
	}
	switch program := programOf(ProgramName(argv[0])); {
	case program == "npm":
		return is(npmGlobalValues, "install", "i", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal", "isntall", "add", "ci")
	case program == "pnpm":
		return is(pnpmGlobalValues, "add", "install", "i")
	case program == "yarn":
		return is(yarnGlobalValues, "add", "global", "install")
	case program == "bun":
		return is(bunGlobalValues, "add", "a", "install", "i")
	case pipProgram.MatchString(program):
		return is(pipGlobalValues, "install")
	case pythonProgram.MatchString(program):
		for i := 0; i+1 < len(words); i++ {
			text := words[i].Text
			if text == "-m" && pipProgram.MatchString(words[i+1].Text) {
				return InstallCommand(argv[i+2:])
			}
			if !isOptionText(text) || text == "-c" {
				return false
			}
			if text == "-W" || text == "-X" {
				i++
			}
		}
		return false
	case program == "uv":
		sub, rest, _, ok := subcommand(words, uvGlobalValues)
		switch {
		case !ok:
			return false
		case sub == "add" || sub == "sync":
			return true
		case sub == "pip" || sub == "tool":
			inner, _, _, ok := subcommand(rest, uvGlobalValues)
			return ok && (inner == "install" || sub == "pip" && inner == "sync")
		}
		return false
	case program == "poetry":
		return is(poetryGlobalValues, "add", "install")
	case program == "pipx":
		return is(valueOptions{}, "install")
	case program == "cargo":
		for len(words) > 0 && strings.HasPrefix(words[0].Text, "+") {
			words = words[1:]
		}
		return is(cargoGlobalValues, "add", "install")
	case program == "go":
		return is(valueOptions{short: "C"}, "get", "install")
	}
	return false
}
