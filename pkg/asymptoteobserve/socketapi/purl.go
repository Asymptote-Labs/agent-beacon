package socketapi

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/shellcmd"
)

// PURL returns the package URL Socket identifies a package by, for one package a command installs
// (shellcmd's PackageInstall). ok is false for a package that is not fetched from its ecosystem's
// public registry by name: a git, URL or path source, no name, or a registry or index the command
// names other than the public one. A private registry's names may themselves be private, and a
// public verdict for the same name would describe another package, so PURL never hands such a
// name to Socket.
//
// exact reports whether the purl carries a version: only a version the install pins exactly goes
// into it, since a range, a tag (latest) or no version at all names whatever the registry resolves
// it to at install time, which the command line does not say. A purl without a version asks
// Socket about the package, not about the release that was installed.
//
// What counts as exact, per ecosystem:
//   - npm: a full semantic version (1.2.3, 1.2.3-rc.1), with or without a leading =.
//   - PyPI: ==X or ===X with no wildcard, or a bare version after poetry's and uv's name@
//     (requests@2.31.0).
//   - cargo: only =X.Y.Z. A bare X.Y.Z is a caret requirement to cargo add, which may install a
//     newer release, and shellcmd does not record whether a version came from cargo add or cargo
//     install, so `cargo install --version X.Y.Z`, which cargo pins, also gets a purl without a
//     version until it does.
//   - Go: a v-prefixed semantic version, pseudo-versions included.
//
// A Go install names a package path; Socket indexes Go by module, and a package URL puts the
// package's path inside its module in the subpath: pkg:golang/<module>@<version>#<subpath>. The
// module boundary is not on the command line, so it is found for well-known hosts (github.com,
// gitlab.com and bitbucket.org: host/owner/repo; golang.org/x/<repo>; gopkg.in/<name>.vN and
// gopkg.in/<owner>/<name>.vN; go.googlesource.com, google.golang.org, go.uber.org, k8s.io and
// sigs.k8s.io: host/<repo>), with a /vN major-version element after it when there is one. A
// module nested inside a repository (golang.org/x/tools/gopls has a go.mod of its own) is not
// seen, so its packages are named as packages of the repository's module, and a version tagged
// for the nested module only is asked about the outer one. Any other host's whole path is taken
// as the module. A ... wildcard segment and everything after it is left out.
func PURL(p shellcmd.PackageInstall) (purl string, exact bool, ok bool) {
	if p.Source != shellcmd.SourceRegistry || p.Name == "" || !publicRegistry(p.Ecosystem, p.Registry) {
		return "", false, false
	}
	var version, subpath string
	switch p.Ecosystem {
	case shellcmd.EcosystemNPM:
		version, exact = exactSemver(p.Version)
		purl = "pkg:npm/" + npmPath(p.Name)
	case shellcmd.EcosystemPyPI:
		version, exact = exactPyPI(p.Version)
		purl = "pkg:pypi/" + url.PathEscape(pypiName(p.Name))
	case shellcmd.EcosystemCargo:
		version, exact = exactCargo(p.Version)
		purl = "pkg:cargo/" + url.PathEscape(p.Name)
	case shellcmd.EcosystemGolang:
		module, sub, found := goModule(p.Name)
		if !found {
			return "", false, false
		}
		version, exact = exactGo(p.Version)
		purl, subpath = "pkg:golang/"+segmentsPath(module), sub
	default:
		return "", false, false
	}
	if exact {
		purl += "@" + url.PathEscape(version)
	}
	if subpath != "" {
		purl += "#" + segmentsPath(subpath)
	}
	return purl, exact, true
}

// publicRegistry reports whether registry, as a command names it, is the ecosystem's public
// registry or index: no registry at all, or npm's or yarn's registry, or PyPI's simple index
// (also as uv's name=URL). cargo and Go have no registry a command names that is the public one.
func publicRegistry(ecosystem, registry string) bool {
	registry = strings.TrimSpace(registry)
	if registry == "" {
		return true
	}
	switch ecosystem {
	case shellcmd.EcosystemNPM:
		return isOneOfURL(registry, "https://registry.npmjs.org", "https://registry.yarnpkg.com")
	case shellcmd.EcosystemPyPI:
		if name, value, ok := strings.Cut(registry, "="); ok && !strings.Contains(name, "/") {
			registry = value // uv's --index name=URL
		}
		return isOneOfURL(registry, "https://pypi.org/simple", "https://pypi.python.org/simple")
	}
	return false
}

// isOneOfURL compares a URL to each of urls, case-insensitively and without a trailing slash.
func isOneOfURL(u string, urls ...string) bool {
	u = strings.ToLower(strings.TrimRight(strings.TrimSpace(u), "/"))
	for _, want := range urls {
		if u == want {
			return true
		}
	}
	return false
}

func pypiName(name string) string {
	return strings.ReplaceAll(strings.ToLower(name), "_", "-")
}

// npmPath is an npm name as a purl's namespace and name: @scope/name is %40scope/name.
func npmPath(name string) string {
	if scope, rest, ok := strings.Cut(name, "/"); ok && strings.HasPrefix(scope, "@") {
		return "%40" + url.PathEscape(scope[1:]) + "/" + url.PathEscape(rest)
	}
	return url.PathEscape(name)
}

// segmentsPath escapes each segment of a slash-separated path, keeping the slashes.
func segmentsPath(path string) string {
	parts := strings.Split(path, "/")
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	return strings.Join(parts, "/")
}

// goModuleDepth is how many path elements a module path has on a host whose layout is known.
var goModuleDepth = map[string]int{
	"github.com": 3, "gitlab.com": 3, "bitbucket.org": 3,
	"go.googlesource.com": 2, "google.golang.org": 2, "go.uber.org": 2, "k8s.io": 2, "sigs.k8s.io": 2,
}

var goMajor = regexp.MustCompile(`^v([2-9]|[1-9][0-9]+)$`)

// goModule splits a Go package path into its module path and the package's path inside it, as
// PURL's doc says. found is false when nothing is left once a ... wildcard is left out.
func goModule(path string) (module, subpath string, found bool) {
	parts := strings.Split(path, "/")
	for i, part := range parts {
		if strings.Contains(part, "...") {
			parts = parts[:i]
			break
		}
	}
	if len(parts) == 0 || parts[0] == "" {
		return "", "", false
	}
	depth := len(parts)
	switch host := parts[0]; {
	case goModuleDepth[host] > 0:
		depth = goModuleDepth[host]
	case host == "golang.org" && len(parts) > 1 && parts[1] == "x":
		depth = 3
	case host == "gopkg.in":
		depth = 3
		if len(parts) > 1 && strings.Contains(parts[1], ".v") {
			depth = 2
		}
	}
	if depth > len(parts) {
		depth = len(parts)
	}
	if depth < len(parts) && goMajor.MatchString(parts[depth]) {
		depth++
	}
	return strings.Join(parts[:depth], "/"), strings.Join(parts[depth:], "/"), true
}

var (
	semver   = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
	goSemver = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
	pep440   = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+!-]*$`)
)

func exactSemver(v string) (string, bool) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "=")
	return v, semver.MatchString(v)
}

// exactCargo accepts only =X.Y.Z: see PURL.
func exactCargo(v string) (string, bool) {
	v = strings.TrimSpace(v)
	if !strings.HasPrefix(v, "=") {
		return "", false
	}
	v = strings.TrimSpace(v[1:])
	return v, semver.MatchString(v)
}

func exactGo(v string) (string, bool) {
	v = strings.TrimSpace(v)
	return v, goSemver.MatchString(v)
}

func exactPyPI(v string) (string, bool) {
	v = strings.TrimSpace(v)
	switch {
	case strings.HasPrefix(v, "==="):
		v = strings.TrimSpace(v[3:])
	case strings.HasPrefix(v, "=="):
		v = strings.TrimSpace(v[2:])
	case v == "" || strings.ContainsAny(v[:1], "<>!~^="):
		return "", false
	}
	// A wildcard (==2.*) or a second clause (==2.0,!=2.0.1) is not one release.
	if strings.ContainsAny(v, "*, ") || !pep440.MatchString(v) || !strings.ContainsAny(v, "0123456789") {
		return "", false
	}
	return v, true
}

// recordPURL is the package URL of a package record (type, namespace, name, version), encoded as
// PURL encodes one, without a version when version is "".
func recordPURL(typ, namespace, name, version string) string {
	var path string
	switch typ {
	case "npm":
		full := name
		if namespace != "" {
			full = namespace + "/" + name
		}
		path = npmPath(full)
	case "pypi":
		path = url.PathEscape(pypiName(name))
	default:
		full := name
		if namespace != "" {
			full = namespace + "/" + name
		}
		path = segmentsPath(full)
	}
	purl := "pkg:" + typ + "/" + path
	if version != "" {
		purl += "@" + url.PathEscape(version)
	}
	return purl
}

// purlKey is a package URL without its subpath and qualifiers, and without its version too when
// versionless: what a package record is matched to a request by.
func purlKey(purl string, versionless bool) string {
	if i := strings.IndexAny(purl, "#?"); i >= 0 {
		purl = purl[:i]
	}
	if versionless {
		if at := strings.LastIndex(purl, "@"); at > len("pkg:") {
			purl = purl[:at]
		}
	}
	return purl
}
