package socketapi

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/shellcmd"
)

// PURL returns the package URL Socket identifies a package by, for one package a command installs
// (shellcmd's PackageInstall). ok is false for a package that is not fetched from its ecosystem's
// registry by name (a git, URL or path source, or no name), which Socket has nothing to say about.
//
// exact reports whether the purl carries a version: only a version the install pins exactly goes
// into it, since a range, a tag (latest) or no version at all names whatever the registry resolves
// it to at install time, which the command line does not say. A purl without a version asks
// Socket about the package, not about the release that was installed.
//
// What counts as exact, per ecosystem: npm a full semantic version (1.2.3, 1.2.3-rc.1), with or
// without a leading =; PyPI ==X or ===X with no wildcard, or a bare version after poetry's and
// uv's name@ (requests@2.31.0); cargo a full semantic version, with or without =, as cargo
// install --version reads it (cargo add serde@1.0.200 is a caret requirement, which may resolve
// newer: the purl names the version written); Go a v-prefixed semantic version, pseudo-versions
// included.
func PURL(p shellcmd.PackageInstall) (purl string, exact bool, ok bool) {
	if p.Source != shellcmd.SourceRegistry || p.Name == "" {
		return "", false, false
	}
	var version string
	switch p.Ecosystem {
	case shellcmd.EcosystemNPM:
		version, exact = exactSemver(p.Version)
		purl = "pkg:npm/" + npmPath(p.Name)
	case shellcmd.EcosystemPyPI:
		version, exact = exactPyPI(p.Version)
		purl = "pkg:pypi/" + url.PathEscape(strings.ReplaceAll(strings.ToLower(p.Name), "_", "-"))
	case shellcmd.EcosystemCargo:
		version, exact = exactSemver(p.Version)
		purl = "pkg:cargo/" + url.PathEscape(p.Name)
	case shellcmd.EcosystemGolang:
		version, exact = exactGo(p.Version)
		purl = "pkg:golang/" + segmentsPath(p.Name)
	default:
		return "", false, false
	}
	if exact {
		purl += "@" + url.PathEscape(version)
	}
	return purl, exact, true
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

var (
	semver   = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
	goSemver = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
	pep440   = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+!-]*$`)
)

func exactSemver(v string) (string, bool) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "=")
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
