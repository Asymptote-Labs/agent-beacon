package supplychain

import (
	"sort"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/inventory"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/intel"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/launchpkg"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/shellcmd"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/socketapi"
)

// ServerPackage is one package that installed MCP servers run from their ecosystem's public
// registry, and every server that runs it.
type ServerPackage struct {
	Package
	FoundIn []intel.InstalledSource `json:"found_in"`
}

// ServerPackages returns the npm and PyPI packages the inventory's MCP servers run from the
// public registry or index, one per distinct package URL, in a stable order. A server whose
// package the scan found may come from a private registry or index (PackageRegistry private)
// is never among them, whatever the caller opts into: its name may be private, and a public
// verdict for the same name would describe another package. The version is the one the launch
// command pins; a range, a tag (latest) or none asks Socket about the package, not the release
// the launcher resolves.
func ServerPackages(res inventory.Result) []ServerPackage {
	byPURL := map[string]*ServerPackage{}
	for _, s := range res.MCPServers {
		if s.PackageRegistry != inventory.PackageRegistryPublic {
			continue
		}
		install, ok := serverInstall(s)
		if !ok {
			continue
		}
		purl, exact, ok := socketapi.PURL(install)
		if !ok {
			continue
		}
		src := intel.InstalledSource{Runtime: s.Runtime, Name: strings.TrimSpace(s.ServerName), Scope: s.SourceScope}
		item, found := byPURL[purl]
		if !found {
			item = &ServerPackage{Package: Package{
				Ecosystem: install.Ecosystem,
				Spec:      install.Spec,
				Name:      install.Name,
				Version:   install.Version,
				Source:    install.Source,
				PURL:      purl,
				Exact:     exact,
			}}
			byPURL[purl] = item
		}
		if !containsSource(item.FoundIn, src) {
			item.FoundIn = append(item.FoundIn, src)
		}
	}
	out := make([]ServerPackage, 0, len(byPURL))
	for _, item := range byPURL {
		sort.Slice(item.FoundIn, func(i, j int) bool {
			a, b := item.FoundIn[i], item.FoundIn[j]
			if a.Runtime != b.Runtime {
				return a.Runtime < b.Runtime
			}
			if a.Name != b.Name {
				return a.Name < b.Name
			}
			return a.Scope < b.Scope
		})
		out = append(out, *item)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PURL < out[j].PURL })
	return out
}

// serverInstall is the package a server runs as a public registry install. The package is the
// one the scan recorded (s.Package); the version is read again from the server's redacted launch
// definition, and kept only when that reading names the same package.
func serverInstall(s inventory.MCPServer) (shellcmd.PackageInstall, bool) {
	var ecosystem, name string
	switch {
	case strings.HasPrefix(s.Package, "npm:"):
		ecosystem, name = shellcmd.EcosystemNPM, strings.TrimPrefix(s.Package, "npm:")
	case strings.HasPrefix(s.Package, "pypi:"):
		ecosystem, name = shellcmd.EcosystemPyPI, strings.TrimPrefix(s.Package, "pypi:")
	default:
		return shellcmd.PackageInstall{}, false
	}
	if name == "" {
		return shellcmd.PackageInstall{}, false
	}
	version := ""
	if p, ok := launchpkg.FromCommand(launchpkg.Command(s.Launch)); ok && p.Ref == s.Package {
		version = p.Version
	}
	spec := name
	switch {
	case version == "":
	case ecosystem == shellcmd.EcosystemPyPI && strings.ContainsAny(version[:1], "=<>!~"):
		spec += version
	default:
		spec += "@" + version
	}
	return shellcmd.PackageInstall{Ecosystem: ecosystem, Spec: spec, Name: name, Version: version, Source: shellcmd.SourceRegistry}, true
}

func containsSource(sources []intel.InstalledSource, src intel.InstalledSource) bool {
	for _, s := range sources {
		if s == src {
			return true
		}
	}
	return false
}
