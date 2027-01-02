package supplychain

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/launchpkg"
)

// cleanEnvironment is an environment with an empty home and nothing set, so no machine config
// reaches a test.
func cleanEnvironment(t *testing.T) Environment {
	t.Helper()
	return Environment{Registries: launchpkg.RegistryEnv{Home: t.TempDir()}}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// sent returns the specs FromLine would send to Socket and those it holds back as configured.
func sent(t *testing.T, line string, env Environment) (out, held []string) {
	t.Helper()
	for _, p := range FromLine(line, env).Packages {
		switch {
		case p.PURL != "":
			out = append(out, p.Spec)
		case p.Skipped == SkipConfiguredRegistry:
			held = append(held, p.Spec)
		}
	}
	return out, held
}

func assertSent(t *testing.T, line string, env Environment, wantSent, wantHeld []string) {
	t.Helper()
	out, held := sent(t, line, env)
	if !equal(out, wantSent) || !equal(held, wantHeld) {
		t.Errorf("%s:\n sent %q, want %q\n held %q, want %q", line, out, wantSent, held, wantHeld)
	}
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestFromLineHoldsBackRegistriesTheLineSets(t *testing.T) {
	env := cleanEnvironment(t)
	for _, tc := range []struct {
		line       string
		sent, held []string
	}{
		{"NPM_CONFIG_REGISTRY=https://npm.corp npm install @corp/secret@1.0.0", nil, []string{"@corp/secret@1.0.0"}},
		{"export PIP_INDEX_URL=https://pypi.corp/simple; pip install internal==1.0", nil, []string{"internal==1.0"}},
		{"env UV_INDEX_URL=https://pypi.corp/simple uv pip install internal==1.0", nil, []string{"internal==1.0"}},
		{"UV_INDEX_URL=\"$CORP\" uv pip install internal==1.0", nil, []string{"internal==1.0"}},
		{"NPM_CONFIG_REGISTRY=https://registry.npmjs.org/ npm i left-pad@1.3.0", []string{"left-pad@1.3.0"}, nil},
		{"npm i --@corp:registry=https://npm.corp @corp/x@1.0.0", nil, []string{"@corp/x@1.0.0"}},
		{"pnpm add --config.registry=https://npm.corp x@1.0.0", nil, []string{"x@1.0.0"}},
		{"npm i --userconfig ./work.npmrc x@1.0.0", nil, []string{"x@1.0.0"}},
		{"pip install --extra-index-url https://pypi.corp/simple internal==1.0", nil, []string{"internal==1.0"}},
		{"pip install -f ./wheels internal==1.0", nil, []string{"internal==1.0"}},
		{"pipx install --pip-args='--index-url https://pypi.corp/simple' tool", nil, []string{"tool"}},
		{"CARGO_REGISTRY_DEFAULT=corp cargo add serde@=1.0.0", nil, []string{"serde@=1.0.0"}},
		{"cargo add --config 'source.crates-io.replace-with=\"corp\"' serde@=1.0.0", nil, []string{"serde@=1.0.0"}},
		{"cd \"$SOMEWHERE\" && npm i x@1.0.0", nil, []string{"x@1.0.0"}},
		{"npm i left-pad@1.3.0 && pip install requests==2.31.0", []string{"left-pad@1.3.0", "requests==2.31.0"}, nil},
	} {
		assertSent(t, tc.line, env, tc.sent, tc.held)
	}
}

func TestFromLineHoldsBackRegistriesTheEnvironmentSets(t *testing.T) {
	env := cleanEnvironment(t)
	env.Registries.Environ = []string{"PIP_INDEX_URL=https://pypi.corp/simple", "npm_config_@corp:registry=https://npm.corp"}
	assertSent(t, "pip install internal==1.0 && npm i @corp/x@1.0.0 left-pad@1.3.0", env,
		[]string{"left-pad@1.3.0"}, []string{"internal==1.0", "@corp/x@1.0.0"})
}

func TestFromLineHoldsBackScopedRegistrySetThroughEnv(t *testing.T) {
	assertSent(t, "env npm_config_@corp:registry=https://npm.corp npm i @corp/x@1.0.0 left-pad@1.3.0", cleanEnvironment(t),
		[]string{"left-pad@1.3.0"}, []string{"@corp/x@1.0.0"})
}

func TestFromLineHoldsBackRegistriesConfigFilesSet(t *testing.T) {
	env := cleanEnvironment(t)
	home := env.Registries.Home
	writeFile(t, filepath.Join(home, ".npmrc"), "@corp:registry=https://npm.corp/\n")
	writeFile(t, filepath.Join(home, ".config", "pip", "pip.conf"), "[global]\nindex-url = https://pypi.corp/simple\n")
	env.Registries.Environ = []string{"XDG_CONFIG_HOME=" + filepath.Join(home, ".config")}
	assertSent(t, "npm i @corp/x@1.0.0 left-pad@1.3.0 && pip install internal==1.0", env,
		[]string{"left-pad@1.3.0"}, []string{"@corp/x@1.0.0", "internal==1.0"})

	// A project's own .npmrc, found from the working directory and from a cd on the line.
	project := filepath.Join(t.TempDir(), "app")
	writeFile(t, filepath.Join(project, ".npmrc"), "registry=https://npm.corp/\n")
	clean := cleanEnvironment(t)
	assertSent(t, "cd "+project+" && npm i left-pad@1.3.0", clean, nil, []string{"left-pad@1.3.0"})
	clean.Registries.WorkingDir = project
	assertSent(t, "npm i left-pad@1.3.0", clean, nil, []string{"left-pad@1.3.0"})

	cargo := cleanEnvironment(t)
	writeFile(t, filepath.Join(cargo.Registries.Home, ".cargo", "config.toml"), "[source.crates-io]\nreplace-with = \"corp\"\n")
	assertSent(t, "cargo add serde@=1.0.0", cargo, nil, []string{"serde@=1.0.0"})
}

func TestFromLineHoldsBackPrivateGoModules(t *testing.T) {
	env := cleanEnvironment(t)
	env.Registries.Environ = []string{"GOPRIVATE=go.corp.example,github.com/acme/*"}
	assertSent(t, "go install go.corp.example/tools/cmd/deploy@v1.4.0 github.com/acme/secret-svc/cmd/x@v0.3.0 golang.org/x/tools/cmd/stringer@v0.20.0",
		env, []string{"golang.org/x/tools/cmd/stringer@v0.20.0"},
		[]string{"go.corp.example/tools/cmd/deploy@v1.4.0", "github.com/acme/secret-svc/cmd/x@v0.3.0"})

	// go env -w writes to the go env file.
	fileEnv := cleanEnvironment(t)
	fileEnv.GoEnvFile = filepath.Join(fileEnv.Registries.Home, "go-env")
	writeFile(t, fileEnv.GoEnvFile, "GONOPROXY=github.com/acme\n")
	assertSent(t, "go install github.com/acme/secret-svc/cmd/x@v0.3.0", fileEnv, nil, []string{"github.com/acme/secret-svc/cmd/x@v0.3.0"})

	// A proxy other than the public one, or none, may serve private modules.
	for _, proxy := range []string{"https://athens.corp", "direct", "off"} {
		e := cleanEnvironment(t)
		e.Registries.Environ = []string{"GOPROXY=" + proxy}
		assertSent(t, "go install golang.org/x/tools/cmd/stringer@v0.20.0", e, nil, []string{"golang.org/x/tools/cmd/stringer@v0.20.0"})
	}
	public := cleanEnvironment(t)
	public.Registries.Environ = []string{"GOPROXY=https://proxy.golang.org,direct"}
	assertSent(t, "go install golang.org/x/tools/cmd/stringer@v0.20.0", public, []string{"golang.org/x/tools/cmd/stringer@v0.20.0"}, nil)
	assertSent(t, "GOPRIVATE=$X go install golang.org/x/tools/cmd/stringer@v0.20.0", public, nil, []string{"golang.org/x/tools/cmd/stringer@v0.20.0"})
}

func TestMatchesGoPatterns(t *testing.T) {
	for _, tc := range []struct {
		patterns, target string
		want             bool
	}{
		{"go.corp.example", "go.corp.example/tools/cmd/deploy", true},
		{"*.corp.example", "go.corp.example/tools", true},
		{"github.com/acme", "github.com/acme/x", true},
		{"github.com/acme/*", "github.com/acme/x/cmd", true},
		{"github.com/acme/x", "github.com/acmex/y", false},
		{"github.com/acme/x/y", "github.com/acme/x", false},
		{"go.corp.example", "golang.org/x/tools", false},
		{"[", "anything", true},
	} {
		if got := matchesGoPatterns([]string{tc.patterns}, tc.target); got != tc.want {
			t.Errorf("matchesGoPatterns(%q, %q) = %v, want %v", tc.patterns, tc.target, got, tc.want)
		}
	}
}
