package envoy

import (
	"os"
	"slices"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestShippedConfigStripsIdentity checks that the example Envoy configuration removes the
// client's copies of the identity headers the guide names before ext_proc reads them. Envoy passes
// request headers on as the client sent them, so a deployment copied from a configuration that
// does not would record whatever caller the client claimed to be.
func TestShippedConfigStripsIdentity(t *testing.T) {
	raw, err := os.ReadFile("../deploy/envoy/envoy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		StaticResources struct {
			Listeners []struct {
				FilterChains []struct {
					Filters []struct {
						TypedConfig struct {
							HTTPFilters []struct {
								Name        string `yaml:"name"`
								TypedConfig struct {
									Mutations struct {
										RequestMutations []struct {
											Remove string `yaml:"remove"`
										} `yaml:"request_mutations"`
									} `yaml:"mutations"`
								} `yaml:"typed_config"`
							} `yaml:"http_filters"`
						} `yaml:"typed_config"`
					} `yaml:"filters"`
				} `yaml:"filter_chains"`
			} `yaml:"listeners"`
		} `yaml:"static_resources"`
	}
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	filters := cfg.StaticResources.Listeners[0].FilterChains[0].Filters[0].TypedConfig.HTTPFilters
	var removed []string
	for _, f := range filters {
		switch f.Name {
		case "envoy.filters.http.header_mutation":
			for _, m := range f.TypedConfig.Mutations.RequestMutations {
				removed = append(removed, m.Remove)
			}
		case "envoy.filters.http.ext_proc":
			// The headers of docs/runtimes/gateways/envoy.mdx's identity_headers example.
			for _, h := range []string{"x-user-id", "x-user-email", "x-team-id"} {
				if !slices.Contains(removed, h) {
					t.Errorf("client copies of %s reach ext_proc; removed before it: %v", h, removed)
				}
			}
			return
		}
	}
	t.Fatal("no ext_proc filter")
}
