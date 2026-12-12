package mcpaudit

import (
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
)

func TestReadToolCatalogNormalizesAliasesAndDistinguishesEmptyFromMissing(t *testing.T) {
	catalog, err := ReadToolCatalog(strings.NewReader(`{
		"version": 1,
		"servers": [
			{"agent":"Claude","server":" GitHub ","tools":["List_Issues","get_issue"]},
			{"agent":"cursor","server":"github","tools":[]}
		]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := catalog.tools[serverKey{"claude_code", "github"}]; !slices.Equal(got, []string{"list_issues", "get_issue"}) {
		t.Fatalf("Claude tools = %v", got)
	}
	if got, ok := catalog.tools[serverKey{"cursor", "github"}]; !ok || len(got) != 0 {
		t.Fatalf("explicit empty Cursor catalog = %v, present=%t", got, ok)
	}
	if _, ok := catalog.tools[serverKey{"codex_cli", "github"}]; ok {
		t.Fatal("catalog leaked across agents")
	}
}

func TestReadToolCatalogRejectsInvalidManifests(t *testing.T) {
	for _, tc := range []struct{ name, input, reason string }{
		{"version", `{"version":2,"servers":[]}`, "version 1"},
		{"missing servers", `{"version":1}`, "servers array"},
		{"trailing document", `{"version":1,"servers":[]} {}`, "one JSON document"},
		{"unknown field", `{"version":1,"servers":[],"url":"https://example.invalid"}`, "unknown field"},
		{"duplicate alias", `{"version":1,"servers":[{"agent":"claude","server":"notes","tools":[]},{"agent":"claude_code","server":"NOTES","tools":[]}]}`, "duplicate agent/server"},
		{"missing tools", `{"version":1,"servers":[{"agent":"cursor","server":"notes"}]}`, "tools array"},
		{"duplicate tool", `{"version":1,"servers":[{"agent":"cursor","server":"notes","tools":["Read","read"]}]}`, "duplicate name"},
		{"invisible control", `{"version":1,"servers":[{"agent":"cursor","server":"notes","tools":["x\u202ey"]}]}`, "invalid name"},
		{"oversized", `{"version":1,"servers":[]}` + strings.Repeat(" ", maxToolCatalogBytes), "exceeds 1 MiB"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			catalog, err := ReadToolCatalog(strings.NewReader(tc.input))
			if err == nil || !strings.Contains(err.Error(), tc.reason) || len(catalog.tools) != 0 {
				t.Fatalf("got catalog=%+v, err=%v; want failure containing %q and no catalog", catalog, err, tc.reason)
			}
		})
	}
	if _, err := ReadToolCatalog(iotest.ErrReader(io.ErrUnexpectedEOF)); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("reader error: %v", err)
	}
}
