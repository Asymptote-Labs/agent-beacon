package selfhost

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/asymptote"
)

func TestSettingsCredentials(t *testing.T) {
	for _, tc := range []struct{ path, kind string }{
		{"/dashboard/api-keys", kindAPI},
		{"/dashboard/mcp", kindMCP},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			f := newFixture(t)
			f.signIn()
			create := func(expiry string) string {
				t.Helper()
				resp, body := f.form(tc.path, tc.path, url.Values{
					"action": {"create"}, "name": {"test <client>"}, "expires": {expiry},
				})
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("create returned %d", resp.StatusCode)
				}
				return body
			}
			for _, expiry := range []string{"", "oops", "-1", "367"} {
				if !strings.Contains(create(expiry), `role="alert"`) || len(f.server.store.credentials(f.server.now(), tc.kind)) != 0 {
					t.Fatalf("invalid expiry %q should fail without issuing a credential", expiry)
				}
			}

			body := create("5")
			match := regexp.MustCompile(`<input type="password"[^>]*readonly value="([^"]+)"`).FindStringSubmatch(body)
			if match == nil || strings.Count(body, match[1]) != 1 {
				t.Fatal("expected one masked copy of the new credential")
			}
			items := f.server.credentialGroup(tc.kind).Items
			if len(items) != 1 || !items[0].Expiring || !strings.HasPrefix(match[1], items[0].Prefix) {
				t.Fatal("missing active credential or short expiry warning")
			}
			if tc.kind == kindMCP {
				token := f.server.store.credentials(f.server.now(), tc.kind)[0]
				if !token.has(scopeMCPRead) || token.has(scopeMCPWrite) {
					t.Fatal("new MCP tokens should default to read only")
				}
			}
			_, list := f.get(f.browser, tc.path)
			if strings.Contains(list, match[1]) || !strings.Contains(list, items[0].Prefix) || !strings.Contains(list, "test &lt;client&gt;") {
				t.Fatal("list must show the escaped name and prefix only")
			}
			_, list = f.form(tc.path, tc.path, url.Values{"action": {"revoke"}, "id": {items[0].ID}})
			if strings.Contains(list, items[0].Prefix) || len(f.server.credentialGroup(tc.kind).Items) != 0 {
				t.Fatal("revoked credential still listed")
			}
		})
	}
}

func TestSettingsDeviceEnrollmentStates(t *testing.T) {
	f := newFixture(t)
	f.signIn()
	d, _, err := f.server.store.enrollDevice(asymptote.DeviceInfo{InstallID: "test", Hostname: "laptop"}, time.Time{}, f.server.now())
	if err != nil {
		t.Fatal(err)
	}
	const path = "/dashboard/devices"
	for _, tc := range []struct{ action, count, message string }{
		{"unknown", "1 enrolled", "Unknown device action"},
		{"revoke", "0 enrolled", "Allow re-enrollment"},
		{"allow", "0 enrolled", "Awaiting re-enrollment"},
	} {
		_, body := f.form(path, path, url.Values{"action": {tc.action}, "device": {d.ID}})
		if !strings.Contains(body, tc.count) || !strings.Contains(body, tc.message) {
			t.Errorf("%s should show %q and %q", tc.action, tc.count, tc.message)
		}
	}
}

func TestSettingsAssetsAndOptionalSetup(t *testing.T) {
	f := newFixture(t)
	f.signIn()
	for _, path := range []string{"/settings.js", "/settings.css"} {
		if resp, body := f.get(f.browser, path); resp.StatusCode != http.StatusOK || !strings.Contains(body, "settings-confirm") {
			t.Errorf("missing dashboard asset %s", path)
		}
	}
	_, body := f.get(f.browser, "/dashboard/mcp")
	if strings.Contains(body, `id="agents"`) || !strings.Contains(body, `href="/dashboard/mcp?setup=agents#agents"`) {
		t.Error("agent setup should be opt-in")
	}
	_, body = f.get(f.browser, "/dashboard/mcp?setup=agents")
	if !strings.Contains(body, `id="agents"`) || !strings.Contains(body, "beacon mcp connect --url ") {
		t.Error("missing fallback setup command on an empty server")
	}
	_, body = f.get(f.browser, "/dashboard/lenses")
	if !strings.Contains(body, `data-id="activity"`) || !strings.Contains(body, "data-pin") || !strings.Contains(body, `src="/settings.js"`) {
		t.Error("expected a pinnable built-in lens and settings script")
	}
	_, body = f.get(f.browser, "/")
	if strings.Contains(body, `src="/settings.js"`) || strings.Contains(body, `href="/settings.css"`) {
		t.Error("unrelated dashboard pages should not load settings assets")
	}
}
