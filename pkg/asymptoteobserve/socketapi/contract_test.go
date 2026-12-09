package socketapi

import (
	"context"
	"os"
	"testing"
)

// TestContractAgainstSocket runs the client against Socket's real API, so a field renamed there
// fails here rather than decoding to zero values. It spends quota of the token it is given. Opt in
// with BEACON_TEST_SOCKET_TOKEN and BEACON_TEST_SOCKET_ORG (an organization token with the
// packages:list scope); BEACON_SOCKET_URL names another host.
func TestContractAgainstSocket(t *testing.T) {
	token, org := os.Getenv("BEACON_TEST_SOCKET_TOKEN"), os.Getenv("BEACON_TEST_SOCKET_ORG")
	if token == "" || org == "" {
		t.Skip("BEACON_TEST_SOCKET_TOKEN and BEACON_TEST_SOCKET_ORG are not set")
	}
	base := os.Getenv(EnvURL)
	if base == "" {
		base = DefaultBaseURL
	}
	c, err := New(Config{BaseURL: base, Token: token, Org: org}, "beacon/contract-test", nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	purls := []string{"pkg:npm/lodash@4.17.21", "pkg:pypi/django@3.2.0"}
	got, err := c.Check(ctx, purls)
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Status != StatusFound || got[0].Name != "lodash" || got[0].Version != "4.17.21" || got[0].PublishedAt.IsZero() {
		t.Fatalf("lodash = %+v", got[0])
	}
	// Django 3.2.0 has published CVEs.
	if got[1].Status != StatusFound || len(got[1].Vulnerabilities) == 0 || got[1].Vulnerabilities[0].CVE == "" && got[1].Vulnerabilities[0].GHSA == "" {
		t.Fatalf("django = %+v", got[1])
	}

	anon, err := New(Config{BaseURL: base}, "beacon/contract-test", nil)
	if err != nil {
		t.Fatal(err)
	}
	m, err := anon.CheckMalware(ctx, []string{"pkg:npm/lodash@4.17.21"})
	if err != nil {
		t.Fatal(err)
	}
	if m[0].Malware || (m[0].Status != StatusFound && m[0].Status != StatusUnknown) {
		t.Fatalf("lodash malware check = %+v", m[0])
	}
}
