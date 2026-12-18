package selfhost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/asymptote"
)

func TestRevokedDeviceRequiresFreshApproval(t *testing.T) {
	f := newFixture(t)
	f.signIn()
	ctx := context.Background()
	info := asymptote.DeviceInfo{InstallID: "same-install", Hostname: "laptop"}
	opts := asymptote.AccountEnrollOptions{BaseURL: f.url, AccessToken: f.login().AccessToken, Device: info}
	first, err := asymptote.EnrollAccount(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	const devices = "/dashboard/devices"
	revoke := func() {
		t.Helper()
		resp, page := f.form(devices, devices, url.Values{"device": {first.DeviceID}})
		if resp.StatusCode != http.StatusOK || !strings.Contains(page, "Allow re-enrollment") {
			t.Fatal("revocation did not offer admin re-enrollment")
		}
	}
	revoke()
	body, _ := json.Marshal(map[string]any{"device": info})
	req := httptest.NewRequest(http.MethodPost, asymptote.AccountEnrollPath, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+opts.AccessToken)
	rec := httptest.NewRecorder()
	f.server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("account re-enrollment answered %d, want 403", rec.Code)
	}
	device := f.server.store.devices()[0]
	if device.RevokedAt == nil || device.KeyHash != hashSecret(first.DeviceKey) {
		t.Fatal("refused re-enrollment changed the device")
	}
	if _, _, err := f.server.store.enrollDevice(info, device.RevokedAt.Add(-time.Second), f.server.now()); !errors.Is(err, errDeviceRevoked) {
		t.Fatalf("approval predating revocation: %v", err)
	}

	// A fresh browser approval rotates the key on the original device.
	second, err := asymptote.Enroll(ctx, asymptote.EnrollOptions{
		DashboardURL: f.url, Device: info, OpenBrowser: f.openBrowser(), Timeout: 15 * time.Second,
	})
	if err != nil || second.DeviceID != first.DeviceID || second.DeviceKey == first.DeviceKey {
		t.Fatalf("browser re-enrollment failed to rotate the key: %v", err)
	}
	if _, ok := f.server.store.deviceForKey(first.DeviceKey, f.server.now()); ok {
		t.Fatal("the original key works again")
	}

	// User-mode connections can instead be approved on the Devices page.
	revoke()
	f.form(devices, devices, url.Values{"device": {first.DeviceID}, "action": {"allow"}})
	if _, ok := f.server.store.deviceForKey(second.DeviceKey, f.server.now()); ok {
		t.Fatal("allowing enrollment restored the revoked key")
	}
	third, err := asymptote.EnrollAccount(ctx, opts)
	if err != nil || third.DeviceID != first.DeviceID || third.DeviceKey == second.DeviceKey {
		t.Fatalf("admin-approved account enrollment failed to rotate the key: %v", err)
	}
}

func TestPendingApprovalsSurviveCapacityLimits(t *testing.T) {
	f := newFixture(t)
	init := func(path, peer string) (string, int) {
		t.Helper()
		state := randomString(24)
		body, _ := json.Marshal(flowInit{
			State: state, CodeChallenge: s256("verifier"), CodeChallengeMethod: "S256", RedirectPort: 12345,
			Device: asymptote.DeviceInfo{InstallID: "install"},
		})
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
		req.RemoteAddr = peer
		rec := httptest.NewRecorder()
		f.server.Handler().ServeHTTP(rec, req)
		return state, rec.Code
	}
	const login, enroll = "/api/cli/auth/init", "/api/cli/enroll/init"
	first, status := init(login, "192.0.2.1:1234")
	if status != http.StatusOK {
		t.Fatal(status)
	}
	for i := 0; i < maxFlowsPerClient; i++ {
		if _, status := init(enroll, fmt.Sprintf("192.0.2.2:%d", 1234+i)); status != http.StatusOK {
			t.Fatalf("enrollment %d answered %d", i, status)
		}
	}
	if _, status := init(login, "192.0.2.2:9000"); status != http.StatusTooManyRequests {
		t.Fatalf("same peer, different port and endpoint: %d", status)
	}
	for i := maxFlowsPerClient + 1; i < maxFlows; i++ {
		if _, status := init(login, fmt.Sprintf("[2001:db8::%x]:1234", i)); status != http.StatusOK {
			t.Fatalf("login %d answered %d", i, status)
		}
	}
	if _, status := init(enroll, "192.0.2.3:1234"); status != http.StatusTooManyRequests {
		t.Fatalf("global capacity answered %d", status)
	}
	if _, _, err := f.server.approveFlow(flowLogin, first); err != nil {
		t.Fatalf("original approval was evicted: %v", err)
	}
	f.server.mu.Lock()
	f.server.flows[first].created = f.server.now().Add(-flowTTL - time.Second)
	f.server.mu.Unlock()
	if _, status := init(enroll, "192.0.2.3:1234"); status != http.StatusOK {
		t.Fatalf("expired flow still consumes capacity: %d", status)
	}
}

func TestOAuthRegistrationProtectsPendingClients(t *testing.T) {
	f := newFixture(t)
	register := func(addr string) (string, int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/oauth/register", strings.NewReader(`{"redirect_uris":["https://client.example.test/cb"]}`))
		req.RemoteAddr = addr
		rec := httptest.NewRecorder()
		f.server.Handler().ServeHTTP(rec, req)
		var result struct {
			ID string `json:"client_id"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result.ID, rec.Code
	}
	first, status := register("192.0.2.1:1234")
	if status != http.StatusCreated || first == "" {
		t.Fatalf("first registration answered %d", status)
	}
	for i := 1; i < maxRegistrationsPerClient; i++ {
		if _, status := register("192.0.2.1:1234"); status != http.StatusCreated {
			t.Fatal(status)
		}
	}
	if _, status := register("192.0.2.1:9876"); status != http.StatusTooManyRequests {
		t.Fatalf("per-address limit answered %d", status)
	}
	st := f.server.store
	now := f.server.now()
	st.mu.Lock()
	for len(st.data.OAuthClients) < maxOAuthClients {
		id := fmt.Sprintf("client-%d", len(st.data.OAuthClients))
		st.data.OAuthClients[id] = &OAuthClient{ID: id, CreatedAt: now}
	}
	st.mu.Unlock()
	if _, status := register("192.0.2.2:1234"); status != http.StatusServiceUnavailable {
		t.Fatalf("global capacity answered %d", status)
	}
	later := now.Add(flowTTL + time.Minute)
	if _, ok := st.client(first, later); !ok {
		t.Fatal("first pending registration was evicted")
	}
	if _, err := st.registerClient("another", nil, "192.0.2.2", later); err != nil {
		t.Fatalf("did not reclaim stale registrations: %v", err)
	}
	if _, ok := st.client(first, later); !ok {
		t.Fatal("an older client in the middle of authorization was evicted")
	}
}
