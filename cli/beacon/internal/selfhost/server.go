// Package selfhost is a self-hosted Beacon service: the server side of everything the Beacon CLI
// can send to Beacon Cloud, run by the person who owns the machines.
//
// It speaks the CLI's existing contracts unchanged, so a machine points at it with the flags the
// CLI already has (`beacon login --auth-url`, `beacon endpoint connect --dashboard-url`):
//
//   - sign-in and device enrollment (browser PKCE, flows.go)
//   - the Vector ingest contract (ingest.go), written to one runtime log for every device
//   - shared traces (`beacon share`, traces.go) and feedback
//   - MCP over Streamable HTTP with OAuth or a token (mcp.go, oauth.go), offering Beacon Cloud MCP's
//     tool names over the unified log and one memory store, so the Beacon Agent Skills work as is
//   - the local dashboard, served over that same log behind the admin sign-in (ui.go)
//
// It is one account: whoever holds the admin secret approves sign-ins and devices. It is a proof
// of concept, not a multi-tenant service.
package selfhost

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/learning"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/mcpserver"
)

// Options configures a server.
type Options struct {
	// DataDir holds everything the server keeps: state.json, logs/, memory.db, traces/.
	DataDir string
	// PublicURL is the address machines and browsers reach the server at, without a trailing slash.
	// The CLI refuses plain http anywhere but loopback, so anything else must be https.
	PublicURL string
	// Email and Name describe the one account. Empty keeps what the state file has.
	Email string
	Name  string
	// RotateBytes is the size the unified runtime log rotates at; zero means DefaultRotateBytes.
	RotateBytes int64
	// LogArchives is how many rotated archives of the unified runtime log are kept, from 1 to
	// MaxLogArchives; zero means DefaultLogArchives. Past them the oldest archive is deleted, and
	// with it the oldest sessions every device sent: shared traces and memory evidence built on
	// them stop resolving.
	LogArchives int
	// Now replaces the clock in tests.
	Now func() time.Time
}

// DefaultRotateBytes is where the unified runtime log rotates. Every reader the server uses (the
// dashboard, trace search, MCP, shared links) reads the live log and the newest
// writer.LocalViewArchives archives, so that is the most the server keeps: MaxLogArchives, about
// 1.5 GB of history at DefaultRotateBytes. An archive past it would be on disk but in no view.
const (
	DefaultRotateBytes = 256 << 20
	MaxLogArchives     = writer.LocalViewArchives
	DefaultLogArchives = MaxLogArchives
)

// Server is a self-hosted Beacon service.
type Server struct {
	opts      Options
	publicURL *url.URL
	store     *store
	log       *runtimeLog
	logPath   string
	memory    *learning.Store
	dashboard http.Handler
	mcpRead   *mcpserver.Server
	mcpWrite  *mcpserver.Server
	handler   http.Handler

	mu        sync.Mutex
	flows     map[string]*flow
	sessions  map[string]*adminSession
	authCodes map[string]*authCode
	// loginFailures counts failed sign-ins per client address (loginFailed).
	loginFailures map[string]*loginLock

	findings    findingsCache
	hostCache   logCache
	inventoryMu sync.Mutex
	traceMu     sync.Mutex
	stop        chan struct{}
}

// New opens (creating on first use) the server's data directory. adminSecret is non-empty only
// when this call created it: it is shown once and kept only as a hash.
func New(opts Options) (server *Server, adminSecret string, err error) {
	if strings.TrimSpace(opts.DataDir) == "" {
		return nil, "", errors.New("a data directory is required")
	}
	public, err := parsePublicURL(opts.PublicURL)
	if err != nil {
		return nil, "", err
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.RotateBytes <= 0 {
		opts.RotateBytes = DefaultRotateBytes
	}
	if opts.LogArchives <= 0 {
		opts.LogArchives = DefaultLogArchives
	}
	if opts.LogArchives > MaxLogArchives {
		return nil, "", fmt.Errorf("the server keeps at most %d log archives, the ones its dashboard, search and MCP read; %d would keep history none of them can see", MaxLogArchives, opts.LogArchives)
	}
	// The dashboard readers answer from the local history store when one exists (BEACON_HISTORY_DB,
	// else the account's own history.db) and catch it up from the log they read. Here that log is
	// every device's, which would be copied into the operator's personal history and evict their
	// own sessions at its cap. The store is pointed at a file under the data directory that is
	// never created, so the readers scan the log instead.
	if err := os.Setenv(endpointconfig.HistoryStoreEnv, filepath.Join(opts.DataDir, "no-history", endpointconfig.HistoryStoreFile)); err != nil {
		return nil, "", err
	}
	st, adminSecret, err := openStore(opts.DataDir)
	if err != nil {
		return nil, "", err
	}
	email, name := st.identity()
	if opts.Email != "" {
		email = opts.Email
	}
	if opts.Name != "" {
		name = opts.Name
	}
	if email == "" {
		email = "admin@" + public.Hostname()
	}
	if name == "" {
		name = "Admin"
	}
	if err := st.setIdentity(email, name); err != nil {
		return nil, "", err
	}
	for _, dir := range []string{"logs", "traces", "inventory", "feedback"} {
		if err := os.MkdirAll(filepath.Join(opts.DataDir, dir), 0o700); err != nil {
			return nil, "", err
		}
	}
	s := &Server{
		opts:      opts,
		publicURL: public,
		store:     st,
		logPath:   filepath.Join(opts.DataDir, "logs", "runtime.jsonl"),
		flows:     map[string]*flow{},
		sessions:  map[string]*adminSession{},
		authCodes: map[string]*authCode{},
		stop:      make(chan struct{}),
	}
	s.memory = learning.Open(learning.PathForRuntimeLog(s.logPath))
	if s.log, err = openRuntimeLog(s.logPath, opts.RotateBytes, opts.LogArchives); err != nil {
		return nil, "", err
	}
	if s.dashboard, err = dashboard.Handler(dashboard.Options{LogPath: s.logPath, UserMode: true}); err != nil {
		return nil, "", err
	}
	s.mcpRead, s.mcpWrite = s.newMCP(false), s.newMCP(true)
	s.handler = s.routes()
	go s.housekeeping()
	return s, adminSecret, nil
}

// Close stops background work and writes anything not yet saved.
func (s *Server) Close() {
	select {
	case <-s.stop:
	default:
		close(s.stop)
	}
	s.store.flush()
}

// ResetAdminSecret replaces the admin secret of the server at dataDir and returns the new one.
func ResetAdminSecret(dataDir string) (string, error) {
	st, created, err := openStore(dataDir)
	if err != nil {
		return "", err
	}
	if created != "" {
		return created, nil
	}
	return st.resetAdminSecret()
}

func (s *Server) housekeeping() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-ticker.C:
			s.store.flush()
			s.prune()
		}
	}
}

// prune forgets flows, authorization codes and browser sessions that ran out.
func (s *Server) prune() {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, f := range s.flows {
		if now.Sub(f.created) > flowTTL {
			delete(s.flows, key)
		}
	}
	for key, code := range s.authCodes {
		if now.After(code.expires) {
			delete(s.authCodes, key)
		}
	}
	for key, session := range s.sessions {
		if now.After(session.expires) {
			delete(s.sessions, key)
		}
	}
}

func (s *Server) now() time.Time { return s.opts.Now().UTC() }

// Handler is the whole service.
func (s *Server) Handler() http.Handler { return s.handler }

// LogPath is the unified runtime log.
func (s *Server) LogPath() string { return s.logPath }

// PublicURL is the address the server tells clients to use.
func (s *Server) PublicURL() string { return strings.TrimRight(s.publicURL.String(), "/") }

func parsePublicURL(raw string) (*url.URL, error) {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Path != "" || u.RawQuery != "" {
		return nil, fmt.Errorf("public URL %q must be scheme://host[:port] with no path", raw)
	}
	switch u.Scheme {
	case "https":
	case "http":
		// The CLI sends a credential over plain http only to these names (asymptote.IsSecureURL).
		if host := u.Hostname(); host != "127.0.0.1" && host != "localhost" && host != "::1" {
			return nil, fmt.Errorf("public URL %q must use https: the Beacon CLI refuses plain http except on loopback", raw)
		}
	default:
		return nil, fmt.Errorf("public URL %q must use https (or http on loopback)", raw)
	}
	return u, nil
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	// Sign-in and enrollment: the CLI's PKCE flows (flows.go).
	mux.HandleFunc("/api/cli/auth/init", s.post(s.handleLoginInit))
	mux.HandleFunc("/api/cli/auth/exchange", s.post(s.handleLoginExchange))
	mux.HandleFunc("/api/cli/auth/revoke", s.post(s.handleLoginRevoke))
	mux.HandleFunc("/cli/auth", s.handleApproval(flowLogin))
	mux.HandleFunc("/api/cli/enroll/init", s.post(s.handleEnrollInit))
	mux.HandleFunc("/api/cli/enroll/exchange", s.post(s.handleEnrollExchange))
	mux.HandleFunc("/api/cli/enroll/account", s.post(s.handleEnrollAccount))
	mux.HandleFunc("/cli/enroll", s.handleApproval(flowEnroll))
	mux.HandleFunc("/api/cli/mcp/tokens", s.post(s.handleMCPTokenCreate))
	mux.HandleFunc("/api/cli/enforcement/download", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "this self-hosted Beacon server does not distribute the enterprise edition")
	})

	// Ingest: what each device's Vector forwarder sends (ingest.go).
	mux.HandleFunc("/v1/ingest/runtime", s.post(s.handleIngestRuntime))
	mux.HandleFunc("/v1/ingest/inventory", s.post(s.handleIngestInventory))
	mux.HandleFunc("/v1/ingest/backfill", s.post(s.handleIngestBackfill))
	mux.HandleFunc("/v1/ingest/health", s.handleIngestHealth)

	// Shared traces and feedback (traces.go).
	mux.HandleFunc("/v1/traces/", s.handleTraceAPI)
	mux.HandleFunc("/v1/feedback", s.post(s.handleFeedback))
	mux.HandleFunc("/t/", s.handleTraceView)

	// MCP and its OAuth authorization server (mcp.go, oauth.go).
	mux.HandleFunc("/mcp", s.handleMCP)
	mux.HandleFunc("/.well-known/oauth-protected-resource", s.handleResourceMetadata)
	mux.HandleFunc("/.well-known/oauth-protected-resource/mcp", s.handleResourceMetadata)
	mux.HandleFunc("/.well-known/oauth-authorization-server", s.handleAuthServerMetadata)
	mux.HandleFunc("/.well-known/oauth-authorization-server/mcp", s.handleAuthServerMetadata)
	mux.HandleFunc("/oauth/register", s.handleOAuthRegister)
	mux.HandleFunc("/oauth/authorize", s.handleOAuthAuthorize)
	mux.HandleFunc("/oauth/token", s.handleOAuthToken)

	// The browser side (ui.go): admin sign-in, the cloud-style pages, and the dashboard.
	s.uiRoutes(mux)
	return securityHeaders(mux)
}

// securityHeaders sets what every answer of this server's own carries. The dashboard sets its own
// stricter policy on its pages; these do not replace headers a handler already set.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// post admits only POST and bounds what a JSON handler reads.
func (s *Server) post(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		next(w, r)
	}
}

// bearer is the request's bearer credential, or "".
func bearer(r *http.Request) string {
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(header) < 7 || !strings.EqualFold(header[:7], "Bearer ") {
		return ""
	}
	return strings.TrimSpace(header[7:])
}

// cliCredential authorizes a request with a CLI sign-in (or, where allowAPIKey, an API key) that
// carries scope. It writes the refusal itself: 401 for no usable credential, 403 for a missing
// scope, which is how the CLI tells "sign in again" from "this sign-in cannot do that".
func (s *Server) cliCredential(w http.ResponseWriter, r *http.Request, scope string, allowAPIKey bool) (Credential, bool) {
	kinds := []string{kindCLI}
	if allowAPIKey {
		kinds = append(kinds, kindAPI)
	}
	cred, ok := s.store.credential(bearer(r), s.now(), kinds...)
	if !ok {
		writeError(w, http.StatusUnauthorized, "the credential is missing, expired or revoked")
		return Credential{}, false
	}
	if scope != "" && !cred.has(scope) {
		writeError(w, http.StatusForbidden, "the credential lacks the "+scope+" scope")
		return Credential{}, false
	}
	return cred, true
}

const maxJSONBody = 1 << 20

func readJSON(w http.ResponseWriter, r *http.Request, into any) bool {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxJSONBody))
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
		return false
	}
	if err := json.Unmarshal(body, into); err != nil {
		writeError(w, http.StatusBadRequest, "request body is not valid JSON")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

// writeError answers in the shape the CLI reads an explanation from (`detail`).
func writeError(w http.ResponseWriter, status int, detail string) {
	writeJSON(w, status, map[string]string{"detail": detail})
}

func equalSecret(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// ListenAndServe serves until ctx ends. With certFile and keyFile it terminates TLS itself;
// without them it serves plain HTTP, for loopback or behind a reverse proxy that terminates TLS.
// ready, when set, runs once the port is bound.
func (s *Server) ListenAndServe(ctx context.Context, addr, certFile, keyFile string, ready func(net.Addr)) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	server := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	if ready != nil {
		ready(ln.Addr())
	}
	done := make(chan error, 1)
	go func() {
		if certFile != "" || keyFile != "" {
			done <- server.ServeTLS(ln, certFile, keyFile)
			return
		}
		done <- server.Serve(ln)
	}()
	select {
	case err := <-done:
		s.Close()
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
		s.Close()
		return nil
	}
}
