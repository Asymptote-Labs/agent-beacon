package selfhost

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/learning"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/mcpconnect"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/version"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// The browser side. Sessions, token usage, inventory and detections are the local dashboard
// itself, served over the unified log. The pages here are the ones only a service has, laid out
// after Beacon Cloud's dashboard as its documentation describes it: Devices, MCP Access and API
// Keys under Identity; Findings, Shared Traces, Memory and Lenses under Observe. They use the
// dashboard's stylesheet and navigation controls.

const (
	sessionCookie = "beacon_server_session"
	sessionTTL    = 12 * time.Hour
	pageCSP       = "default-src 'none'; style-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; frame-ancestors 'none'"
)

type adminSession struct {
	csrf    string
	expires time.Time
	// adminHash is the admin secret's hash when the session signed in; a session outlives no reset.
	adminHash string
}

func (s *Server) adminSession(r *http.Request) (*adminSession, bool) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil || cookie.Value == "" {
		return nil, false
	}
	current, err := s.store.adminHash()
	if err != nil {
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	session := s.sessions[hashSecret(cookie.Value)]
	if session == nil || s.now().After(session.expires) || session.adminHash != current {
		return nil, false
	}
	return session, true
}

// requireAdmin returns the signed-in admin's session, or sends the browser to sign in first.
func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request) (*adminSession, bool) {
	if session, ok := s.adminSession(r); ok {
		return session, true
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		s.renderStatus(w, r, http.StatusUnauthorized, "Sign in first", "Your session ended. Sign in and try again.")
		return nil, false
	}
	http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
	return nil, false
}

// admin wraps a page only the signed-in admin sees. A POST must carry the session's form token.
func (s *Server) admin(next func(http.ResponseWriter, *http.Request, *adminSession)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session, ok := s.requireAdmin(w, r)
		if !ok {
			return
		}
		if r.Method == http.MethodPost {
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
			if err := r.ParseForm(); err != nil || !equalSecret(r.PostForm.Get("csrf"), session.csrf) {
				s.renderStatus(w, r, http.StatusForbidden, "Request refused", "This form expired. Go back, reload the page and try again.")
				return
			}
		}
		next(w, r, session)
	}
}

// localPath keeps a post-sign-in destination on this server: a path with no scheme or host. Any
// ASCII control character is refused outright, because browsers strip tabs and newlines from a
// Location before resolving it (`/\t/evil.com` becomes `//evil.com`), and http.Redirect writes a
// value url.Parse rejects without cleaning it.
func localPath(next string) string {
	for i := 0; i < len(next); i++ {
		if next[i] < 0x20 || next[i] == 0x7f {
			return "/"
		}
	}
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.Contains(next, `\`) {
		return "/"
	}
	if u, err := url.Parse(next); err != nil || u.Scheme != "" || u.Host != "" {
		return "/"
	}
	return next
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	next := localPath(r.FormValue("next"))
	if r.Method != http.MethodPost {
		if _, ok := s.adminSession(r); ok {
			http.Redirect(w, r, next, http.StatusSeeOther)
			return
		}
		s.render(w, r, http.StatusOK, "login", page{Title: "Sign in", Data: map[string]string{"Next": next}})
		return
	}
	now := s.now()
	client := clientAddr(r)
	// The secret is checked first: it is 256 random bits, so guessing it is hopeless, and a lock
	// that refused the right secret would let anyone keep the admin out. Failures are counted per
	// client address, so one client's wrong guesses only ever slow that client.
	adminHash, ok := s.store.checkAdmin(r.PostFormValue("secret"))
	if !ok {
		if s.loginFailed(client, now) {
			s.render(w, r, http.StatusTooManyRequests, "login", page{Title: "Sign in", Error: "Too many attempts. Wait a little and try again.", Data: map[string]string{"Next": next}})
			return
		}
		s.render(w, r, http.StatusUnauthorized, "login", page{Title: "Sign in", Error: "That is not the admin secret.", Data: map[string]string{"Next": next}})
		return
	}
	value := randomString(32)
	s.mu.Lock()
	delete(s.loginFailures, client)
	s.sessions[hashSecret(value)] = &adminSession{csrf: randomString(24), expires: now.Add(sessionTTL), adminHash: adminHash}
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.publicURL.Scheme == "https",
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(sessionTTL / time.Second),
	})
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// maxLoginClients bounds how many client addresses the login lock remembers.
const maxLoginClients = 4096

// loginLock is one client address's failed sign-ins.
type loginLock struct {
	failures int
	until    time.Time
}

// loginFailed records a wrong secret from client and reports whether that client is now (or was
// already) locked out: after five failures it waits 30 seconds, doubling up to 16 minutes.
func (s *Server) loginFailed(client string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loginFailures == nil {
		s.loginFailures = map[string]*loginLock{}
	}
	lock := s.loginFailures[client]
	if lock == nil {
		if len(s.loginFailures) >= maxLoginClients {
			for addr, l := range s.loginFailures {
				// A client not locked right now is forgotten first; one still locked is kept.
				if !now.Before(l.until) {
					delete(s.loginFailures, addr)
				}
			}
		}
		if len(s.loginFailures) >= maxLoginClients {
			return true
		}
		lock = &loginLock{}
		s.loginFailures[client] = lock
	}
	locked := now.Before(lock.until)
	lock.failures++
	if lock.failures >= 5 && !locked {
		lock.until = now.Add(30 * time.Second << min(lock.failures-5, 5))
	}
	return locked
}

// clientAddr is the host of the connection's remote address, the key the login lock counts by.
func clientAddr(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	if r.Method == http.MethodPost {
		if cookie, err := r.Cookie(sessionCookie); err == nil {
			s.mu.Lock()
			delete(s.sessions, hashSecret(cookie.Value))
			s.mu.Unlock()
		}
		http.SetCookie(w, &http.Cookie{Name: sessionCookie, Path: "/", MaxAge: -1})
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) uiRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/login", s.handleLogin)
	mux.HandleFunc("/logout", s.admin(s.handleLogout))
	mux.HandleFunc("/_server/server.css", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write([]byte(serverCSS + sharedCSS))
	})
	// The dashboard's stylesheet, fonts and marks hold no data, and the sign-in page and a shared
	// trace opened by link need them before anyone has signed in.
	for _, asset := range []string{"/styles.css", "/dashboard.css", "/favicon.svg", "/logo.svg", "/fonts/"} {
		mux.Handle(asset, s.dashboard)
	}
	redirect := func(to string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, to, http.StatusSeeOther) }
	}
	mux.HandleFunc("/dashboard", redirect("/"))
	mux.HandleFunc("/dashboard/sessions", redirect("/"))
	mux.HandleFunc("/dashboard/devices", s.admin(s.pageDevices))
	mux.HandleFunc("/dashboard/mcp", s.admin(s.pageMCP))
	mux.HandleFunc("/dashboard/api-keys", s.admin(s.pageAPIKeys))
	mux.HandleFunc("/dashboard/shared", s.admin(s.pageShared))
	mux.HandleFunc("/dashboard/findings", s.admin(s.pageFindings))
	mux.HandleFunc("/dashboard/memory", s.admin(s.pageMemory))
	mux.HandleFunc("/dashboard/lenses", s.admin(s.pageLenses))
	mux.HandleFunc("/", s.admin(s.serveDashboard))
}

// serveDashboard is the local dashboard over the unified log. Its pages get the server's sidebar
// (nav.go); everything else it serves passes through untouched.
func (s *Server) serveDashboard(w http.ResponseWriter, r *http.Request, session *adminSession) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		// The dashboard is read-only, and the server's own forms have routes of their own.
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	switch r.URL.Path {
	case "/memory.html":
		q := r.URL.Query()
		q.Set("view", "history")
		http.Redirect(w, r, "/dashboard/memory?"+q.Encode(), http.StatusSeeOther)
		return
	case "/api/status":
		// The local dashboard's status describes the machine it runs on: its harnesses, collector
		// and service. Here that is the server, not any connected device, so the pages get only
		// the log path, version and public agent display names.
		writeJSON(w, http.StatusOK, map[string]any{"version": version.GetVersion(), "log_path": s.logPath, "harness_names": dashboard.HarnessDisplayNames()})
		return
	case "/api/inventory", "/inventory.html", "/inventory-hooks.html":
		// The Agent Inventory scans the account the dashboard runs as, which here is the server's,
		// so it would show the server host's agents as if they were the fleet's.
		http.NotFound(w, r)
		return
	}
	if r.URL.Path != "/" && !strings.HasSuffix(r.URL.Path, ".html") {
		s.dashboard.ServeHTTP(w, r)
		return
	}
	rec := newCapture()
	s.dashboard.ServeHTTP(rec, r)
	body := rec.body.Bytes()
	if strings.HasPrefix(rec.header.Get("Content-Type"), "text/html") {
		body = withServerNav(body, r.URL.Path, session.csrf)
		body = bytes.Replace(body, []byte(`<p class="eyebrow">Local-only</p>`), []byte(`<p class="eyebrow">Self-hosted</p>`), 1)
	}
	for key, values := range rec.header {
		if key != "Content-Length" {
			w.Header()[key] = values
		}
	}
	w.WriteHeader(rec.status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

// --- rendering

type page struct {
	ScriptNonce  string
	Title        string
	Page         string
	ManageShares bool
	Admin        bool
	CSRF         string
	URL          string
	Notice       string
	Error        string
	Data         any
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name string, p page) {
	if session, ok := s.adminSession(r); ok {
		p.Admin, p.CSRF = true, session.csrf
	}
	p.URL = s.PublicURL()
	csp := pageCSP
	if p.Admin && p.Page != "" {
		p.ScriptNonce = randomString(18)
		csp += "; script-src 'nonce-" + p.ScriptNonce + "'"
	}
	var buf bytes.Buffer
	if err := pages.ExecuteTemplate(&buf, name, p); err != nil {
		http.Error(w, "the page could not be rendered", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", csp)
	w.Header().Set("X-Frame-Options", "DENY")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func (s *Server) renderStatus(w http.ResponseWriter, r *http.Request, status int, title, detail string) {
	s.render(w, r, status, "status", page{Title: title, Data: detail})
}

func since(now, when time.Time) string {
	if when.IsZero() {
		return "never"
	}
	d := now.Sub(when)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d/time.Minute))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h ago", int(d/time.Hour))
	}
	return when.Format("2006-01-02")
}

var pages = template.Must(template.New("pages").Funcs(template.FuncMap{
	"ago": func(when time.Time) string { return since(time.Now().UTC(), when) },
	"agoPtr": func(when *time.Time) string {
		if when == nil {
			return "never"
		}
		return when.Format("2006-01-02")
	},
	"date": func(when time.Time) string {
		if when.IsZero() {
			return ""
		}
		return when.UTC().Format("2006-01-02 15:04") + " UTC"
	},
	"day": func(value string) string {
		if len(value) >= 16 {
			return strings.Replace(value[:16], "T", " ", 1)
		}
		return value
	},
	"has": func(scopes []string, scope string) bool {
		for _, s := range scopes {
			if s == scope {
				return true
			}
		}
		return false
	},
	"settingsIcon": settingsIcon,
	"eventCount":   eventCount,
	"navbar":       func(active, csrf string) template.HTML { return template.HTML(navHTML(active, csrf)) },
	"join":         strings.Join,
	"kindLabel":    func(kind string) string { return strings.ReplaceAll(kind, "_", " ") },
}).Parse(pageTemplates + settingsTemplates + sharedTemplates))

// --- approval of a CLI sign-in or a device

var scopeMeaning = map[string]string{
	scopeProfileRead:    "Read this account's name and email",
	scopeDeviceEnroll:   "Connect this machine, so it forwards its sessions here",
	scopeMCPTokenCreate: "Create personal MCP tokens",
	scopeTracesWrite:    "Publish shared traces",
	scopeFeedbackWrite:  "Send feedback reports",
}

func (s *Server) handleApproval(kind string) http.HandlerFunc {
	return s.admin(func(w http.ResponseWriter, r *http.Request, _ *adminSession) {
		state := r.FormValue("state")
		port, _ := strconv.Atoi(r.FormValue("port"))
		if r.Method == http.MethodPost {
			if r.PostForm.Get("action") != "approve" {
				if registered, ok := s.cancelFlow(kind, state); ok {
					http.Redirect(w, r, callbackURL(registered, state, "", "access_denied"), http.StatusSeeOther)
					return
				}
				s.renderStatus(w, r, http.StatusOK, "Cancelled", "Nothing was approved. You can close this tab.")
				return
			}
			code, registered, err := s.approveFlow(kind, state)
			if err != nil {
				s.renderStatus(w, r, http.StatusBadRequest, "Request expired", "Run the command again in your terminal.")
				return
			}
			http.Redirect(w, r, callbackURL(registered, state, code, ""), http.StatusSeeOther)
			return
		}
		f, err := s.pendingFlow(kind, state, port)
		if err != nil {
			s.renderStatus(w, r, http.StatusBadRequest, "Request not found", err.Error())
			return
		}
		var meanings []string
		for _, scope := range f.scopes {
			meanings = append(meanings, scopeMeaning[scope])
		}
		title := "Sign in to the Beacon CLI"
		if kind == flowEnroll {
			title = "Connect this device"
		}
		email, _ := s.store.identity()
		s.render(w, r, http.StatusOK, "approve", page{Title: title, Data: map[string]any{
			"Enroll": kind == flowEnroll, "Action": r.URL.Path, "State": state, "Port": f.port,
			"Client": f.client, "Scopes": meanings, "Device": f.device, "Email": email,
		}})
	})
}

func (s *Server) renderOAuthApproval(w http.ResponseWriter, r *http.Request, _ *adminSession, req authorizeRequest, values url.Values) {
	keep := map[string]string{}
	for _, key := range []string{"response_type", "client_id", "redirect_uri", "state", "code_challenge", "code_challenge_method", "scope", "resource"} {
		keep[key] = values.Get(key)
	}
	name := firstNonEmpty(req.client.Name, "An MCP client")
	target := req.redirectURI
	if u, err := url.Parse(req.redirectURI); err == nil {
		target = u.Scheme + "://" + u.Host
	}
	s.render(w, r, http.StatusOK, "oauth", page{Title: "Connect to Beacon MCP", Data: map[string]any{
		"Client": name, "Redirect": target, "OfferWrite": req.offerWrite, "Keep": keep,
	}})
}

// --- Devices

func (s *Server) pageDevices(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	p := page{Title: "Devices", Page: "devices"}
	if r.Method == http.MethodPost {
		id := r.PostForm.Get("device")
		switch r.PostForm.Get("action") {
		case "allow":
			if err := s.store.allowReenrollment(id); err != nil {
				p.Error = err.Error()
			} else {
				p.Notice = "Re-enrollment allowed. Run beacon endpoint connect on the machine to get a new key."
			}
		case "", "revoke": // Earlier versions submitted the device ID alone.
			if err := s.store.revokeDevice(id, s.now()); err != nil {
				p.Error = "That device could not be revoked."
			} else {
				p.Notice = "Device revoked. Its key no longer works. Session history is preserved."
			}
		default:
			p.Error = "Unknown device action."
		}
	}
	devices := s.store.devices()
	enrolled := 0
	for _, d := range devices {
		if d.RevokedAt == nil && d.KeyPrefix != "" {
			enrolled++
		}
	}
	host := s.publicURL.Hostname()
	p.Data = map[string]any{"Devices": devices, "Enrolled": enrolled, "Loopback": host == "localhost" || net.ParseIP(host).IsLoopback()}
	s.render(w, r, http.StatusOK, "devices", p)
}

// --- MCP Access

type connectedApp struct {
	ID       string
	Name     string
	Write    bool
	Created  time.Time
	LastUsed time.Time
}

func (s *Server) connectedApps() []connectedApp {
	now := s.now()
	apps := map[string]*connectedApp{}
	for _, cred := range s.store.credentials(now, kindRefresh, kindOAuth) {
		app := apps[cred.Grant]
		if app == nil {
			app = &connectedApp{Name: cred.Name, Created: cred.CreatedAt}
			apps[cred.Grant] = app
		}
		if cred.Kind == kindRefresh {
			app.ID = cred.ID
		}
		app.Write = app.Write || cred.has(scopeMCPWrite)
		if cred.CreatedAt.Before(app.Created) {
			app.Created = cred.CreatedAt
		}
		if cred.LastUsedAt.After(app.LastUsed) {
			app.LastUsed = cred.LastUsedAt
		}
	}
	var out []connectedApp
	for _, app := range apps {
		if app.ID != "" {
			out = append(out, *app)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out
}

// agentRow is one agent on the MCP Access page. Harness is empty when `beacon mcp connect` does
// not know the agent, and Automatic is false when it only prints the steps for it.
type agentRow struct {
	Name      string
	Harness   string
	Automatic bool
}

func (s *Server) pageMCP(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	p := page{Title: "MCP Access", Page: "mcp"}
	newToken := ""
	if r.Method == http.MethodPost {
		form := r.PostForm
		switch form.Get("action") {
		case "create":
			scopes := []string{scopeMCPRead}
			if form.Get("access") == "write" {
				scopes = append(scopes, scopeMCPWrite)
			}
			days, err := strconv.Atoi(form.Get("expires"))
			if err != nil {
				p.Error = "Enter an expiry from 0 to 366 days."
				break
			}
			token, _, err := s.mintMCPToken(form.Get("name"), days, scopes)
			if err != nil {
				p.Error = strings.ToUpper(err.Error()[:1]) + err.Error()[1:] + "."
			} else {
				newToken = token
			}
		case "revoke", "disconnect":
			if err := s.store.revokeCredential(form.Get("id"), s.now()); err != nil {
				p.Error = "That entry does not exist any more."
			} else if form.Get("action") == "disconnect" {
				p.Notice = "App disconnected."
			} else {
				p.Notice = "Token revoked."
			}
		}
	}
	// Opening the access list should not scan every session. Only the optional
	// per-agent instructions need the set of observed harnesses.
	setup := r.URL.Query().Get("setup") == "agents"
	var harnesses []agentRow
	if setup {
		all, err := s.summaries(sessionFilter{}, "")
		if err != nil {
			p.Error = "Recorded agents could not be loaded. You can still connect manually."
		}
		seen := map[string]bool{}
		for _, summary := range all {
			name := summary.Harness.Name
			if name == "" {
				continue
			}
			row := agentRow{Name: firstNonEmpty(asymptoteobserve.HarnessDisplayName(name), name)}
			if target, ok := mcpconnect.Lookup(name); ok {
				row.Name, row.Harness, row.Automatic = target.DisplayName, target.Name, target.Automatic
			}
			if !seen[row.Name] {
				harnesses = append(harnesses, row)
				seen[row.Name] = true
			}
		}
		sort.Slice(harnesses, func(i, j int) bool { return harnesses[i].Name < harnesses[j].Name })
	}
	p.Data = map[string]any{
		"MCPURL": s.mcpURL(), "NewToken": newToken, "Setup": setup, "Harnesses": harnesses,
		"Groups": []accessGroup{s.appGroup(), s.credentialGroup(kindMCP)},
	}
	s.render(w, r, http.StatusOK, "mcp", p)
}

// --- API Keys

func (s *Server) pageAPIKeys(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	p := page{Title: "API Keys", Page: "api-keys"}
	newKey := ""
	if r.Method == http.MethodPost {
		form := r.PostForm
		switch form.Get("action") {
		case "create":
			name := strings.TrimSpace(form.Get("name"))
			days, err := strconv.Atoi(form.Get("expires"))
			switch {
			case name == "":
				p.Error = "An API key needs a name."
			case err != nil || days < 0 || days > 366:
				p.Error = "Expiry must be between 0 (never) and 366 days."
			default:
				key, _, err := s.store.mint(kindAPI, prefixAPI, name, []string{scopeTracesWrite}, time.Duration(days)*24*time.Hour, "", "", s.now())
				if err != nil {
					p.Error = "The key could not be stored."
				} else {
					newKey = key
				}
			}
		case "revoke":
			if err := s.store.revokeCredential(form.Get("id"), s.now()); err != nil {
				p.Error = "That key does not exist any more."
			} else {
				p.Notice = "Key revoked."
			}
		}
	}
	p.Data = map[string]any{"NewKey": newKey, "Groups": []accessGroup{s.credentialGroup(kindAPI), s.credentialGroup(kindCLI)}}
	s.render(w, r, http.StatusOK, "apikeys", p)
}

// --- Shared Traces

type sharedRow struct {
	SharedTrace
	Link string
}

func (s *Server) pageShared(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	p := page{Title: "Shared Traces", Page: "shared", ManageShares: true}
	if r.Method == http.MethodPost {
		form := r.PostForm
		trace, ok := s.store.trace(form.Get("external_id"))
		switch {
		case !ok:
			p.Error = "That trace does not exist any more."
		case form.Get("action") == "unshare":
			if err := s.unshare(trace); err != nil {
				p.Error = "The trace could not be removed."
			} else {
				p.Notice = "Trace unshared. Its link no longer opens; the session itself is kept."
			}
		case form.Get("action") == "update" && asymptoteobserve.ValidShareVisibility(form.Get("visibility")):
			visibility := form.Get("visibility")
			if _, _, err := s.store.upsertTrace(trace.ExternalID, s.now(), func(trace *SharedTrace, _ bool) { trace.Visibility = visibility }); err != nil {
				p.Error = "The trace could not be changed."
			} else {
				p.Notice = "Visibility changed."
			}
		default:
			p.Error = "Choose a valid visibility setting."
		}
	}
	query := r.URL.Query()
	search := strings.TrimSpace(query.Get("q"))
	terms := strings.Fields(strings.ToLower(search))
	visibility := query.Get("visibility")
	if !asymptoteobserve.ValidShareVisibility(visibility) {
		visibility = ""
	}
	traces := s.store.traces()
	var rows []sharedRow
	for _, trace := range traces {
		if visibility != "" && trace.Visibility != visibility {
			continue
		}
		link := s.traceURL(trace)
		name := firstNonEmpty(asymptoteobserve.HarnessDisplayName(trace.Harness), trace.Harness)
		if !reviewMatches(terms, trace.Title, trace.ExternalID, trace.Harness, name, link) {
			continue
		}
		trace.Harness = name
		rows = append(rows, sharedRow{SharedTrace: trace, Link: link})
	}
	filters := url.Values{"q": {search}, "visibility": {visibility}}
	shown, pager := paginate(rows, "/dashboard/shared", filters, query.Get("page"))
	p.Data = map[string]any{"Rows": shown, "Total": len(traces), "Search": search, "Visibility": visibility, "Pager": pager}
	s.render(w, r, http.StatusOK, "shared", p)
}

// --- Memory

func (s *Server) pageMemory(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	p := page{Title: "Memory", Page: "memory"}
	if trace := r.URL.Query().Get("evidence"); r.Method == http.MethodGet && trace != "" {
		summary, err := s.resolveTrace(trace)
		if err == nil && summary.Session != nil && summary.Session.ID != "" {
			http.Redirect(w, r, "/session.html?id="+url.QueryEscape(summary.Session.ID), http.StatusSeeOther)
			return
		}
		p.Error = "This evidence has no session in the retained history."
	}
	if r.Method == http.MethodPost {
		form := r.PostForm
		var err error
		switch form.Get("action") {
		case "generate":
			p.Notice, err = s.generateCandidates(r.Context())
		case "approve":
			if form.Has("body") && strings.TrimSpace(form.Get("body")) == "" {
				p.Error = "Enter the lesson you want to approve."
				break
			}
			_, _, err = learning.ApproveCandidateWithEdits(s.memory, form.Get("id"), form.Get("reason"), learning.ApprovalEdits{
				Body: form.Get("body"),
			})
			p.Notice = "Lesson approved. Connected agents can now use it."
		case "reject":
			_, err = learning.RejectCandidate(s.memory, form.Get("id"), form.Get("reason"))
			p.Notice = "Candidate rejected."
		case "retire":
			_, err = learning.RetireMemory(s.memory, form.Get("id"), form.Get("reason"))
			p.Notice = "Memory retired."
		}
		if err != nil {
			p.Notice, p.Error = "", "That could not be done: "+err.Error()
		}
	}
	data, err := s.memoryReviewPage(r.URL.Query())
	if err != nil {
		s.renderStatus(w, r, http.StatusInternalServerError, "Memory", "The memory store could not be read.")
		return
	}
	p.Data = data
	s.render(w, r, http.StatusOK, "memory", p)
}

// --- Lenses

func (s *Server) pageLenses(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	p := page{Title: "Lenses", Page: "lenses"}
	var listing dashboard.LensListResponse
	raw, err := s.dashboardJSON("/api/lenses")
	if err != nil || json.Unmarshal(raw, &listing) != nil {
		p.Error = "Lenses could not be loaded. Refresh to try again."
	}
	p.Data = listing.Lenses
	s.render(w, r, http.StatusOK, "lenses", p)
}

// --- a shared trace

// Fold only consecutive tool steps. Interleaved replies, prompts and approvals
// remain in the same order as the shared JSON.
type messageGroup struct {
	Actions                bool
	Calls, Results, Failed int
	Messages               []messageView
}

type messageView struct {
	Role  string
	Time  string
	Model string
	Text  string
	Parts []partView
}

type partView struct {
	Label string
	Body  string
}

const (
	maxShownMessages = 2000
	maxShownPart     = 20000
)

func (s *Server) renderTrace(w http.ResponseWriter, r *http.Request, trace SharedTrace, bundle asymptoteobserve.TraceBundleV1, admin bool) {
	messages := asymptoteobserve.TraceMessages(bundle)
	cut := len(messages) > maxShownMessages
	if cut {
		messages = messages[:maxShownMessages]
	}
	var groups []messageGroup
	for _, message := range messages {
		action := message.Kind == asymptoteobserve.TraceMessageKindToolCall || message.Kind == asymptoteobserve.TraceMessageKindToolResult
		if len(groups) == 0 || groups[len(groups)-1].Actions != action {
			groups = append(groups, messageGroup{Actions: action})
		}
		group := &groups[len(groups)-1]
		view := messageView{Role: message.Role, Time: message.Timestamp, Model: message.Model, Text: message.Text}
		for _, part := range message.Parts {
			label := strings.ReplaceAll(part.Type, "_", " ")
			switch content := part.Content.(type) {
			case asymptoteobserve.TraceTextContentV1:
				if part.Type == asymptoteobserve.TracePartThinking {
					view.Text = ""
					view.Parts = append(view.Parts, partView{Label: "Reasoning", Body: asymptoteobserve.TruncateUTF8(content.Text, maxShownPart)})
				} else if view.Text == "" {
					view.Text = content.Text
				}
				continue
			case *asymptoteobserve.TraceToolCallContentV1:
				group.Calls++
				label = firstNonEmpty(content.ToolName, "Tool call")
				if target := firstNonEmpty(content.Command, content.FilePath, content.Input); target != "" {
					label += " · " + asymptoteobserve.TruncateUTF8(target, 110)
				}
			case *asymptoteobserve.TraceToolResultContentV1:
				group.Results++
				label = firstNonEmpty(content.ToolName, "Tool") + " result"
				if content.Status == asymptoteobserve.TraceToolStatusError {
					group.Failed++
					label += " · Failed"
				}
			}
			if encoded, err := json.MarshalIndent(part.Content, "", "  "); err == nil {
				view.Parts = append(view.Parts, partView{Label: label, Body: asymptoteobserve.TruncateUTF8(string(encoded), maxShownPart)})
			}
		}
		group.Messages = append(group.Messages, view)
	}
	title := firstNonEmpty(trace.Title, bundle.Summary.Title, "Shared trace")
	harness := firstNonEmpty(bundle.Summary.Harness.Name, trace.Harness)
	model := ""
	if bundle.Summary.Model != nil {
		model = bundle.Summary.Model.Primary
	}
	s.render(w, r, http.StatusOK, "trace", page{Title: title, Page: "shared", Data: map[string]any{
		"Trace": trace, "Harness": firstNonEmpty(asymptoteobserve.HarnessDisplayName(harness), harness), "Model": model,
		"Project": repositoryName(bundle.Summary), "Events": len(bundle.Events), "Groups": groups, "Cut": cut, "Shown": len(messages),
		"Started": bundle.Summary.StartedAt, "JSON": "/t/" + trace.ID + ".json", "Owner": admin,
	}})
}
