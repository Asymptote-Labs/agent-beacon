// Command beacon-netd is Beacon's local network proxy. It decrypts the listed hosts, reads the chats
// of the apps it has an adapter for (Claude on claude.ai, ChatGPT on chatgpt.com, Granola's
// questions about a meeting on stream.api.granola.ai, Perplexity on www.perplexity.ai, Gemini on
// gemini.google.com and its WebChannel host, Grok on grok.com), and writes Beacon events.
//
// Installed, it runs as a root launchd daemon from the settings file `beacon endpoint proxy`
// writes (`beacon-netd --config <path>`), takes its listening socket from launchd, and appends to
// the runtime log; on Windows it runs as a service, which stops it as SIGTERM does elsewhere.
// `beacon-netd init --config <path>` creates the CA for those settings and prints
// where it is, so the CLI can trust it. Without --config it is the development build: flags set
// everything and events go to a file or stdout.
package main

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/asymptote-labs/agent-beacon/netproxy/adapter/chatgpt"
	"github.com/asymptote-labs/agent-beacon/netproxy/adapter/claude"
	"github.com/asymptote-labs/agent-beacon/netproxy/adapter/gemini"
	"github.com/asymptote-labs/agent-beacon/netproxy/adapter/granola"
	"github.com/asymptote-labs/agent-beacon/netproxy/adapter/grok"
	"github.com/asymptote-labs/agent-beacon/netproxy/adapter/perplexity"
	"github.com/asymptote-labs/agent-beacon/netproxy/attribution"
	"github.com/asymptote-labs/agent-beacon/netproxy/ca"
	"github.com/asymptote-labs/agent-beacon/netproxy/emit"
	"github.com/asymptote-labs/agent-beacon/netproxy/launchd"
	"github.com/asymptote-labs/agent-beacon/netproxy/proxy"
	obs "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/accountname"
)

const (
	// defaultHosts are the hosts an adapter reads. Decrypting a host nothing reads would only add
	// risk.
	defaultHosts = "claude.ai,chatgpt.com"
	// caValidity is how long a CA is valid for. A CA cannot be used within a day of expiring.
	caValidity = 2 * 365 * 24 * time.Hour
	// caName and devCAName are the CA's names among the system's trusted certificates, for the
	// installed daemon and the development build.
	caName    = "Beacon Local CA"
	devCAName = "Beacon Local CA (development)"
)

func main() {
	// Run by the Windows service control manager, the daemon stops when the service is stopped,
	// as it stops on SIGTERM elsewhere.
	if service, err := runService(func(ctx context.Context) error {
		return run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	}); service {
		if err != nil {
			fmt.Fprintln(os.Stderr, "beacon-netd:", err)
			os.Exit(1)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "beacon-netd:", err)
		os.Exit(1)
	}
}

// run runs a command until it ends or ctx is done.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) > 0 && args[0] == "init" {
		return runInit(args[1:], stdout, stderr)
	}
	return serve(ctx, args, stdout, stderr)
}

// CAInfo is what `beacon-netd init` prints: where the CA's certificate is and how to name it.
type CAInfo struct {
	Cert     string    `json:"cert"`
	SHA1     string    `json:"sha1"`
	SHA256   string    `json:"sha256"`
	NotAfter time.Time `json:"not_after"`
}

// runInit creates the CA a settings file names, or loads it, and prints its CAInfo as JSON.
func runInit(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("beacon-netd init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "settings file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *configPath == "" {
		return errors.New("init needs --config")
	}
	cfg, err := loadConfig(*configPath)
	if err != nil {
		return err
	}
	hosts, err := proxy.ParseHosts(cfg.Hosts)
	if err != nil {
		return err
	}
	authority, err := ca.LoadOrCreate(cfg.CADir, caName, caValidity, hosts.Domains())
	if err != nil {
		return err
	}
	cert := authority.Certificate()
	s1, s256 := sha1.Sum(cert.Raw), sha256.Sum256(cert.Raw)
	return json.NewEncoder(stdout).Encode(CAInfo{
		Cert:     filepath.Join(cfg.CADir, ca.CertFile),
		SHA1:     strings.ToUpper(hex.EncodeToString(s1[:])),
		SHA256:   strings.ToUpper(hex.EncodeToString(s256[:])),
		NotAfter: cert.NotAfter.UTC(),
	})
}

func serve(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("beacon-netd", flag.ContinueOnError)
	fs.SetOutput(stderr)
	home, _ := os.UserHomeDir()
	configPath := fs.String("config", "", "settings file of the installed daemon; the flags below are for development")
	listen := fs.String("listen", "127.0.0.1:8899", "loopback address to listen on")
	caDir := fs.String("ca-dir", filepath.Join(home, ".beacon", "netd-dev"), "directory holding the proxy's CA (created when missing)")
	hostList := fs.String("hosts", defaultHosts, "comma-separated hosts to decrypt; a leading dot also matches every host under it")
	eventsPath := fs.String("events", "-", `file the Beacon events are appended to, or "-" for stdout`)
	trace := fs.Bool("trace", false, "also print one metadata line per request, WebSocket message and bypass to stderr")
	verbose := fs.Bool("v", false, "log diagnostics")
	if err := fs.Parse(args); err != nil {
		return err
	}
	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level}))

	name := devCAName
	var cfg Config
	out := stdout
	var excerpts *obs.Excerpter
	if *configPath != "" {
		var err error
		if cfg, err = loadConfig(*configPath); err != nil {
			return err
		}
		name = caName
		out = emit.RuntimeLog{Path: cfg.LogPath, RotateBytes: cfg.RotateBytes}
		if !obs.RuntimeLogAccessRestricted(cfg.LogPath) && !obs.RuntimeLogIsPrivate(cfg.LogPath) {
			log.Warn("runtime log is in shared-access mode; switch to restricted log access so unprivileged accounts cannot hold the log lock",
				"log_path", cfg.LogPath)
		}
		// An empty plan path is the built-in rules' plan, as it is for the collector.
		excerpts = obs.ExcerptsFor(cfg.ExcerptPlan, obs.BackgroundExcerptBudget)
	} else {
		cfg = Config{Hosts: strings.Split(*hostList, ","), CADir: *caDir, Listen: *listen}
		if *eventsPath != "-" {
			f, err := os.OpenFile(*eventsPath, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
			if err != nil {
				return err
			}
			defer f.Close()
			out = f
		}
	}

	hosts, err := proxy.ParseHosts(cfg.Hosts)
	if err != nil {
		return err
	}
	if len(hosts.Entries()) == 0 {
		return errors.New("no host to decrypt")
	}
	authority, err := ca.LoadOrCreate(cfg.CADir, name, caValidity, hosts.Domains())
	if errors.Is(err, ca.ErrUnfit) && *configPath == "" {
		// The development CA from an earlier run no longer fits the hosts (a newer build decrypts
		// more): set it aside and make one that does. The installed daemon never does this, since
		// the CLI decides which CA is trusted.
		aside := cfg.CADir + ".replaced-" + strconv.FormatInt(time.Now().Unix(), 10)
		if rerr := os.Rename(cfg.CADir, aside); rerr != nil {
			return err
		}
		log.Warn("replaced the development CA, which no longer fits the hosts; remove the old one from your trusted certificates", "old", aside, "reason", err)
		authority, err = ca.LoadOrCreate(cfg.CADir, name, caValidity, hosts.Domains())
	}
	if err != nil {
		return err
	}

	names := accountname.NewCache()
	events := emit.New(emit.Config{Out: out, Names: names.Lookup, Logger: log, Excerpts: excerpts})
	t := &tap{
		claude:     claude.New(claude.Config{Sink: events, Logger: log}),
		chatgpt:    chatgpt.New(chatgpt.Config{Sink: events, Logger: log}),
		granola:    granola.New(granola.Config{Sink: events, Logger: log}),
		perplexity: perplexity.New(perplexity.Config{Sink: events, Logger: log}),
		gemini:     gemini.New(gemini.Config{Sink: events, Logger: log}),
		grok:       grok.New(grok.Config{Sink: events, Logger: log}),
		events:     events,
	}
	if *trace {
		t.trace = newPrinter(stderr)
	}

	p, err := proxy.New(proxy.Config{
		Hosts: hosts, CA: authority, Tap: t, Identify: attribution.Identify, Logger: log,
		// Linux identifies the socket owner but not the program. A persistent bypass
		// would also cover unrelated browsers belonging to the same person.
		DisableBypass: cfg.SystemdSocket,
	})
	if err != nil {
		return err
	}
	l, err := listener(ctx, cfg)
	if err != nil {
		return err
	}
	log.Info("listening", "addr", l.Addr().String(), "hosts", hosts.Entries(),
		"pac", "http://"+l.Addr().String()+"/proxy.pac", "ca", filepath.Join(cfg.CADir, ca.CertFile))

	served := make(chan struct{})
	defer close(served)
	go func() {
		select {
		case <-ctx.Done():
			p.Close()
		case <-served:
		}
	}()
	err = p.Serve(l)
	if cerr := events.Close(); cerr != nil {
		log.Warn("event writer closed with unwritten events", "err", cerr)
	}
	if n := events.Dropped(); n > 0 {
		log.Warn("events dropped because they could not be queued or flushed", "count", n)
	}
	if n := events.Failed(); n > 0 {
		log.Warn("events failed to write to the runtime log", "count", n)
	}
	if err != nil && !errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil
}

// listener is the socket launchd holds for the job, when the settings name one, or the configured
// address otherwise, bound so that no other program can bind it too (see listen). A named
// socket that cannot be had is an error, never a reason to bind the port itself: launchd holds that
// port, and the daemon must not run without it.
func listener(ctx context.Context, cfg Config) (net.Listener, error) {
	if cfg.SystemdSocket {
		return systemdListener()
	}
	if cfg.LaunchdSocket == "" {
		return listen(ctx, cfg.Listen)
	}
	ls, err := launchd.Listeners(cfg.LaunchdSocket)
	if err != nil {
		return nil, fmt.Errorf("taking over launchd socket %q: %w", cfg.LaunchdSocket, err)
	}
	if len(ls) != 1 {
		for _, l := range ls {
			l.Close()
		}
		return nil, fmt.Errorf("launchd socket %q holds %d listeners, want one", cfg.LaunchdSocket, len(ls))
	}
	return ls[0], nil
}

// tap hands each exchange to the adapter for its host, and to the trace printer when there is one.
type tap struct {
	claude     *claude.Adapter
	chatgpt    *chatgpt.Adapter
	granola    *granola.Adapter
	perplexity *perplexity.Adapter
	gemini     *gemini.Adapter
	grok       *grok.Adapter
	events     *emit.Writer
	trace      *printer
}

func (t *tap) Open(x *proxy.Exchange) proxy.Flow {
	var f proxy.Flow
	switch {
	case x.Host == "claude.ai":
		f = t.claude.Open(x)
	case x.Host == "chatgpt.com":
		f = t.chatgpt.Open(x)
	case x.Host == granola.Host:
		f = t.granola.Open(x)
	case x.Host == perplexity.Host:
		f = t.perplexity.Open(x)
	case x.Host == gemini.Host || x.Host == gemini.ChannelHost:
		f = t.gemini.Open(x)
	case grok.MatchHost(x.Host):
		f = t.grok.Open(x)
	}
	if t.trace == nil {
		return f
	}
	tf := t.trace.Open(x)
	if f == nil {
		return tf
	}
	if gate, ok := f.(proxy.Gate); ok {
		return gatePair{pair{gate, tf}, gate}
	}
	return pair{f, tf}
}

func (t *tap) Bypassed(b proxy.Bypass) {
	switch {
	case b.Host == "claude.ai":
		t.events.Bypassed(claude.Source(b.Host, b.Peer), proxy.DefaultBypassFor)
	case b.Host == "chatgpt.com":
		t.events.Bypassed(chatgpt.Source(b.Host, b.Peer), proxy.DefaultBypassFor)
	case b.Host == granola.Host:
		t.events.Bypassed(granola.Source(b.Host, b.Peer), proxy.DefaultBypassFor)
	case b.Host == perplexity.Host:
		t.events.Bypassed(perplexity.Source(b.Host, b.Peer), proxy.DefaultBypassFor)
	case b.Host == gemini.Host || b.Host == gemini.ChannelHost:
		t.events.Bypassed(gemini.Source(b.Host, b.Peer), proxy.DefaultBypassFor)
	case grok.MatchHost(b.Host):
		t.events.Bypassed(grok.Source(b.Host, b.Peer), proxy.DefaultBypassFor)
	}
	if t.trace != nil {
		t.trace.Bypassed(b)
	}
}

// pair sends each call to two flows.
type pair struct{ a, b proxy.Flow }

func (p pair) RequestBody(b []byte)      { p.a.RequestBody(b); p.b.RequestBody(b) }
func (p pair) Response(r *http.Response) { p.a.Response(r); p.b.Response(r) }
func (p pair) ResponseBody(b []byte)     { p.a.ResponseBody(b); p.b.ResponseBody(b) }
func (p pair) Message(m proxy.WSMessage) { p.a.Message(m); p.b.Message(m) }
func (p pair) Close(err error)           { p.a.Close(err); p.b.Close(err) }

// gatePair is a pair whose first flow holds requests back.
type gatePair struct {
	pair
	gate proxy.Gate
}

func (g gatePair) Check(body []byte) *http.Response { return g.gate.Check(body) }

// printer is a Tap that writes one JSON line per finished request, WebSocket message and bypass.
// It prints metadata only: never headers, bodies or query strings.
type printer struct {
	mu  sync.Mutex
	enc *json.Encoder
}

func newPrinter(w io.Writer) *printer { return &printer{enc: json.NewEncoder(w)} }

func (p *printer) print(v any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	_ = p.enc.Encode(v)
}

func (p *printer) Open(x *proxy.Exchange) proxy.Flow { return &printFlow{p: p, x: x} }

func (p *printer) Bypassed(b proxy.Bypass) {
	p.print(map[string]any{
		"time": time.Now().UTC().Format(time.RFC3339Nano), "event": "bypass",
		"host": b.Host, "client": b.Client.String(), "app": b.Peer.Executable, "reason": b.Err.Error(),
	})
}

type printFlow struct {
	p                   *printer
	x                   *proxy.Exchange
	status              int
	proto, contentType  string
	reqBytes, respBytes int
}

func (f *printFlow) RequestBody(b []byte)  { f.reqBytes += len(b) }
func (f *printFlow) ResponseBody(b []byte) { f.respBytes += len(b) }

func (f *printFlow) Response(resp *http.Response) {
	f.status, f.proto, f.contentType = resp.StatusCode, resp.Proto, resp.Header.Get("Content-Type")
}

func (f *printFlow) Message(m proxy.WSMessage) {
	dir := "from_server"
	if m.FromClient {
		dir = "from_client"
	}
	f.p.print(map[string]any{
		"time": time.Now().UTC().Format(time.RFC3339Nano), "event": "websocket", "id": f.x.ID,
		"host": f.x.Host, "direction": dir, "text": m.Text, "bytes": len(m.Data),
	})
}

func (f *printFlow) Close(err error) {
	line := map[string]any{
		"time": time.Now().UTC().Format(time.RFC3339Nano), "event": "request", "id": f.x.ID,
		"client": f.x.Client.String(), "app": f.x.Peer.Executable, "host": f.x.Host, "method": f.x.Request.Method,
		"path": f.x.Request.URL.Path, "status": f.status, "upstream_proto": f.proto,
		"content_type": f.contentType, "request_bytes": f.reqBytes, "response_bytes": f.respBytes,
		"duration_ms": time.Since(f.x.Start).Milliseconds(),
	}
	if err != nil {
		line["error"] = err.Error()
	}
	f.p.print(line)
}
