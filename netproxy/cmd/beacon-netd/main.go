// Command beacon-netd is Beacon's local network proxy. This is the development build: it decrypts
// the listed hosts, reads Claude chats from claude.ai traffic, and writes Beacon events as JSON
// lines to a file or stdout. It installs nothing.
package main

import (
	"context"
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
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/asymptote-labs/agent-beacon/netproxy/adapter/claude"
	"github.com/asymptote-labs/agent-beacon/netproxy/attribution"
	"github.com/asymptote-labs/agent-beacon/netproxy/ca"
	"github.com/asymptote-labs/agent-beacon/netproxy/emit"
	"github.com/asymptote-labs/agent-beacon/netproxy/proxy"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/accountname"
)

// defaultHosts are the hosts an adapter reads. Decrypting a host nothing reads would only add risk.
const defaultHosts = "claude.ai"

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "beacon-netd:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("beacon-netd", flag.ContinueOnError)
	fs.SetOutput(stderr)
	home, _ := os.UserHomeDir()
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

	hosts, err := proxy.ParseHosts(strings.Split(*hostList, ","))
	if err != nil {
		return err
	}
	if len(hosts.Entries()) == 0 {
		return errors.New("-hosts lists no host")
	}
	authority, err := ca.LoadOrCreate(*caDir, "Beacon Local CA (development)", 2*365*24*time.Hour, hosts.Domains())
	if err != nil {
		return err
	}

	out := stdout
	if *eventsPath != "-" {
		f, err := os.OpenFile(*eventsPath, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		out = f
	}
	names := accountname.NewCache()
	events := emit.New(emit.Config{Out: out, Names: names.Lookup, Logger: log})
	t := &tap{claude: claude.New(claude.Config{Sink: events, Logger: log})}
	if *trace {
		t.trace = newPrinter(stderr)
	}

	p, err := proxy.New(proxy.Config{Hosts: hosts, CA: authority, Tap: t, Identify: attribution.Identify, Logger: log})
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	log.Info("listening", "addr", l.Addr().String(), "hosts", hosts.Entries(),
		"pac", "http://"+l.Addr().String()+"/proxy.pac", "ca", filepath.Join(*caDir, ca.CertFile), "events", *eventsPath)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		p.Close()
	}()
	err = p.Serve(l)
	events.Close()
	if n := events.Dropped(); n > 0 {
		log.Warn("events dropped because they arrived faster than they could be written", "count", n)
	}
	if err != nil && !errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil
}

// tap hands each exchange to the adapter for its host, and to the trace printer when there is one.
type tap struct {
	claude *claude.Adapter
	trace  *printer
}

func (t *tap) Open(x *proxy.Exchange) proxy.Flow {
	var f proxy.Flow
	if x.Host == "claude.ai" {
		f = t.claude.Open(x)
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
