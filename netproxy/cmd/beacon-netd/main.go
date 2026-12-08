// Command beacon-netd is Beacon's local network proxy. This is the development build: it decrypts
// the listed hosts and prints one JSON line per request, WebSocket message and bypass to stdout.
// It writes no Beacon events and installs nothing.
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

	"github.com/asymptote-labs/agent-beacon/netproxy/ca"
	"github.com/asymptote-labs/agent-beacon/netproxy/proxy"
)

// defaultHosts are the chat hosts of the apps Beacon reads. They change as adapters are added.
const defaultHosts = "claude.ai,chatgpt.com,.api.granola.ai"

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
	p, err := proxy.New(proxy.Config{Hosts: hosts, CA: authority, Tap: newPrinter(stdout), Logger: log})
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	log.Info("listening", "addr", l.Addr().String(), "hosts", hosts.Entries(),
		"pac", "http://"+l.Addr().String()+"/proxy.pac", "ca", filepath.Join(*caDir, ca.CertFile))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		p.Close()
	}()
	if err := p.Serve(l); err != nil && !errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil
}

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

func (p *printer) Bypassed(host string, client net.Addr, err error) {
	p.print(map[string]any{
		"time": time.Now().UTC().Format(time.RFC3339Nano), "event": "bypass",
		"host": host, "client": client.String(), "reason": err.Error(),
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
		"client": f.x.Client.String(), "host": f.x.Host, "method": f.x.Request.Method,
		"path": f.x.Request.URL.Path, "status": f.status, "upstream_proto": f.proto,
		"content_type": f.contentType, "request_bytes": f.reqBytes, "response_bytes": f.respBytes,
		"duration_ms": time.Since(f.x.Start).Milliseconds(),
	}
	if err != nil {
		line["error"] = err.Error()
	}
	f.p.print(line)
}
