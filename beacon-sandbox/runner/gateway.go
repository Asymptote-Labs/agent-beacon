package runner

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/asymptote-labs/agent-beacon/beacon-sandbox/image"
	"github.com/asymptote-labs/agent-beacon/beacon-sandbox/sandbox"
)

// Guest paths and ports for a gateway scenario. Nothing here may contain the agent's name: the
// argv sampler counts a process whose command line does as the agent.
const (
	gatewayDir     = "/tmp/beacon-gw"
	gatewayConfig  = gatewayDir + "/gateway.yaml"
	gatewayEvents  = gatewayDir + "/events.jsonl"
	gatewayLog     = gatewayDir + "/gateway.log"
	gatewayStats   = gatewayDir + "/stats.json"
	envoyConfig    = gatewayDir + "/envoy.yaml"
	envoyLog       = gatewayDir + "/envoy.log"
	gatewayAdmin   = "127.0.0.1:4029"
	gatewayExtProc = "127.0.0.1:4021"
	envoyAdmin     = "127.0.0.1:9901"
	// GatewayBaseURL is where the session sends its model calls: Envoy's listener.
	GatewayBaseURL = "http://127.0.0.1:10000"
)

// Artifact names in the run directory, read back by the offline judge.
const (
	GatewayEventsName = "gateway-events.jsonl"
	GatewayStatsName  = "gateway-stats.json"
	GatewayLogName    = "gateway.log"
	EnvoyLogName      = "envoy.log"
)

// gatewayYAML records the beacon events the gateway derives from each call, which is what a
// deployment sends to Beacon, and nothing else.
var gatewayYAML = fmt.Sprintf(`admin: %s
gateways:
  - type: envoy
    addr: %s
outputs:
  - jsonl: %s
    kinds: [beacon.event]
`, gatewayAdmin, gatewayExtProc, gatewayEvents)

// envoyYAML is the gateway's shipped Envoy configuration (gateway/deploy/envoy) pointed at the
// Anthropic API: the same ext_proc processing mode, buffer limits and client attribute, a listener
// on loopback, and a TLS upstream. The ext_proc filter fails open, as shipped, so a gateway fault
// shows up as calls the gateway did not record rather than as a session that could not run.
var envoyYAML = fmt.Sprintf(`admin:
  address: { socket_address: { address: 127.0.0.1, port_value: %[1]s } }
static_resources:
  listeners:
    - name: models
      address: { socket_address: { address: 127.0.0.1, port_value: %[2]s } }
      per_connection_buffer_limit_bytes: 33554432
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: models
                normalize_path: true
                merge_slashes: true
                route_config:
                  name: models
                  virtual_hosts:
                    - name: anthropic
                      domains: ["*"]
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: anthropic, timeout: 600s, host_rewrite_literal: api.anthropic.com }
                http_filters:
                  - name: envoy.filters.http.ext_proc
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor
                      grpc_service: { envoy_grpc: { cluster_name: beacon_gateway } }
                      message_timeout: 5s
                      failure_mode_allow: true
                      request_attributes: ["source.address"]
                      processing_mode:
                        request_header_mode: SEND
                        response_header_mode: SEND
                        request_body_mode: BUFFERED
                        response_body_mode: STREAMED
                        request_trailer_mode: SKIP
                        response_trailer_mode: SKIP
                  - name: envoy.filters.http.router
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
  clusters:
    - name: anthropic
      type: LOGICAL_DNS
      dns_lookup_family: V4_ONLY
      connect_timeout: 10s
      per_connection_buffer_limit_bytes: 33554432
      load_assignment:
        cluster_name: anthropic
        endpoints:
          - lb_endpoints:
              - endpoint: { address: { socket_address: { address: api.anthropic.com, port_value: 443 } } }
      transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
          sni: api.anthropic.com
          common_tls_context:
            validation_context:
              trusted_ca: { filename: /etc/ssl/certs/ca-certificates.crt }
    - name: beacon_gateway
      type: STATIC
      connect_timeout: 1s
      per_connection_buffer_limit_bytes: 33554432
      typed_extension_protocol_options:
        envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
          "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
          explicit_http_config: { http2_protocol_options: {} }
      load_assignment:
        cluster_name: beacon_gateway
        endpoints:
          - lb_endpoints:
              - endpoint: { address: { socket_address: { address: 127.0.0.1, port_value: %[3]s } } }
`, portOf(envoyAdmin), portOf(GatewayBaseURL), portOf(gatewayExtProc))

func portOf(addr string) string { return addr[strings.LastIndexByte(addr, ':')+1:] }

// gatewayStartScript writes both configurations, starts beacon-gateway and Envoy detached, and
// waits until both answer. Detached with setsid and every stream redirected, because Exec returns
// only once the streams it holds close. Neither command line carries a secret; Envoy reads none,
// and the session's key reaches the gateway only inside the requests it observes.
//
// Envoy runs under a shell that waits for it. Started directly, it is sent SIGTERM when the
// process that started it exits, which is this script, a moment after it reports ready: every
// model call then found nothing listening. The waiting shell outlives the script, and exits with
// Envoy. Readiness is rechecked a second later for the same reason.
func gatewayStartScript() string {
	return fmt.Sprintf(`set -eu
umask 077
rm -rf %[1]s
mkdir -p %[1]s
cat > %[2]s <<'YAML'
%[3]sYAML
cat > %[4]s <<'YAML'
%[5]sYAML
setsid nohup beacon-gateway -config %[2]s > %[6]s 2>&1 < /dev/null &
setsid nohup sh -c '%[7]s -c %[4]s --log-level warn' > %[8]s 2>&1 < /dev/null &
ready() {
  curl -fsS http://%[9]s/healthz > /dev/null 2>&1 && curl -fsS http://%[10]s/ready 2>/dev/null | grep -q LIVE
}
i=0
until ready; do
  i=$((i+1))
  if [ "$i" -ge 100 ]; then
    echo "the gateway did not become ready: gateway: $(tail -c 600 %[6]s) envoy: $(tail -c 600 %[8]s)"
    exit 1
  fi
  sleep 0.2
done
sleep 1
if ! ready || ! pgrep -x envoy > /dev/null || ! pgrep -x beacon-gateway > /dev/null; then
  echo "the gateway exited after starting: gateway: $(tail -c 600 %[6]s) envoy: $(tail -c 600 %[8]s)"
  exit 1
fi
echo "GATEWAY_VERSION=$(%[7]s --version 2>/dev/null | awk '/version:/ {print $NF}')"
echo GATEWAY_READY`,
		gatewayDir, gatewayConfig, gatewayYAML, envoyConfig, envoyYAML, gatewayLog, image.EnvoyPath, envoyLog,
		gatewayAdmin, envoyAdmin)
}

// gatewayStopScript saves the gateway's counters, then stops Envoy and the gateway and waits for
// the gateway to exit: on SIGTERM it drains its pipeline and outputs, so the events file is complete
// once the process is gone.
func gatewayStopScript() string {
	return fmt.Sprintf(`set -u
curl -fsS http://%[1]s/stats > %[2]s 2>/dev/null || echo "GATEWAY_STATS_FAILED"
pkill -x envoy
pkill -x beacon-gateway
i=0
while pgrep -x beacon-gateway > /dev/null && [ "$i" -lt 100 ]; do i=$((i+1)); sleep 0.2; done
if pgrep -x beacon-gateway > /dev/null; then echo GATEWAY_STUCK; pkill -9 -x beacon-gateway; fi
true`, gatewayAdmin, gatewayStats)
}

// gatewaySetup starts the gateway before the session. A failure is recorded and the session still
// runs without it, so the endpoint half of the verdict is not lost with it; the gateway check then
// fails on the recorded error.
func gatewaySetup(ctx context.Context, g guest, agent sandbox.ExecOpts, art *Artifacts,
	logf func(string, ...any)) bool {

	art.Meta["gateway_ran"] = "true"
	r, err := g.Exec(ctx, gatewayStartScript(), agent)
	for _, line := range strings.Split(r.Stdout, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "GATEWAY_VERSION="); ok {
			art.Meta["gateway_envoy_version"] = oneLine(v)
		}
	}
	if err != nil || r.ExitCode != 0 || !strings.Contains(r.Stdout, "GATEWAY_READY") {
		art.Meta["gateway_error"] = oneLine(fmt.Sprintf("the gateway did not start (rc=%d): %v %s",
			r.ExitCode, err, r.Stdout+r.Stderr))
		logf("gateway: %s", art.Meta["gateway_error"])
		return false
	}
	logf("gateway: beacon-gateway and envoy %s ready; model calls go through %s",
		art.Meta["gateway_envoy_version"], GatewayBaseURL)
	return true
}

// gatewayCollect stops the gateway and brings its events, counters and logs home.
func gatewayCollect(ctx context.Context, g guest, agent sandbox.ExecOpts, runDir string, art *Artifacts,
	logf func(string, ...any)) {

	r, err := g.Exec(ctx, gatewayStopScript(), agent)
	switch {
	case err != nil:
		art.Meta["gateway_stop_error"] = oneLine(err.Error())
	case strings.Contains(r.Stdout, "GATEWAY_STUCK"):
		art.Meta["gateway_stop_error"] = "beacon-gateway did not exit on SIGTERM and was killed, so its last events may be lost"
	}
	if strings.Contains(r.Stdout, "GATEWAY_STATS_FAILED") {
		art.Meta["gateway_stats_error"] = "the gateway's /stats did not answer"
	}
	for remote, name := range map[string]string{
		gatewayEvents: GatewayEventsName,
		gatewayStats:  GatewayStatsName,
		gatewayLog:    GatewayLogName,
		envoyLog:      EnvoyLogName,
	} {
		if err := g.Get(ctx, remote, filepath.Join(runDir, name)); err != nil {
			art.Meta["gateway_missing_"+strings.TrimSuffix(name, filepath.Ext(name))] = oneLine(err.Error())
			logf("gateway: could not collect %s: %v", remote, err)
		}
	}
	art.GatewayLog = filepath.Join(runDir, GatewayEventsName)
}
