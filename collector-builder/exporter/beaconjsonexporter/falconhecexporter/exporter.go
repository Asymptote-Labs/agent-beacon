package falconhecexporter

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/exporter"
	"go.opentelemetry.io/collector/exporter/exporterhelper"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.uber.org/zap"

	"github.com/asymptote-labs/agent-beacon/collector-builder/exporter/beaconjsonexporter/internal/beaconevent"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

type falconExporter struct {
	cfg       *Config
	client    *http.Client
	logger    *zap.Logger
	converter beaconevent.Converter
	// lines prepares each event as the runtime log writes it: its action, redaction and size
	// limit. A tool call's event.id names the call, so LogScale joins it to runtime.jsonl by id.
	// Other events are left unsequenced (newLineWriter) so exporterhelper retries of a failed batch
	// produce the same event.id on every attempt.
	lines    beaconevent.LineWriter
	listings *beaconevent.ContextListings
	// releaseCodexSurfaces gives up this exporter's share of the Codex surface memory it holds
	// with the other signals' exporters built from the same config. Unlike the JSONL exporter it
	// doesn't hold records back for a conversation's logs (CodexSurfaces.Sort): exporterhelper
	// retries a failed send by running the batch again, which would lose held records released
	// into it.
	releaseCodexSurfaces func()
}

type hecPayload struct {
	Time       float64                `json:"time,omitempty"`
	Event      map[string]interface{} `json:"event"`
	Source     string                 `json:"source,omitempty"`
	Sourcetype string                 `json:"sourcetype,omitempty"`
	Index      string                 `json:"index,omitempty"`
}

func newExporter(raw component.Config, set exporter.Settings) (*falconExporter, error) {
	cfg, ok := raw.(*Config)
	if !ok {
		return nil, fmt.Errorf("unexpected config type %T", raw)
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = defaultTimeout
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	client, err := httpClient(cfg)
	if err != nil {
		return nil, err
	}
	codexSurfaces, release := beaconevent.AcquireCodexSurfaces(cfg)
	var deidentifierFunc func() *asymptoteobserve.Deidentifier
	if cfg.DeidentifyConfig != "" {
		deidPath := cfg.DeidentifyConfig
		logger := set.Logger
		deidentifierFunc = func() *asymptoteobserve.Deidentifier {
			return asymptoteobserve.DeidentifierForConfigWithWarn(deidPath, func(err error) {
				if logger != nil {
					logger.Warn("deidentify config has invalid custom rules; falling back to built-in and valid rules",
						zap.String("path", deidPath), zap.Error(err))
				}
			})
		}
		_ = deidentifierFunc()
	}
	lines := newLineWriter(set.BuildInfo.Version)
	lines.DeidentifierFunc = deidentifierFunc
	return &falconExporter{
		cfg:    cfg,
		client: client,
		logger: set.Logger,
		converter: beaconevent.NewConverter(beaconevent.Options{
			IncludeRuntimeMetrics: cfg.IncludeRuntimeMetrics,
			IncludeCodexSpans:     cfg.IncludeCodexSpans,
			CaptureModelContext:   cfg.CaptureModelContext,
			PeerUser:              cfg.PeerUser,
			CodexSurfaces:         codexSurfaces,
		}),
		lines:                lines,
		listings:             &beaconevent.ContextListings{},
		releaseCodexSurfaces: release,
	}, nil
}

// newLineWriter writes the line the runtime log Beacon renders writes: its size limit, with secrets
// redacted. It leaves Sequence nil rather than stamping a per-call counter: exporterhelper retries
// a failed batch by calling consume* again, and a fresh counter per attempt would give unkeyed
// events (prompts, replies, session events) a new event.id on every retry.
func newLineWriter(agentVersion string) beaconevent.LineWriter {
	return newLineWriterWithDeidentifier(agentVersion, nil)
}

func newLineWriterWithDeidentifier(agentVersion string, deidentifier *asymptoteobserve.Deidentifier) beaconevent.LineWriter {
	return beaconevent.LineWriter{
		MaxEventBytes: asymptoteobserve.DefaultMaxEventBytes,
		RedactSecrets: true,
		Deidentifier:  deidentifier,
		AgentVersion:  agentVersion,
	}
}

func (e *falconExporter) shutdown(context.Context) error {
	if e.releaseCodexSurfaces != nil {
		e.releaseCodexSurfaces()
	}
	return nil
}

func httpClient(cfg *Config) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if cfg.InsecureSkipVerify || cfg.CAFile != "" {
		tlsConfig := &tls.Config{InsecureSkipVerify: cfg.InsecureSkipVerify} //nolint:gosec // User opt-in for private/self-signed LogScale endpoints.
		if cfg.CAFile != "" {
			pem, err := os.ReadFile(cfg.CAFile)
			if err != nil {
				return nil, err
			}
			pool, err := x509.SystemCertPool()
			if err != nil || pool == nil {
				pool = x509.NewCertPool()
			}
			if ok := pool.AppendCertsFromPEM(pem); !ok {
				return nil, fmt.Errorf("failed to parse CA file %q", cfg.CAFile)
			}
			tlsConfig.RootCAs = pool
		}
		transport.TLSClientConfig = tlsConfig
	}
	return &http.Client{Transport: transport, Timeout: cfg.Timeout}, nil
}

func (e *falconExporter) consumeLogs(ctx context.Context, logs plog.Logs) error {
	events := e.listings.Filter(e.converter.EventsFromLogs(logs))
	if err := e.sendEvents(ctx, events); err != nil {
		return err
	}
	e.listings.Remember(events...)
	return nil
}

func (e *falconExporter) consumeTraces(ctx context.Context, traces ptrace.Traces) error {
	return e.sendEvents(ctx, e.converter.EventsFromTraces(traces))
}

func (e *falconExporter) consumeMetrics(ctx context.Context, metrics pmetric.Metrics) error {
	return e.sendEvents(ctx, e.converter.EventsFromMetrics(metrics))
}

// sendEvents serializes each event and posts the batch to Falcon HEC. Each event's line is built
// without an exporter-assigned sequence so exporterhelper retries of a failed batch produce the
// exact same event.id for unkeyed events (prompts, replies, session events) instead of minting a
// new id on every retry attempt.
func (e *falconExporter) sendEvents(ctx context.Context, events []beaconevent.Event) error {
	if len(events) == 0 {
		return nil
	}
	var body bytes.Buffer
	for _, event := range events {
		payload, err := e.hecPayload(event)
		if err != nil {
			return err
		}
		if err := json.NewEncoder(&body).Encode(payload); err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.cfg.Endpoint, &body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+e.cfg.Token)
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	resp, err := e.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		text, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("falcon HEC returned status %d: %s", resp.StatusCode, strings.TrimSpace(string(text)))
	}
	return nil
}

func (e *falconExporter) hecPayload(event beaconevent.Event) (hecPayload, error) {
	line, err := e.lines.Line(event)
	if err != nil {
		return hecPayload{}, err
	}
	eventObject, err := eventObject(line)
	if err != nil {
		return hecPayload{}, err
	}
	ts, err := eventTime(event)
	if err != nil {
		return hecPayload{}, err
	}
	eventObject["@timestamp"] = ts.UTC().Format(time.RFC3339Nano)
	return hecPayload{
		Time:       float64(ts.UnixNano()) / float64(time.Second),
		Event:      eventObject,
		Source:     e.cfg.Source,
		Sourcetype: e.cfg.Sourcetype,
		Index:      e.cfg.Index,
	}, nil
}

// eventObject is the written line as the object the HEC payload wraps. Numbers stay as written: a
// sequence or token count past 2^53 must not reach LogScale rounded.
func eventObject(line []byte) (map[string]interface{}, error) {
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.UseNumber()
	var out map[string]interface{}
	if err := decoder.Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

func eventTime(event beaconevent.Event) (time.Time, error) {
	if !event.ObservedAt.IsZero() {
		return event.ObservedAt.UTC(), nil
	}
	if event.Timestamp == "" {
		return time.Now().UTC(), nil
	}
	ts, err := asymptoteobserve.ParseTimestamp(event.Timestamp)
	if err != nil {
		return time.Time{}, err
	}
	return ts.UTC(), nil
}

func createLogsExporter(ctx context.Context, set exporter.Settings, cfg component.Config) (exporter.Logs, error) {
	exp, err := newExporter(cfg, set)
	if err != nil {
		return nil, err
	}
	fcfg := cfg.(*Config)
	return exporterhelperNewLogs(ctx, set, cfg, consumer.ConsumeLogsFunc(exp.consumeLogs), fcfg, exporterhelper.WithShutdown(exp.shutdown))
}

func createTracesExporter(ctx context.Context, set exporter.Settings, cfg component.Config) (exporter.Traces, error) {
	exp, err := newExporter(cfg, set)
	if err != nil {
		return nil, err
	}
	fcfg := cfg.(*Config)
	return exporterhelperNewTraces(ctx, set, cfg, consumer.ConsumeTracesFunc(exp.consumeTraces), fcfg, exporterhelper.WithShutdown(exp.shutdown))
}

func createMetricsExporter(ctx context.Context, set exporter.Settings, cfg component.Config) (exporter.Metrics, error) {
	exp, err := newExporter(cfg, set)
	if err != nil {
		return nil, err
	}
	fcfg := cfg.(*Config)
	return exporterhelperNewMetrics(ctx, set, cfg, consumer.ConsumeMetricsFunc(exp.consumeMetrics), fcfg, exporterhelper.WithShutdown(exp.shutdown))
}
