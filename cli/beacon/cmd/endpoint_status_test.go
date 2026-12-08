package cmd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/collector"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/diagnostics"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/service"
)

func healthyEndpointStatus() lifecycle.Status {
	return lifecycle.Status{
		Version:    "test",
		ConfigPath: "/tmp/endpoint.json",
		LogPath:    "/tmp/runtime.jsonl",
		Collector:  collector.Status{GRPCReady: true, HTTPReady: true},
		Service:    service.Status{Loaded: true, Running: true},
		LastEvent:  `{"event":{"action":"prompt.submitted"}}`,
		Diagnostics: []diagnostics.Check{
			{Name: "config", Status: diagnostics.StatusOK, Message: "present"},
			{Name: "collector_health", Status: diagnostics.StatusOK, Message: "healthy"},
		},
	}
}

func TestEndpointStatusShowsDiagnosticActionsAndHints(t *testing.T) {
	t.Run("healthy status prints no actions or doctor hint", func(t *testing.T) {
		var out bytes.Buffer
		if err := writeEndpointStatus(&out, healthyEndpointStatus()); err != nil {
			t.Fatal(err)
		}
		got := out.String()
		if strings.Contains(got, "  -> ") {
			t.Errorf("healthy output must not contain action arrows:\n%s", got)
		}
		if strings.Contains(got, "beacon endpoint doctor") || strings.Contains(got, "beacon endpoint install") {
			t.Errorf("healthy output must not contain next-step hints:\n%s", got)
		}
	})

	t.Run("non-ok diagnostic prints its action and doctor hint", func(t *testing.T) {
		st := healthyEndpointStatus()
		st.Collector = collector.Status{GRPCReady: false, HTTPReady: false, Message: "unreachable"}
		st.Diagnostics = append(st.Diagnostics, diagnostics.Check{
			Name:    "collector_health",
			Status:  diagnostics.StatusFail,
			Message: "collector not listening",
			Action:  "Run `beacon endpoint repair` to restart the collector",
		})

		var out bytes.Buffer
		if err := writeEndpointStatus(&out, st); err != nil {
			t.Fatal(err)
		}
		got := out.String()
		wantAction := "Diagnostic: collector_health fail (collector not listening)\n  -> Run `beacon endpoint repair` to restart the collector\n"
		if !strings.Contains(got, wantAction) {
			t.Errorf("output missing diagnostic action %q:\n%s", wantAction, got)
		}
		if !strings.Contains(got, "Run beacon endpoint doctor for details") {
			t.Errorf("output missing doctor hint:\n%s", got)
		}
	})

	t.Run("missing config points to endpoint install", func(t *testing.T) {
		st := healthyEndpointStatus()
		st.LastEvent = ""
		st.Diagnostics = []diagnostics.Check{
			{
				Name:    "config",
				Status:  diagnostics.StatusFail,
				Message: "missing config",
				Action:  "Run `beacon endpoint install`",
			},
		}

		var out bytes.Buffer
		if err := writeEndpointStatus(&out, st); err != nil {
			t.Fatal(err)
		}
		got := out.String()
		if !strings.Contains(got, "  -> Run `beacon endpoint install`") {
			t.Errorf("output missing config action:\n%s", got)
		}
		if !strings.Contains(got, "Run beacon endpoint install") {
			t.Errorf("output missing install hint:\n%s", got)
		}
		if strings.Contains(got, "Run beacon endpoint doctor for details") {
			t.Errorf("missing config should point to install rather than doctor:\n%s", got)
		}
	})

	t.Run("no last event prints doctor hint", func(t *testing.T) {
		st := healthyEndpointStatus()
		st.LastEvent = ""

		var out bytes.Buffer
		if err := writeEndpointStatus(&out, st); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "Run beacon endpoint doctor for details") {
			t.Errorf("output missing doctor hint when last event is empty:\n%s", out.String())
		}
	})
}
