package beaconjsonexporter

import (
	"fmt"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/runtimelog"
)

const (
	defaultRotateBytes    = runtimelog.DefaultRotateBytes
	defaultRotateArchives = runtimelog.DefaultRotateArchives
)

// Config controls local JSONL export for Beacon endpoint events.
type Config struct {
	Path                  string `mapstructure:"path"`
	MaxEventBytes         int    `mapstructure:"max_event_bytes"`
	RotateBytes           int64  `mapstructure:"rotate_bytes"`
	RotateArchives        int    `mapstructure:"rotate_archives"`
	RedactSecrets         bool   `mapstructure:"redact_secrets"`
	ContentRetention      string `mapstructure:"content_retention"` // Deprecated no-op; retained for older collector configs.
	IncludeRuntimeMetrics bool   `mapstructure:"include_runtime_metrics"`
	IncludeCodexSpans     bool   `mapstructure:"include_codex_spans"`
	// CaptureModelContext is the --claude-capture-model-context opt-in, the same setting the
	// claude_api_body processor reads; see beaconevent.Options.
	CaptureModelContext bool `mapstructure:"capture_model_context"`
	// PeerUser records each event under the account the beacon_peer processor resolved; set only
	// together with that processor in the pipeline. See beaconevent.Options.PeerUser.
	PeerUser bool `mapstructure:"peer_user"`
	// ExcerptPlan is the excerpt plan of the endpoint's rules store (.excerpt-plan-2.json); empty
	// uses the plan of the rules embedded in Beacon, as does one the exporter cannot use, which it
	// logs (beaconevent.WatchExcerptPlan). See asymptoteobserve.Excerpter.
	ExcerptPlan string `mapstructure:"excerpt_plan"`
	// DeidentifyConfig is the path to the endpoint config.json (or standalone de-identification
	// JSON) configuring local de-identification before writing events. Empty disables it.
	DeidentifyConfig string `mapstructure:"deidentify_config"`
}

func createDefaultConfig() *Config {
	return &Config{
		MaxEventBytes:  asymptoteobserve.DefaultMaxEventBytes,
		RotateBytes:    defaultRotateBytes,
		RotateArchives: defaultRotateArchives,
		RedactSecrets:  true,
	}
}

func (c *Config) Validate() error {
	if c.Path == "" {
		return fmt.Errorf("path is required")
	}
	if c.MaxEventBytes <= 0 {
		return fmt.Errorf("max_event_bytes must be positive")
	}
	return nil
}
