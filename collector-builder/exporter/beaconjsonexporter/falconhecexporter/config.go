package falconhecexporter

import (
	"fmt"
	"net/url"
	"time"

	"go.opentelemetry.io/collector/config/configoptional"
	"go.opentelemetry.io/collector/config/configretry"
	"go.opentelemetry.io/collector/exporter/exporterhelper"
)

const defaultTimeout = 10 * time.Second

type Config struct {
	Endpoint              string                                                   `mapstructure:"endpoint"`
	Token                 string                                                   `mapstructure:"token"`
	Source                string                                                   `mapstructure:"source"`
	Sourcetype            string                                                   `mapstructure:"sourcetype"`
	Index                 string                                                   `mapstructure:"index"`
	InsecureSkipVerify    bool                                                     `mapstructure:"insecure_skip_verify"`
	CAFile                string                                                   `mapstructure:"ca_file"`
	Timeout               time.Duration                                            `mapstructure:"timeout"`
	QueueSettings         configoptional.Optional[exporterhelper.QueueBatchConfig] `mapstructure:"sending_queue"`
	RetrySettings         configretry.BackOffConfig                                `mapstructure:"retry_on_failure"`
	ContentRetention      string                                                   `mapstructure:"content_retention"` // Deprecated no-op; retained for older collector configs.
	IncludeRuntimeMetrics bool                                                     `mapstructure:"include_runtime_metrics"`
	IncludeCodexSpans     bool                                                     `mapstructure:"include_codex_spans"`
	// CaptureModelContext is the --claude-capture-model-context opt-in; see beaconevent.Options.
	CaptureModelContext bool `mapstructure:"capture_model_context"`
	// PeerUser takes each event's user from the account the beacon_peer processor resolved, as
	// beaconjson's peer_user does, so LogScale and runtime.jsonl name the same sender; see
	// beaconevent.Options.PeerUser.
	PeerUser bool `mapstructure:"peer_user"`
	// DeidentifyConfig is the path to the endpoint config.json (or deidentify.json sidecar)
	// configuring local de-identification before events are posted to Falcon LogScale HEC.
	DeidentifyConfig string `mapstructure:"deidentify_config"`
}

func createDefaultConfig() *Config {
	queue := exporterhelper.NewDefaultQueueConfig()
	queue.QueueSize = 256
	return &Config{
		Timeout:       defaultTimeout,
		QueueSettings: configoptional.Some(queue),
		RetrySettings: configretry.NewDefaultBackOffConfig(),
	}
}

func (c *Config) Validate() error {
	if c.Endpoint == "" {
		return fmt.Errorf("endpoint is required")
	}
	if _, err := url.ParseRequestURI(c.Endpoint); err != nil {
		return fmt.Errorf("endpoint must be a full URL: %w", err)
	}
	if c.Token == "" {
		return fmt.Errorf("token is required")
	}
	if c.Timeout < 0 {
		return fmt.Errorf("timeout must be non-negative")
	}
	if queue := c.QueueSettings.Get(); queue != nil {
		if err := queue.Validate(); err != nil {
			return err
		}
	}
	if err := c.RetrySettings.Validate(); err != nil {
		return err
	}
	return nil
}
