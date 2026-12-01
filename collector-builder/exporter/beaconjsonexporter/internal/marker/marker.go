// Package marker builds the extensions a collector carries only to be listed by
// `beacon-otelcol components`, each telling the CLI that this build can take a part of the config
// that older builds cannot.
//
// A collector refuses a whole config that names a setting one of its components does not have, so
// the CLI renders such a setting only for a collector that lists its marker. Being an extension in
// the collector's own build, a marker cannot be present without the code it stands for, unlike a
// version number, which development builds and forks do not keep. No config names a marker, and it
// does nothing.
package marker

import (
	"context"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/extension"
)

// Config has no settings.
type Config struct{}

// NewFactory is the factory of the marker listed as name.
func NewFactory(name string) extension.Factory {
	return extension.NewFactory(
		component.MustNewType(name),
		func() component.Config { return &Config{} },
		func(context.Context, extension.Settings, component.Config) (extension.Extension, error) {
			return noop{}, nil
		},
		component.StabilityLevelBeta,
	)
}

type noop struct{}

func (noop) Start(context.Context, component.Host) error { return nil }
func (noop) Shutdown(context.Context) error              { return nil }
