# agent-beacon

Local-only endpoint telemetry agent for AI runtimes. Each Go directory (`cli/beacon`, `cli/beacon-hooks`, `collector-builder/exporter/beaconjsonexporter`, `pkg/asymptoteobserve`, `gateway`) is its own module: run `go test ./...` inside the one you change. In `cli/beacon`, run `make build-hooks-current` before testing.
