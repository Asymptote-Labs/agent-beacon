module github.com/asymptote-labs/agent-beacon/netproxy

go 1.27.0

toolchain go1.27.3

require (
	github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve v0.0.0
	golang.org/x/sys v0.47.0
)

replace github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve => ../pkg/asymptoteobserve
