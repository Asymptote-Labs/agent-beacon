module github.com/asymptote-labs/agent-beacon/netproxy

go 1.27.0

toolchain go1.27.5

require (
	github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve v0.0.0
	golang.org/x/sys v0.47.0
)

require (
	github.com/andybalholm/brotli v1.3.0 // indirect
	github.com/klauspost/compress v1.20.5 // indirect
)

replace github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve => ../pkg/asymptoteobserve
