package envoy

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"testing"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	"github.com/asymptote-labs/agent-beacon/gateway/internal/gatewaytest"
)

// BenchmarkExchange is one model call through the adapter as Envoy sends it, over gRPC to a
// pipeline with the events analyzer, in a session of its own: request headers, a ~20 KB request
// body, reply headers and a streamed reply with a tool call. "identity" sends and receives plain
// bodies; "gzip" is a client that accepts br and zstd and a provider that replies in gzip.
func BenchmarkExchange(b *testing.B) {
	var conv strings.Builder
	conv.WriteString(`{"model":"claude-sonnet-4-5","stream":true,"system":"You are a coding agent.","tools":[{"name":"Bash","description":"Run a command.","input_schema":{"type":"object","properties":{"command":{"type":"string","description":"The command."}}}}],"messages":[`)
	for i := range 20 {
		if i > 0 {
			conv.WriteByte(',')
		}
		role := "user"
		if i%2 == 1 {
			role = "assistant"
		}
		conv.WriteString(`{"role":"` + role + `","content":"` + strings.Repeat("turn "+strconv.Itoa(i)+" of the conversation. ", 40) + `"}`)
	}
	conv.WriteString(`]}`)
	request := conv.String()
	reply := "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"model\":\"claude-sonnet-4-5\",\"usage\":{\"input_tokens\":5000,\"output_tokens\":1}}}\n\n" +
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n" +
		strings.Repeat("event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Running the tests now. \"}}\n\n", 30) +
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"t1\",\"name\":\"Bash\",\"input\":{}}}\n\n" +
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"command\\\":\\\"go test ./...\\\"}\"}}\n\n" +
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":40}}\n\n" +
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"

	for _, tc := range []struct {
		name, accept, encoding, reply string
	}{
		{"identity", "", "", reply},
		{"gzip", "gzip, deflate, br, zstd", "gzip", gzipped(reply)},
	} {
		b.Run(tc.name, func(b *testing.B) {
			a, err := New(Config{}, slog.New(slog.DiscardHandler))
			if err != nil {
				b.Fatal(err)
			}
			lis := bufconn.Listen(1 << 20)
			ctx, cancel := context.WithCancel(context.Background())
			served := make(chan error, 1)
			go func() {
				served <- a.(*Adapter).serve(ctx, lis, gatewaytest.Pipeline(b, gatewaytest.Marker{Text: "MARKER-bench"}))
			}()
			defer func() {
				cancel()
				<-served
			}()
			conn, err := grpc.NewClient("passthrough:///bufnet",
				grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
				grpc.WithTransportCredentials(insecure.NewCredentials()))
			if err != nil {
				b.Fatal(err)
			}
			defer conn.Close()
			client := extprocv3.NewExternalProcessorClient(conn)
			b.SetBytes(int64(len(request) + len(tc.reply)))
			b.ReportAllocs()
			i := 0
			for b.Loop() {
				i++
				msgs := []*extprocv3.ProcessingRequest{
					reqHeaders(":method", "POST", ":path", "/v1/messages", "x-claude-code-session-id", "bench-"+strconv.Itoa(i), "accept-encoding", tc.accept),
					reqBody(request),
					respHeaders(":status", "200", "content-encoding", tc.encoding),
					respBody(tc.reply, true),
				}
				stream, err := client.Process(context.Background())
				if err != nil {
					b.Fatal(err)
				}
				for _, m := range msgs {
					if err := stream.Send(m); err != nil {
						b.Fatal(err)
					}
					if _, err := stream.Recv(); err != nil {
						b.Fatal(err)
					}
				}
				if err := stream.CloseSend(); err != nil {
					b.Fatal(err)
				}
				if _, err := stream.Recv(); !errors.Is(err, io.EOF) {
					b.Fatalf("stream end: %v", err)
				}
			}
		})
	}
}
