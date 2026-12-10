package gemini

import (
	"net/http"
	"testing"

	"github.com/asymptote-labs/agent-beacon/netproxy/internal/geminifake"
	"github.com/asymptote-labs/agent-beacon/netproxy/proxy"
)

// Whatever an uplink, a downlink or a StreamGenerate answer carries, reading them must not panic or
// grow without bound, the length frames included.
func FuzzChannel(f *testing.F) {
	f.Add([]byte(geminifake.ConfigBody(lisbon)+"&"+geminifake.PromptBody(lisbon)[len("count=1&ofs=1&"):]), []byte(geminifake.Downlink(lisbon)))
	f.Add([]byte("req0___data__=%5Bnull%2C%5B1%5D%5D"), []byte("3\n[1]2\n😀9999999999\n[[1,[[null,[null,null,null,null,null,null,[[0,0,0,[0,0,0,[]]]]]]]]]"))
	f.Fuzz(func(t *testing.T, up, down []byte) {
		a := New(Config{Sink: &sink{}})
		d := a.Open(exchange(1, http.MethodGet, ChannelHost, ChannelPath+session, "501"))
		d.Response(&http.Response{StatusCode: 200, Header: http.Header{}})
		u := a.Open(exchange(2, http.MethodPost, ChannelHost, ChannelPath+session, "501")).(proxy.Gate)
		u.Check(up)
		u.Close(nil)
		for i := 0; i < len(down); i += 7 {
			d.ResponseBody(down[i:min(i+7, len(down))])
		}
		d.Close(nil)
	})
}

func FuzzStreamGenerate(f *testing.F) {
	f.Add([]byte(geminifake.GenerateBody(lisbon)), []byte(geminifake.Generate(lisbon)))
	f.Add([]byte("f.req=%5Bnull%2C%22%5B%5B%5C%22q%5C%22%5D%5D%22%5D"), []byte(")]}'\n5\n[\"wrb.fr\",null,\"[null,[1],null,null,[[1,[2]]]]\"]"))
	f.Fuzz(func(t *testing.T, req, body []byte) {
		a := New(Config{Sink: &sink{}})
		g := a.Open(exchange(1, http.MethodPost, Host, GeneratePath, "501")).(proxy.Gate)
		if g.Check(req) != nil {
			return
		}
		g.Response(&http.Response{StatusCode: 200, Header: http.Header{}})
		for i := 0; i < len(body); i += 5 {
			g.ResponseBody(body[i:min(i+5, len(body))])
		}
		g.Close(nil)
	})
}
