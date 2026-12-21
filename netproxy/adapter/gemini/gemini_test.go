package gemini

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andybalholm/brotli"

	"github.com/asymptote-labs/agent-beacon/netproxy/adapter"
	"github.com/asymptote-labs/agent-beacon/netproxy/internal/geminifake"
	"github.com/asymptote-labs/agent-beacon/netproxy/policy"
	"github.com/asymptote-labs/agent-beacon/netproxy/proxy"
)

type sink struct {
	mu         sync.Mutex
	prompts    []adapter.Prompt
	replies    []adapter.Reply
	unrecorded []string
	order      []string
}

func (s *sink) Prompt(_ adapter.Source, p adapter.Prompt) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prompts = append(s.prompts, p)
	s.order = append(s.order, "prompt")
}
func (s *sink) Reply(_ adapter.Source, r adapter.Reply) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.replies = append(s.replies, r)
	s.order = append(s.order, "reply")
}
func (s *sink) Unrecorded(_ adapter.Source, why string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unrecorded = append(s.unrecorded, why)
}

// settle waits for the decoders' goroutines to deliver what they will.
func (s *sink) settle(t *testing.T, replies int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		n := len(s.replies)
		s.mu.Unlock()
		if n >= replies {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
}

var lisbon = geminifake.Turn{
	Conversation: "c_1111", Response: "r_2222", Candidate: "rc_3333",
	Prompt: "What is Lisbon known for?", Answer: "Lisbon is known for its hills, trams and pastéis de nata ☕ 😀.", Model: "fake model",
}

func exchange(id uint64, method, host, path, uid string) *proxy.Exchange {
	r := httptest.NewRequest(method, "https://"+host+path, nil)
	return &proxy.Exchange{ID: id, Host: host, Peer: proxy.Peer{UID: uid, Executable: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"}, Request: r}
}

const session = "?VER=8&gsessionid=gs-1&SID=sid-1&RID=1&AID=0"

// uplink sends one uplink body on a channel.
func uplink(t *testing.T, a *Adapter, uid, body string) *http.Response {
	t.Helper()
	return uplinkOn(t, a, uid, session, body)
}

// uplinkOn sends one uplink body with the given query.
func uplinkOn(t *testing.T, a *Adapter, uid, query, body string) *http.Response {
	t.Helper()
	f := a.Open(exchange(10, http.MethodPost, ChannelHost, ChannelPath+query, uid))
	gate, ok := f.(proxy.Gate)
	if !ok {
		t.Fatal("an uplink is not a gate")
	}
	if answer := gate.Check([]byte(body)); answer != nil {
		return answer
	}
	f.Response(&http.Response{StatusCode: 200, Header: http.Header{}})
	f.ResponseBody([]byte("8\n[0,0,7]"))
	f.Close(nil)
	return nil
}

// downlink opens a downlink and returns a function that streams body through it and closes it.
func downlink(t *testing.T, a *Adapter, uid, encoding string) func(body []byte, err error) {
	t.Helper()
	return downlinkOn(t, a, uid, encoding, session)
}

// downlinkOn opens a downlink with the given query.
func downlinkOn(t *testing.T, a *Adapter, uid, encoding, query string) func(body []byte, err error) {
	t.Helper()
	f := a.Open(exchange(11, http.MethodGet, ChannelHost, ChannelPath+query+"&TYPE=xmlhttp", uid))
	if f == nil {
		t.Fatal("the downlink is not read")
	}
	h := http.Header{"Content-Type": {"text/plain; charset=utf-8"}}
	if encoding != "" {
		h.Set("Content-Encoding", encoding)
	}
	f.Response(&http.Response{StatusCode: 200, Header: h})
	return func(body []byte, err error) {
		for len(body) > 0 {
			n := min(11, len(body))
			f.ResponseBody(body[:n])
			body = body[n:]
		}
		f.Close(err)
	}
}

// A prompt sent on a channel's uplink is recorded once its reply names the turn, before the reply,
// and the reply once its text is final; nothing the traffic marks never-recorded reaches either.
func TestAProcessSessionTurnIsRecorded(t *testing.T) {
	s := &sink{}
	a := New(Config{Sink: s})
	stream := downlink(t, a, "501", "gzip")
	uplink(t, a, "501", geminifake.ConfigBody(lisbon))
	uplink(t, a, "501", geminifake.PromptBody(lisbon))
	stream(gz(geminifake.Downlink(lisbon)), nil)
	s.settle(t, 1)
	if len(s.prompts) != 1 || len(s.replies) != 1 || len(s.unrecorded) != 0 || strings.Join(s.order, ",") != "prompt,reply" {
		t.Fatalf("prompts %+v replies %+v unrecorded %v order %v", s.prompts, s.replies, s.unrecorded, s.order)
	}
	p, r := s.prompts[0], s.replies[0]
	if p.Text != lisbon.Prompt || p.Conversation != "c_1111" || p.ID != "r_2222" || p.Model != "" {
		t.Fatalf("prompt %+v", p)
	}
	if r.Text != lisbon.Answer || r.Conversation != "c_1111" || r.Prompt != "r_2222" || r.ID != "rc_3333" || r.Model != "fake model" {
		t.Fatalf("reply %+v", r)
	}
	b, _ := json.Marshal([]any{p, r})
	if bytes.Contains(b, []byte(geminifake.Never)) || bytes.Contains(b, []byte(geminifake.ModelHeader)) {
		t.Fatalf("something that must never be recorded was read: %s", b)
	}
}

// A turn that continues a conversation names it in its configuration, so its prompt is recorded
// under that conversation even when no reply comes.
func TestAPromptWithNoReplyIsRecordedWhenTheChannelCloses(t *testing.T) {
	s := &sink{}
	a := New(Config{Sink: s})
	stream := downlink(t, a, "501", "")
	turn := lisbon
	turn.Continues = true
	uplink(t, a, "501", geminifake.ConfigBody(turn))
	uplink(t, a, "501", geminifake.PromptBody(turn))
	stream([]byte("14\n[[1,[\"noop\"]]]"), nil)
	s.settle(t, 0)
	if len(s.prompts) != 1 || s.prompts[0].Conversation != "c_1111" || s.prompts[0].ID != "" || len(s.replies) != 0 {
		t.Fatalf("prompts %+v replies %+v", s.prompts, s.replies)
	}
}

// A client resends a failed uplink with the same ofs; its prompt is recorded once.
func TestAResentUplinkRecordsItsPromptOnce(t *testing.T) {
	s := &sink{}
	a := New(Config{Sink: s})
	stream := downlink(t, a, "501", "")
	uplink(t, a, "501", geminifake.ConfigBody(lisbon))
	uplink(t, a, "501", geminifake.PromptBody(lisbon))
	uplink(t, a, "501", geminifake.PromptBody(lisbon))
	stream([]byte(geminifake.Downlink(lisbon)), nil)
	s.settle(t, 1)
	if len(s.prompts) != 1 || len(s.replies) != 1 || s.prompts[0].ID != "r_2222" {
		t.Fatalf("prompts %+v replies %+v", s.prompts, s.replies)
	}
}

// A new WebChannel on the same gsessionid numbers its messages from 0 again; its prompt is not
// mistaken for a resend of the last WebChannel's, while a resend within one still is.
func TestANewChannelOnTheSameSessionNumbersItsMessagesAgain(t *testing.T) {
	s := &sink{}
	a := New(Config{Sink: s})
	porto := lisbon
	porto.Response, porto.Candidate, porto.Prompt, porto.Answer = "r_4444", "rc_5555", "And Porto?", "Porto is known for port wine."
	for i, turn := range []geminifake.Turn{lisbon, porto} {
		query := "?VER=8&gsessionid=gs-1&SID=sid-" + itoa(i+1) + "&RID=1&AID=0"
		stream := downlinkOn(t, a, "501", "", query)
		uplinkOn(t, a, "501", query, geminifake.ConfigBody(turn))
		uplinkOn(t, a, "501", query, geminifake.PromptBody(turn))
		uplinkOn(t, a, "501", query, geminifake.PromptBody(turn))
		stream([]byte(geminifake.Downlink(turn)), nil)
		s.settle(t, i+1)
	}
	if len(s.prompts) != 2 || len(s.replies) != 2 || s.prompts[1].Text != "And Porto?" || s.replies[1].Text != "Porto is known for port wine." {
		t.Fatalf("prompts %+v replies %+v", s.prompts, s.replies)
	}
}

// A prompt that rides a WebChannel's handshake (no SID yet) leaves nothing that would make the next
// WebChannel's prompt read as a resend, and the same words asked again after the resend window are
// a new prompt.
func TestPromptsOnHandshakesAreEachRecorded(t *testing.T) {
	s := &sink{}
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	a := New(Config{Sink: s, Now: func() time.Time { return now }})
	porto := lisbon
	porto.Response, porto.Candidate, porto.Prompt, porto.Answer = "r_4444", "rc_5555", "And Porto?", "Porto is known for port wine."
	again := lisbon
	again.Response, again.Candidate = "r_6666", "rc_7777"
	for i, turn := range []geminifake.Turn{lisbon, porto, again} {
		handshake := "?VER=8&gsessionid=gs-1&RID=" + itoa(500+i) + "&CVER=22"
		stream := downlinkOn(t, a, "501", "", "?VER=8&gsessionid=gs-1&SID=sid-"+itoa(i+1)+"&RID=rpc&AID=0")
		uplinkOn(t, a, "501", handshake, geminifake.ConfigBody(turn))
		uplinkOn(t, a, "501", handshake, geminifake.PromptBody(turn))
		stream([]byte(geminifake.Downlink(turn)), nil)
		s.settle(t, i+1)
		now = now.Add(3 * time.Minute)
	}
	if len(s.prompts) != 3 || len(s.replies) != 3 || s.prompts[1].Text != "And Porto?" || s.prompts[2].Text != lisbon.Prompt {
		t.Fatalf("prompts %+v replies %+v", s.prompts, s.replies)
	}
}

// A client resends a failed uplink under a new RID, on the same WebChannel at the same ofs; its
// prompt is recorded once.
func TestAResendUnderANewRIDRecordsItsPromptOnce(t *testing.T) {
	s := &sink{}
	a := New(Config{Sink: s})
	stream := downlink(t, a, "501", "")
	uplinkOn(t, a, "501", "?VER=8&gsessionid=gs-1&SID=sid-1&RID=11&AID=0", geminifake.ConfigBody(lisbon))
	uplinkOn(t, a, "501", "?VER=8&gsessionid=gs-1&SID=sid-1&RID=12&AID=0", geminifake.PromptBody(lisbon))
	uplinkOn(t, a, "501", "?VER=8&gsessionid=gs-1&SID=sid-1&RID=13&AID=0", geminifake.PromptBody(lisbon))
	stream([]byte(geminifake.Downlink(lisbon)), nil)
	s.settle(t, 1)
	if len(s.prompts) != 1 || len(s.replies) != 1 {
		t.Fatalf("prompts %+v replies %+v", s.prompts, s.replies)
	}
}

// The same words sent twice ("continue"), each on its own WebChannel with its own RID, are two
// turns, however soon the second follows.
func TestTheSamePromptTwiceIsTwoTurns(t *testing.T) {
	s := &sink{}
	a := New(Config{Sink: s})
	again := lisbon
	again.Response, again.Candidate = "r_6666", "rc_7777"
	for i, turn := range []geminifake.Turn{lisbon, again} {
		query := "?VER=8&gsessionid=gs-1&SID=sid-" + itoa(i+1) + "&RID=" + itoa(10000*(i+1)) + "&AID=0"
		stream := downlinkOn(t, a, "501", "", query)
		uplinkOn(t, a, "501", query, geminifake.ConfigBody(turn))
		uplinkOn(t, a, "501", query, geminifake.PromptBody(turn))
		stream([]byte(geminifake.Downlink(turn)), nil)
		s.settle(t, i+1)
	}
	if len(s.prompts) != 2 || len(s.replies) != 2 || s.prompts[1].ID != "r_6666" {
		t.Fatalf("prompts %+v replies %+v", s.prompts, s.replies)
	}
}

// A turn whose conversation nothing names gets one made-up conversation, for its prompt and its
// reply both, so the two still pair.
func TestATurnWithNoConversationKeepsItsPromptAndReplyTogether(t *testing.T) {
	s := &sink{}
	a := New(Config{Sink: s})
	stream := downlink(t, a, "501", "")
	turn := lisbon
	turn.Conversation = ""
	uplink(t, a, "501", geminifake.PromptBody(turn))
	stream([]byte(geminifake.Downlink(turn)), nil)
	s.settle(t, 1)
	if len(s.prompts) != 1 || len(s.replies) != 1 {
		t.Fatalf("prompts %+v replies %+v", s.prompts, s.replies)
	}
	if c := s.prompts[0].Conversation; !strings.HasPrefix(c, "gemini-unknown-") || s.replies[0].Conversation != c {
		t.Fatalf("prompt conversation %q, reply conversation %q", c, s.replies[0].Conversation)
	}
}

// A reply is reported only when its text is final, and only for a prompt this Mac sent: a
// downlink of another account, or one whose prompt was never seen, reports nothing.
func TestOnlyFinalRepliesToPromptsSentHereAreReported(t *testing.T) {
	s := &sink{}
	a := New(Config{Sink: s})
	d := geminifake.Downlink(lisbon)
	cut := d[:strings.LastIndex(d, "\n")] // ends before the final frames have all arrived
	cut = cut[:strings.LastIndex(cut[:len(cut)-1], "\n")]
	stream := downlink(t, a, "501", "")
	uplink(t, a, "501", geminifake.PromptBody(lisbon))
	stream([]byte(cut[:len(cut)/2]), proxy.ErrIncomplete)

	other := downlink(t, a, "502", "")
	uplink(t, a, "501", geminifake.PromptBody(lisbon))
	other([]byte(d), nil)
	s.settle(t, 0)
	if len(s.replies) != 0 {
		t.Fatalf("replies %+v", s.replies)
	}
}

type denyAll struct{}

func (denyAll) Decide(context.Context, policy.Request) policy.Decision {
	return policy.Decision{Deny: true, Reason: "no"}
}

func TestARefusedPromptIsAnsweredAndRecorded(t *testing.T) {
	s := &sink{}
	a := New(Config{Sink: s, Policy: denyAll{}})
	uplink(t, a, "501", geminifake.ConfigBody(lisbon))
	answer := uplink(t, a, "501", geminifake.PromptBody(lisbon))
	if answer == nil || answer.StatusCode != http.StatusForbidden || len(s.prompts) != 1 || s.prompts[0].Text != lisbon.Prompt {
		t.Fatalf("answer %+v prompts %+v", answer, s.prompts)
	}
}

func TestUnreadableTrafficIsReported(t *testing.T) {
	s := &sink{}
	a := New(Config{Sink: s})
	uplink(t, a, "501", "count=1&ofs=0&req0___data__=%%%")
	uplink(t, a, "501", "count=1&ofs=0&req0___data__=bm90IHByb3RvYnVm") // base64 of "not protobuf"
	stream := downlink(t, a, "501", "")
	stream([]byte("12\nnot json at all"), nil)
	s.settle(t, 0)
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.Join(s.unrecorded, ",") != "unreadable,unreadable,unreadable" {
		t.Fatalf("unrecorded %v", s.unrecorded)
	}
}

func TestOnlyTheChatCallsAreRead(t *testing.T) {
	s := &sink{}
	a := New(Config{Sink: s})
	for _, c := range []struct{ method, host, path string }{
		{http.MethodPost, ChannelHost, ChannelPath + "?VER=8&RID=1"}, // the handshake
		{http.MethodGet, Host, GeneratePath},
		{http.MethodPost, Host, "/_/BardChatUi/data/batchexecute"},
		{http.MethodPost, ChannelHost, "/v1/other" + session},
	} {
		if a.Open(exchange(1, c.method, c.host, c.path, "501")) != nil {
			t.Errorf("%s %s%s is read", c.method, c.host, c.path)
		}
	}
	if a.Open(exchange(1, http.MethodPost, Host, "/u/1"+GeneratePath, "501")) == nil {
		t.Error("a second account's StreamGenerate is not read")
	}
	if len(s.unrecorded) != 0 {
		t.Fatalf("handshake or non-chat calls should not emit unrecorded: %v", s.unrecorded)
	}
	// Unidentified peers (empty UID) must not be merged onto a shared WebChannel, and must report
	// proxy.chat_unrecorded rather than silently dropping turns.
	if a.Open(exchange(1, http.MethodPost, ChannelHost, ChannelPath+session, "")) != nil {
		t.Error("unidentified peer uplink opened a shared WebChannel")
	}
	if a.Open(exchange(1, http.MethodGet, ChannelHost, ChannelPath+session, "")) != nil {
		t.Error("unidentified peer downlink opened a shared WebChannel")
	}
	if len(s.unrecorded) != 2 || s.unrecorded[0] != adapter.WhyUnreadable || s.unrecorded[1] != adapter.WhyUnreadable {
		t.Fatalf("unidentified peer unrecorded = %v, want [%s %s]", s.unrecorded, adapter.WhyUnreadable, adapter.WhyUnreadable)
	}
}

// generate runs one StreamGenerate exchange.
func generate(t *testing.T, a *Adapter, form, encoding string, body []byte, err error) {
	t.Helper()
	f := a.Open(exchange(20, http.MethodPost, Host, GeneratePath+"?bl=x&rt=c", "501"))
	gate, ok := f.(proxy.Gate)
	if !ok {
		t.Fatal("StreamGenerate is not a gate")
	}
	if gate.Check([]byte(form)) != nil {
		return
	}
	h := http.Header{"Content-Type": {"application/json; charset=utf-8"}}
	if encoding != "" {
		h.Set("Content-Encoding", encoding)
	}
	f.Response(&http.Response{StatusCode: 200, Header: h})
	for len(body) > 0 {
		n := min(7, len(body))
		f.ResponseBody(body[:n])
		body = body[n:]
	}
	f.Close(err)
}

// A StreamGenerate turn, brotli-compressed as gemini.google.com sends it, is recorded with its
// multi-byte answer intact.
func TestAStreamGenerateTurnIsRecorded(t *testing.T) {
	s := &sink{}
	a := New(Config{Sink: s})
	var buf bytes.Buffer
	bw := brotli.NewWriter(&buf)
	bw.Write([]byte(geminifake.Generate(lisbon)))
	bw.Close()
	generate(t, a, geminifake.GenerateBody(lisbon), "br", buf.Bytes(), nil)
	s.settle(t, 1)
	if len(s.prompts) != 1 || len(s.replies) != 1 || len(s.unrecorded) != 0 || strings.Join(s.order, ",") != "prompt,reply" {
		t.Fatalf("prompts %+v replies %+v unrecorded %v", s.prompts, s.replies, s.unrecorded)
	}
	p, r := s.prompts[0], s.replies[0]
	if p.Text != lisbon.Prompt || p.Conversation != "c_1111" || p.ID != "r_2222" {
		t.Fatalf("prompt %+v", p)
	}
	if r.Text != lisbon.Answer || r.ID != "rc_3333" || r.Prompt != "r_2222" || r.Model != "fake model" {
		t.Fatalf("reply %+v", r)
	}
	if b, _ := json.Marshal([]any{p, r}); bytes.Contains(b, []byte(geminifake.Never)) {
		t.Fatalf("something that must never be recorded was read: %s", b)
	}
}

func TestFramesCountUTF16Units(t *testing.T) {
	payloads := []string{`["Café ☕ 😀"]`, `[1]`, `["x"]`}
	var b strings.Builder
	b.WriteString(")]}'\n")
	for _, p := range payloads {
		b.WriteString("\n" + itoa(len(utf16Units(p))) + "\n" + p)
	}
	whole := []byte(b.String())
	for _, size := range []int{1, 2, 3, 5, len(whole)} {
		var got []string
		f := frames{count: countPayload}
		for i := 0; i < len(whole); i += size {
			f.feed(whole[i:min(i+size, len(whole))], func(p []byte) { got = append(got, string(p)) })
		}
		if strings.Join(got, "|") != strings.Join(payloads, "|") {
			t.Errorf("pieces of %d: %q", size, got)
		}
	}
	// A frame miscounted, or text that is no frame, is skipped and the next frame read.
	var got []string
	f := frames{count: countPayload}
	skipped := f.feed([]byte("3\n[12345]\ngarbage\n3\n[1]"), func(p []byte) { got = append(got, string(p)) })
	if strings.Join(got, "|") != "[12|[1]" || skipped == 0 {
		t.Errorf("got %q, skipped %d", got, skipped)
	}
	// A count that ends inside a character is a miscounted frame.
	f = frames{count: countPayload}
	got = nil
	if skipped := f.feed([]byte("1\n😀x\n3\n[2]"), func(p []byte) { got = append(got, string(p)) }); skipped == 0 || strings.Join(got, "|") != "[2]" {
		t.Errorf("split surrogate: got %q skipped %d", got, skipped)
	}
}

// A buffer of only digits and stray carriage returns is unreadable but never stalls the reader:
// each skip drops at least a byte, so feed returns.
func TestFramesNeverSpinOnDigitsAndCarriageReturns(t *testing.T) {
	for _, input := range []string{"1\r2", "5\r\r", "123\r\r\r9", "\r1\r\r2\r3", "99999\r99999\r"} {
		done := make(chan struct{})
		go func() {
			defer close(done)
			f := frames{count: countPayload}
			f.feed([]byte(input), func([]byte) {})
			f.feed([]byte("3\n[1]"), func([]byte) {})
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("feed(%q) did not return", input)
		}
	}
	// The reader still finds the frame after the unreadable text. (Trailing digits are kept, since
	// they may begin the next length line, so the unreadable text here ends in a carriage return.)
	var got []string
	f := frames{count: countPayload}
	f.feed([]byte("5\r\r"), func(p []byte) { got = append(got, string(p)) })
	f.feed([]byte("\n3\n[1]"), func(p []byte) { got = append(got, string(p)) })
	if strings.Join(got, "|") != "[1]" {
		t.Errorf("after unreadable text: got %q", got)
	}
}

func utf16Units(s string) []uint16 {
	var out []uint16
	for _, r := range s {
		if r >= 0x10000 {
			out = append(out, 0, 0)
		} else {
			out = append(out, 0)
		}
	}
	return out
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func gz(s string) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write([]byte(s))
	zw.Close()
	return buf.Bytes()
}

// The browser extension's Gemini fixtures (synthetic, in the JSPB form it was written against) read
// here as the extension reads them.
func TestTheExtensionsFixturesReadTheSame(t *testing.T) {
	dir := filepath.Join("..", "..", "..", "browser-extension", "fixtures", "gemini")
	if _, err := os.Stat(dir); err != nil {
		t.Skip("the browser extension's fixtures are not here")
	}
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, name+".sse"))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	prompt := geminifake.GenerateBody(geminifake.Turn{Prompt: "What is the capital of France?"})
	for name, want := range map[string]string{"simple-turn": "Paris.", "multi-byte": "Café ☕ 😀 — déjà vu."} {
		s := &sink{}
		generate(t, New(Config{Sink: s}), prompt, "", read(name), nil)
		s.settle(t, 1)
		if len(s.replies) != 1 || s.replies[0].Text != want || len(s.unrecorded) != 0 {
			t.Errorf("%s: replies %+v unrecorded %v", name, s.replies, s.unrecorded)
		}
		if name == "simple-turn" && (s.replies[0].Conversation != "c_simple" || s.replies[0].Model != "route-gemini-3-pro" || s.prompts[0].Conversation != "c_simple") {
			t.Errorf("simple-turn: %+v %+v", s.prompts, s.replies)
		}
	}
	s := &sink{}
	generate(t, New(Config{Sink: s}), prompt, "", read("aborted"), proxy.ErrIncomplete)
	s.settle(t, 0)
	if len(s.prompts) != 1 || len(s.replies) != 0 {
		t.Errorf("aborted: prompts %+v replies %+v", s.prompts, s.replies)
	}

	s = &sink{}
	a := New(Config{Sink: s})
	stream := downlink(t, a, "501", "")
	// Each uplink's messages are numbered from its ofs, as a WebChannel client numbers them.
	for i, q := range []string{"First question?", "Second question?"} {
		data, _ := json.Marshal([]any{nil, []any{1, nil, nil, nil, nil, nil, nil, nil, []any{q}}})
		uplink(t, a, "501", "count=1&ofs="+itoa(i+1)+"&req0___data__="+url.QueryEscape(string(data)))
	}
	stream(read("process-session-two-replies"), nil)
	s.settle(t, 2)
	if len(s.replies) != 2 || s.replies[0].Text != "First reply." || s.replies[1].Text != "Second reply." ||
		s.prompts[0].Text != "First question?" || s.prompts[1].Text != "Second question?" || s.replies[1].Conversation != "c_channel" {
		t.Errorf("processSession: prompts %+v replies %+v unrecorded %v", s.prompts, s.replies, s.unrecorded)
	}
}
