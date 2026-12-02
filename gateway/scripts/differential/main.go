// Command differential compares how beacon-gateway's codecs read a request with how the providers
// read it. See README.md.
//
//	go run ./scripts/differential calls   > scripts/differential/out/calls.json
//	modal run scripts/differential/provider_app.py::run --calls ... --out scripts/differential/out/provider.json
//	go run ./scripts/differential compare scripts/differential/out/provider.json
package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"unicode/utf16"

	"github.com/asymptote-labs/agent-beacon/gateway/llm"
	"github.com/asymptote-labs/agent-beacon/gateway/llm/codec"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: differential calls | compare <provider.json>")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "calls":
		err = writeCalls()
	case "compare":
		if len(os.Args) != 3 {
			err = fmt.Errorf("compare needs the provider results file")
			break
		}
		err = compare(os.Args[2])
	case "streams":
		if len(os.Args) != 3 {
			err = fmt.Errorf("streams needs the SDK readings file (sdk_streams.py)")
			break
		}
		err = compareStreams(os.Args[2])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "differential:", err)
		os.Exit(1)
	}
}

// call is one request the Modal app sends.
type call struct {
	ID       string  `json:"id"`
	Provider string  `json:"provider"`
	Method   string  `json:"method"`
	Path     string  `json:"path"`
	Body     *string `json:"body"`
	Encoding string  `json:"encoding,omitempty"`
}

// result is what the Modal app returns for a call.
type result struct {
	ID          string `json:"id"`
	Status      int    `json:"status"`
	SSE         bool   `json:"sse"`
	InputTokens *int   `json:"input_tokens"`
	Prompt      *int   `json:"prompt_tokens"`
	Text        string `json:"text"`
	ErrorType   any    `json:"error_type"`
	Error       string `json:"error"`
}

func (r result) ok() bool { return r.Status >= 200 && r.Status < 300 }

func (r result) tokens() (int, bool) {
	switch {
	case r.InputTokens != nil:
		return *r.InputTokens, true
	case r.Prompt != nil:
		return *r.Prompt, true
	}
	return 0, false
}

func provider(p llm.Protocol) string {
	if p == llm.AnthropicMessages {
		return "anthropic"
	}
	return "openai"
}

func apiPath(v variant) string {
	switch {
	case v.Endpoint == endpointPath:
		return v.Path
	case v.Proto == llm.AnthropicMessages && v.Endpoint == endpointCount:
		return "/v1/messages/count_tokens"
	case v.Proto == llm.AnthropicMessages:
		return "/v1/messages"
	case v.Proto == llm.OpenAIChat:
		return "/v1/chat/completions"
	case v.Endpoint == endpointCount:
		return "/v1/responses/input_tokens"
	}
	return "/v1/responses"
}

// newCall names a call by what it sends, so a body shared by variants is sent once.
func newCall(v variant, body, encoding string) call {
	path := apiPath(v)
	if v.Endpoint == endpointPath {
		body = "{}"
	}
	h := sha256.Sum256([]byte(path + "\x00" + encoding + "\x00" + body))
	return call{ID: hex.EncodeToString(h[:8]), Provider: provider(v.Proto), Method: "POST", Path: path, Body: &body, Encoding: encoding}
}

func writeCalls() error {
	var calls []call
	seen := map[string]bool{}
	add := func(c call) {
		if !seen[c.ID] {
			seen[c.ID] = true
			calls = append(calls, c)
		}
	}
	for _, v := range allVariants() {
		add(newCall(v, v.Body, v.Encoding))
		for _, r := range v.Readings {
			if r.Body != "" {
				add(newCall(v, r.Body, ""))
			}
		}
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	return enc.Encode(calls)
}

// encode encodes a body as Python's str.encode would.
func encode(s, encoding string) []byte {
	switch encoding {
	case "utf-16", "utf-16-le":
		var b []byte
		if encoding == "utf-16" {
			b = []byte{0xff, 0xfe}
		}
		for _, u := range utf16.Encode([]rune(s)) {
			b = binary.LittleEndian.AppendUint16(b, u)
		}
		return b
	case "utf-32":
		b := []byte{0xff, 0xfe, 0, 0}
		for _, r := range s {
			b = binary.LittleEndian.AppendUint32(b, uint32(r))
		}
		return b
	}
	return []byte(s)
}

// row is one variant's comparison.
type row struct {
	Proto, ID, Accepted, Provider, Codec, Verdict, Note string
}

func compare(file string) error {
	raw, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	var results []result
	if err := json.Unmarshal(raw, &results); err != nil {
		return err
	}
	byID := map[string]result{}
	for _, r := range results {
		byID[r.ID] = r
	}
	var rows []row
	for _, v := range allVariants() {
		r, ok := byID[newCall(v, v.Body, v.Encoding).ID]
		if !ok {
			return fmt.Errorf("no provider result for %s %q", v.Proto, v.ID)
		}
		rows = append(rows, judge(v, r, byID))
	}
	fmt.Println("| protocol | variant | provider accepts | provider reads | codec reads | verdict |")
	fmt.Println("|---|---|---|---|---|---|")
	for _, r := range rows {
		fmt.Printf("| %s | `%s` | %s | %s | %s | %s |\n", r.Proto, strings.ReplaceAll(r.ID, "|", `\|`), r.Accepted, r.Provider, r.Codec, r.Verdict)
	}
	counts := map[string]int{}
	for _, r := range rows {
		counts[strings.Fields(r.Verdict)[0]]++
	}
	fmt.Fprintln(os.Stderr, "verdicts:", counts)
	return nil
}

func judge(v variant, r result, byID map[string]result) row {
	out := row{Proto: string(v.Proto), ID: v.ID}
	if r.ok() {
		out.Accepted = "yes"
	} else {
		out.Accepted = fmt.Sprintf("no (%d %v: %s)", r.Status, r.ErrorType, oneLine(r.Error, 90))
	}
	if r.Status == 429 && fmt.Sprint(r.ErrorType) == "insufficient_quota" {
		// Chat checks quota before it validates a body; Responses validates first, so its 429
		// says the body was accepted.
		out.Accepted, out.Provider, out.Verdict = "untested (no quota)", "-", "untested"
		if v.Proto == llm.OpenAIResponses {
			out.Accepted, out.Verdict = "yes (validated; no quota to run)", "ok (accepted)"
		}
		if req, err := codec.DecodeRequest(v.Proto, encode(v.Body, v.Encoding)); err != nil {
			out.Codec = "error: " + oneLine(err.Error(), 80)
		} else {
			out.Codec = codecReading(v, req)
		}
		return out
	}
	if v.Endpoint == endpointPath {
		// A model route answers an empty object with a 400 naming a missing field, or redirects
		// to its canonical path (307); 404 is no route, anything else another resource's route.
		routed := r.Status == 400 || r.Status == 307
		got := codec.Detect(v.Path)
		out.Accepted = fmt.Sprintf("%d", r.Status)
		out.Provider = "model call"
		switch {
		case r.Status == 404:
			out.Provider = "no route"
		case !routed:
			out.Provider = fmt.Sprintf("other route (%s)", oneLine(r.Error, 40))
		}
		out.Codec = string(got)
		if got == "" {
			out.Codec = "not a model call"
		}
		switch {
		case routed && got == "":
			out.Verdict = "MISSED"
		case !routed && got != "":
			out.Verdict = "ok (over-reads)"
		default:
			out.Verdict = "ok"
		}
		return out
	}
	req, decErr := codec.DecodeRequest(v.Proto, encode(v.Body, v.Encoding))
	if decErr != nil {
		out.Codec = "error: " + oneLine(decErr.Error(), 80)
	}
	if v.Endpoint == endpointGenerate {
		out.Provider = map[bool]string{true: "streams", false: "JSON reply"}[r.SSE]
		if !r.ok() {
			out.Provider = "-"
		}
		if decErr == nil {
			out.Codec = fmt.Sprintf("stream=%v", req.Stream)
		}
		switch {
		case !r.ok():
			out.Verdict = "rejected"
		case decErr != nil:
			out.Verdict = "UNREADABLE"
		default:
			out.Verdict = "ok"
		}
		return out
	}
	tokens, _ := r.tokens()
	var provReads []reading
	if r.ok() {
		for _, rd := range v.Readings {
			if rd.Body == "" {
				continue
			}
			ref, ok := byID[newCall(v, rd.Body, "").ID]
			if t, has := ref.tokens(); ok && ref.ok() && has && t == tokens {
				provReads = append(provReads, rd)
			}
		}
		// A reading with no reference body is the only one the variant has: accepting the body
		// is reading it so.
		if len(provReads) == 0 && len(v.Readings) == 1 && v.Readings[0].Body == "" {
			provReads = v.Readings
		}
		var names []string
		for _, rd := range provReads {
			names = append(names, rd.Name)
		}
		out.Provider = strings.Join(names, ", ")
		if len(names) == 0 {
			out.Provider = "none of the readings"
		}
		if _, has := r.tokens(); has {
			out.Provider += fmt.Sprintf(" [%d]", tokens)
		}
	} else {
		out.Provider = "-"
	}
	if decErr == nil {
		out.Codec = codecReading(v, req)
	}
	switch {
	case !r.ok():
		out.Verdict = "rejected"
		if decErr == nil {
			out.Verdict = "rejected (codec reads it)"
		}
	case decErr != nil:
		out.Verdict = "UNREADABLE"
	case len(provReads) == 0:
		out.Verdict = "UNKNOWN provider reading"
	default:
		out.Verdict = "ok"
		for _, rd := range provReads {
			if !codecHas(req, rd.Marker) {
				out.Verdict = "MISREAD"
			}
		}
	}
	return out
}

// codecReading names the readings whose markers the codec recorded.
func codecReading(v variant, req *llm.Request) string {
	if v.Endpoint == endpointGenerate {
		return fmt.Sprintf("stream=%v", req.Stream)
	}
	var names []string
	for _, rd := range v.Readings {
		if codecHas(req, rd.Marker) {
			names = append(names, rd.Name)
		}
	}
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
}

// codecHas reports whether what the codec recorded holds a reading's marker: words that must all
// appear in some message ("A+B" for both), or "role=<role>" for a message of that role holding
// the first marker. An empty marker is a reading that adds nothing (an ignored member).
func codecHas(req *llm.Request, marker string) bool {
	if marker == "" {
		return true
	}
	if role, ok := strings.CutPrefix(marker, "role="); ok {
		for _, m := range req.Messages {
			if string(m.Role) == role && strings.Contains(partsText(m.Parts), mA) {
				return true
			}
		}
		return false
	}
	all := requestText(req)
	for _, w := range strings.Split(marker, "+") {
		if !strings.Contains(all, strings.Fields(w)[0]) {
			return false
		}
	}
	return true
}

func requestText(req *llm.Request) string {
	var b strings.Builder
	for _, m := range req.Messages {
		b.WriteString(partsText(m.Parts))
	}
	for _, t := range req.Tools {
		b.WriteString(t.Name + " " + t.Description + " " + string(t.Parameters) + "\n")
	}
	return b.String()
}

func partsText(parts []llm.Part) string {
	var b strings.Builder
	for _, p := range parts {
		b.WriteString(p.Text + "\n")
		if p.Media != nil {
			b.WriteString(p.Media.URL + p.Media.Data + "\n")
		}
		if p.Call != nil {
			b.WriteString(p.Call.Name + " " + p.Call.Arguments + "\n")
		}
		if p.Result != nil {
			b.WriteString(partsText(p.Result.Parts))
		}
	}
	return b.String()
}

func oneLine(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	s = strings.ReplaceAll(s, "|", "/")
	if len(s) > n {
		s = s[:n] + "…"
	}
	return s
}
