package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/asymptote-labs/agent-beacon/gateway/llm"
	"github.com/asymptote-labs/agent-beacon/gateway/llm/codec"
)

// sdkFixture is one stream as sdk_streams.py and sdk_streams.mjs read it with the official
// Python and TypeScript SDKs.
type sdkFixture struct {
	Name       string       `json:"name"`
	Protocol   llm.Protocol `json:"protocol"`
	SDK        *sdkReading  `json:"sdk"`
	SDKError   string       `json:"sdk_error"`
	TSSDK      *sdkReading  `json:"ts_sdk"`
	TSSDKError string       `json:"ts_sdk_error"`
	// Responses only: the items of output_item.done events (what Codex acts on), and the text
	// and arguments deltas, joined per output item (what a client shows as it streams).
	DoneItems *sdkReading `json:"done_items"`
	Deltas    *sdkReading `json:"deltas"`
}

type sdkReading struct {
	Texts []any     `json:"texts"` // strings; Chat content parts arrive as a list
	Calls []sdkCall `json:"calls"`
}

type sdkCall struct {
	ID, Name, Arguments string
}

// compareStreams decodes each fixture stream with the codec and checks that every text and call
// a client reading holds is recorded.
func compareStreams(file string) error {
	raw, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	var fixtures []sdkFixture
	if err := json.Unmarshal(raw, &fixtures); err != nil {
		return err
	}
	dir := filepath.Join(filepath.Dir(file), "streams")
	fmt.Println("| protocol | stream | client reading | codec records | verdict |")
	fmt.Println("|---|---|---|---|---|")
	counts := map[string]int{}
	for _, f := range fixtures {
		body, err := os.ReadFile(filepath.Join(dir, f.Name+".sse"))
		if err != nil {
			return err
		}
		resp, decErr := codec.DecodeResponse(f.Protocol, body)
		got := "error: " + oneLine(fmt.Sprint(decErr), 60)
		if decErr == nil {
			got = describeParts(resp.Parts)
		}
		readings := []struct {
			name string
			r    *sdkReading
		}{{"Python SDK", f.SDK}, {"TS SDK", f.TSSDK}, {"done items", f.DoneItems}, {"deltas", f.Deltas}}
		var want []string
		verdict := "ok"
		for _, rd := range readings {
			if rd.r == nil {
				continue
			}
			want = append(want, rd.name+": "+describeReading(rd.r))
			if decErr != nil || !covers(resp.Parts, rd.r, rd.name == "deltas") {
				verdict = "MISREAD (" + rd.name + ")"
			}
		}
		if f.SDKError != "" {
			want = append(want, "Python SDK raises "+oneLine(f.SDKError, 50))
		}
		if f.TSSDKError != "" {
			want = append(want, "TS SDK raises "+oneLine(f.TSSDKError, 50))
		}
		if note, ok := deliberate[f.Name]; ok && verdict != "ok" {
			verdict = "deliberate: " + note
		}
		counts[strings.Fields(verdict)[0]]++
		fmt.Printf("| %s | `%s` | %s | %s | %s |\n", f.Protocol, f.Name, strings.Join(want, "; "), got, verdict)
	}
	fmt.Fprintln(os.Stderr, "verdicts:", counts)
	return nil
}

// deliberate are the readings the codec does not record on purpose.
var deliberate = map[string]string{
	"c_id_name_repeated": `openai-python joins a name resent with every fragment ("bashbash"), naming no tool a client can run; the call is recorded under the name (codec.callName)`,
}

func describeReading(r *sdkReading) string {
	var s []string
	for _, t := range r.Texts {
		s = append(s, fmt.Sprintf("%q", textOf(t)))
	}
	for _, c := range r.Calls {
		s = append(s, fmt.Sprintf("%s(%s)", c.Name, c.Arguments))
	}
	if len(s) == 0 {
		return "nothing"
	}
	return strings.ReplaceAll(strings.Join(s, ", "), "|", `\|`)
}

func describeParts(parts []llm.Part) string {
	var s []string
	for _, p := range parts {
		switch {
		case p.Call != nil:
			s = append(s, fmt.Sprintf("%s(%s)", p.Call.Name, p.Call.Arguments))
		case p.Text != "":
			s = append(s, fmt.Sprintf("%q", p.Text))
		}
	}
	if len(s) == 0 {
		return "nothing"
	}
	return strings.ReplaceAll(strings.Join(s, ", "), "|", `\|`)
}

func textOf(t any) string {
	switch t := t.(type) {
	case string:
		return t
	case []any:
		var b strings.Builder
		for _, p := range t {
			if m, ok := p.(map[string]any); ok {
				s, _ := m["text"].(string)
				b.WriteString(s)
			}
		}
		return b.String()
	}
	return fmt.Sprint(t)
}

// covers reports whether parts record every text and call of r: a text inside some text part, a
// call with the same name and arguments. Deltas carry arguments as text: those may be recorded
// either as text or as some call's arguments.
func covers(parts []llm.Part, r *sdkReading, deltas bool) bool {
	for _, t := range r.Texts {
		want := textOf(t)
		found := want == ""
		for _, p := range parts {
			if p.Text != "" && strings.Contains(p.Text, want) || deltas && p.Call != nil && strings.Contains(p.Call.Arguments, want) {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	for _, c := range r.Calls {
		found := false
		for _, p := range parts {
			if p.Call != nil && p.Call.Name == c.Name && sameJSON(p.Call.Arguments, c.Arguments) {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func sameJSON(a, b string) bool {
	var x, y bytes.Buffer
	if json.Compact(&x, []byte(a)) != nil || json.Compact(&y, []byte(b)) != nil {
		return a == b
	}
	return x.String() == y.String()
}
