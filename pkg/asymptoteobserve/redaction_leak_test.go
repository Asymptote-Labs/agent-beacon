package asymptoteobserve

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The redaction leak check puts credentials of many providers, in the shapes those providers
// issue, into every text field of an event an agent's work fills (a command line, its output, a
// prompt, a diff, tool arguments, raw attributes), in the ways they turn up there, runs the event
// through SanitizeEvent, and checks what is left:
//
//   - always, that no credential survives verbatim (TestRedactionLeavesNoCorpusSecret);
//   - with BEACON_TEST_TRUFFLEHOG_BIN set (CI's redaction-leak-check job), that TruffleHog's
//     detectors, an implementation independent of Beacon's rules, find every credential in the
//     raw events and none in the sanitized ones (TestRedactionLeavesNothingForTruffleHog). The
//     first half keeps the corpus honest: a shape TruffleHog does not recognize proves nothing.
//
// Credentials are generated at run time, so no token-shaped literal is committed for secret
// scanning to flag. A new provider or field joins leakCorpus or leakPlacements below.

// leakSecret is one generated credential and the lines it is written as.
type leakSecret struct {
	name string
	// value is the credential itself, which must not survive sanitizing.
	value string
	// lines are how it appears in text: an assignment, a header, JSON. Each is placed in every
	// field. Empty means the default set for a token.
	lines []string
}

func leakCorpus(t *testing.T) []leakSecret {
	t.Helper()
	alnum := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	upper := "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	r := func(alphabet string, n int) string { return leakRandom(t, alphabet, n) }

	awsID, awsSecret := "AK"+"IA"+r(upper, 16), r(alnum+"/+", 40)
	dbPassword := r(alnum, 20)
	key := leakPrivateKey(t)
	return []leakSecret{
		{name: "github", value: "gh" + "p_" + r(alnum, 36)},
		{name: "gitlab", value: "gl" + "pat-" + r(alnum, 20)},
		{name: "slack", value: "xo" + "xb-" + r("0123456789", 12) + "-" + r("0123456789", 13) + "-" + r(alnum, 24)},
		{name: "stripe", value: "sk" + "_live_" + r(alnum, 24)},
		{name: "openai", value: "sk" + "-" + r(alnum, 20) + "T3Blbk" + "FJ" + r(alnum, 20)},
		{name: "anthropic", value: "sk" + "-ant-api03-" + r(alnum+"_-", 93) + "AA"},
		{name: "huggingface", value: "h" + "f_" + r("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", 34)},
		{name: "npm", value: "np" + "m_" + r(alnum, 36)},
		{name: "sendgrid", value: "S" + "G." + r(alnum+"_-", 22) + "." + r(alnum+"_-", 43)},
		{name: "aws", value: awsSecret, lines: []string{
			"AWS_ACCESS_KEY_ID=" + awsID + " AWS_SECRET_ACCESS_KEY=" + awsSecret,
			"aws_access_key_id = " + awsID + "\naws_secret_access_key = " + awsSecret,
		}},
		{name: "postgres", value: dbPassword, lines: []string{
			"DATABASE_URL=postgres://app:" + dbPassword + "@db.internal.example:5432/app",
		}},
		{name: "private-key", value: leakKeyBody(key), lines: []string{key}},
	}
}

// leakTokenLines are the ways a bare token turns up in an agent's text.
func leakTokenLines(token string) []string {
	return []string{
		"export API_TOKEN=" + token,
		`curl -H "Authorization: Bearer ` + token + `" https://api.example.com/v1/me`,
		`{"api_key": "` + token + `"}`,
		"use this key: " + token,
	}
}

// leakPlacement puts one line of text into one field of an event.
type leakPlacement struct {
	field string
	place func(*Event, string)
}

var leakPlacements = []leakPlacement{
	{"command.command", func(e *Event, s string) { e.Command = &CommandInfo{Command: s} }},
	{"command.output", func(e *Event, s string) {
		e.Command = &CommandInfo{Command: "env", Output: "PATH=/usr/bin\n" + s + "\nHOME=/home/dev"}
	}},
	{"tool.command", func(e *Event, s string) { e.Tool = &ToolInfo{Name: "Bash", Command: s} }},
	{"prompt.text", func(e *Event, s string) { e.Prompt = &PromptInfo{Text: "please deploy with these credentials\n" + s} }},
	{"file.diff", func(e *Event, s string) {
		var b strings.Builder
		b.WriteString("--- a/.env\n+++ b/.env\n@@ -1 +1,2 @@\n DEBUG=1\n")
		for _, line := range strings.Split(s, "\n") {
			b.WriteString("+" + line + "\n")
		}
		e.File = &FileInfo{Path: ".env", Diff: b.String()}
	}},
	{"gen_ai.tool.call.arguments", func(e *Event, s string) {
		e.GenAI = &GenAIInfo{Tool: &GenAIToolInfo{Name: "Bash", Call: &GenAIToolCallInfo{ID: "call_1", Arguments: map[string]interface{}{"command": s}}}}
	}},
	{"gen_ai.output.messages", func(e *Event, s string) {
		e.GenAI = &GenAIInfo{Output: &GenAIOutputInfo{Messages: TextOutputMessages("I found this in the config:\n" + s)}}
	}},
	{"raw", func(e *Event, s string) {
		e.Raw = map[string]interface{}{"tool_input": map[string]interface{}{"command": s}}
	}},
}

// leakCase is one line of one secret in one field.
type leakCase struct {
	id     string
	secret leakSecret
	raw    Event
	clean  Event
}

func leakCases(t *testing.T) []leakCase {
	t.Helper()
	var cases []leakCase
	for _, secret := range leakCorpus(t) {
		lines := secret.lines
		if len(lines) == 0 {
			lines = leakTokenLines(secret.value)
		}
		for i, line := range lines {
			for _, p := range leakPlacements {
				event := NewEvent(NewEventOptions{Action: "command.executed", Category: "command"})
				p.place(&event, line)
				cases = append(cases, leakCase{
					id:     fmt.Sprintf("%s.%d.%s", secret.name, i, p.field),
					secret: secret,
					raw:    event,
					clean:  SanitizeEvent(event, DefaultMaxEventBytes),
				})
			}
		}
	}
	return cases
}

func TestRedactionLeavesNoCorpusSecret(t *testing.T) {
	for _, c := range leakCases(t) {
		data, err := json.Marshal(c.clean)
		if err != nil {
			t.Fatal(err)
		}
		text, err := leakText(c.clean)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(text, []byte(c.secret.value)) || bytes.Contains(data, []byte(c.secret.value)) {
			t.Errorf("%s: the %s credential survived sanitizing", c.id, c.secret.name)
		}
	}
}

func TestRedactionLeavesNothingForTruffleHog(t *testing.T) {
	bin := os.Getenv("BEACON_TEST_TRUFFLEHOG_BIN")
	if bin == "" {
		t.Skip("BEACON_TEST_TRUFFLEHOG_BIN is not set")
	}
	cases := leakCases(t)
	rawDir, cleanDir := t.TempDir(), t.TempDir()
	for _, c := range cases {
		for dir, event := range map[string]Event{rawDir: c.raw, cleanDir: c.clean} {
			text, err := leakText(event)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, c.id+".txt"), text, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	rawHits := truffleHogHits(t, bin, rawDir)
	cleanHits := truffleHogHits(t, bin, cleanDir)

	// Only the secret's own lines count: a secret shape TruffleHog recognizes in no field is a
	// corpus entry that tests nothing.
	recognized := map[string]bool{}
	for _, c := range cases {
		if len(rawHits[c.id]) > 0 {
			recognized[c.secret.name] = true
		}
	}
	var unrecognized []string
	for _, secret := range leakCorpus(t) {
		if !recognized[secret.name] {
			unrecognized = append(unrecognized, secret.name)
		}
	}
	if len(unrecognized) > 0 {
		t.Errorf("TruffleHog recognizes none of the raw %v lines: change the generated shape or drop the entry", unrecognized)
	}
	for _, c := range cases {
		if detectors := cleanHits[c.id]; len(detectors) > 0 {
			t.Errorf("%s: TruffleHog still finds %v after SanitizeEvent", c.id, detectors)
		}
	}
	t.Logf("%d cases, %d raw detections, %d secrets recognized", len(cases), len(rawHits), len(recognized))
}

// truffleHogHits runs `trufflehog filesystem` over dir and returns the detectors that matched in
// each file, by the file's name without its extension.
func truffleHogHits(t *testing.T, bin, dir string) map[string][]string {
	t.Helper()
	cmd := exec.Command(bin, "filesystem", dir, "--json", "--no-verification", "--no-update")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("trufflehog: %v\n%s", err, stderr.String())
	}
	hits := map[string][]string{}
	scanner := bufio.NewScanner(&stdout)
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for scanner.Scan() {
		var result struct {
			SourceMetadata struct {
				Data struct {
					Filesystem struct {
						File string `json:"file"`
					} `json:"Filesystem"`
				} `json:"Data"`
			} `json:"SourceMetadata"`
			DetectorName string `json:"DetectorName"`
		}
		if json.Unmarshal(scanner.Bytes(), &result) != nil || result.DetectorName == "" {
			continue
		}
		id := strings.TrimSuffix(filepath.Base(result.SourceMetadata.Data.Filesystem.File), ".txt")
		hits[id] = append(hits[id], result.DetectorName)
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return hits
}

// leakText is every string an event's JSON carries, unescaped, one "path: value" per value, so a
// detector reads a private key's line breaks and a keyword beside its value as the text had them.
func leakText(event Event) ([]byte, error) {
	data, err := json.Marshal(event)
	if err != nil {
		return nil, err
	}
	var tree interface{}
	if err := json.Unmarshal(data, &tree); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	var walk func(string, interface{})
	walk = func(path string, node interface{}) {
		switch v := node.(type) {
		case map[string]interface{}:
			keys := make([]string, 0, len(v))
			for k := range v {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				walk(path+"."+k, v[k])
			}
		case []interface{}:
			for i, item := range v {
				walk(fmt.Sprintf("%s[%d]", path, i), item)
			}
		case string:
			fmt.Fprintf(&b, "%s: %s\n", strings.TrimPrefix(path, "."), v)
		}
	}
	walk("", tree)
	return b.Bytes(), nil
}

func leakRandom(t *testing.T, alphabet string, n int) string {
	t.Helper()
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	for i := range buf {
		buf[i] = alphabet[int(buf[i])%len(alphabet)]
	}
	return string(buf)
}

// leakPrivateKey is a fresh PKCS #8 PEM private key, real enough for a detector that parses it.
func leakPrivateKey(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE " + "KEY", Bytes: der})))
}

// leakKeyBody is the base64 body of a PEM block: the part that must not survive.
func leakKeyBody(block string) string {
	lines := strings.Split(block, "\n")
	return strings.Join(lines[1:len(lines)-1], "\n")
}
