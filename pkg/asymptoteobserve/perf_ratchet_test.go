package asymptoteobserve

import (
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestOrdinaryTextReachesNoRedactionPattern holds the redaction gate: text with no credential
// shape in it, which is nearly all of what a hook redacts, must not run a single pattern.
func TestOrdinaryTextReachesNoRedactionPattern(t *testing.T) {
	ordinary := []string{
		"info", "tool.invoked", "claude_code", "abc-123", "2026-10-12T03:47:36.515970306Z",
		"/home/user/project/internal/auth/config.go",
		"cd /home/user/project && go test ./... -count=1 2>&1 | tail -50",
		strings.Repeat("ok  \tgithub.com/example/project/internal/pkg\t0.123s  // refreshes the api token cache\n", 100),
		"input_tokens: 812, output_tokens: 90, cache_read_input_tokens: 4000",
		"Please refactor the token refresh logic so the api key is read from the environment.",
		"func load(cfg Config) string { return cfg.Endpoint }",
		"keyboard shortcuts, passport photos, secretary notes",
		"a temporary library, rarely arbitrary: gzip the mongodb hierarchy and unzipped files",
	}
	for _, text := range ordinary {
		gate := redactGate{value: text, enabled: true}
		if gate.holds(redactLabelNeedles) {
			t.Errorf("%.60q reaches the assignment pattern", text)
		}
		for i, rule := range redactionRules {
			if gate.holds(rule.needles) {
				t.Errorf("%.60q reaches redaction rule %d (%s)", text, i, rule.pattern())
			}
		}
	}
}

// TestRedactionWorkGrowsLinearlyOnLargeText holds what redacting a large text costs to the text's
// length. Every writer redacts a tool result or a pasted file whole before it hashes it, and so does
// the Collector. The work counted is what TestRedactionWorkIsLinear counts, every byte a pattern
// reads and every byte redaction scans back over, on the texts a hook meets rather than texts built
// for the worst case. Each text is redacted once and then as sixteen copies of itself in a row, so
// the larger holds exactly what the smaller does sixteen times over: work that grows with the text
// is sixteen times as much on it, where a pattern that reads on to the end of the text after each
// of its matches does over a hundred times as much. Counting rather than timing, it does not depend
// on the machine or its load.
func TestRedactionWorkGrowsLinearlyOnLargeText(t *testing.T) {
	const size, copies = 256 << 10, 16
	texts := map[string]string{
		"secret-shaped output": redactLargeOutput(size),
		// The same with a U+212A, which makes the case-insensitive rules look for their needles in
		// the spelling that folds it to k.
		"secret-shaped output with a Kelvin sign": "\u212a " + redactLargeOutput(size-4),
	}
	if docs := redactLargeDocs(); docs != "" {
		texts["documentation"] = repeatTo(docs, size)
	} else {
		t.Log("no documentation found under ../../docs; counting generated output only")
	}
	work := func(text string) int {
		total := 0
		redactWork = func(n int) { total += n }
		defer func() { redactWork = nil }()
		redactString(text, true)
		return total
	}
	for name, text := range texts {
		one, many := work(text), work(strings.Repeat(text, copies))
		t.Logf("%s: work %d on %d bytes, %d on %d copies", name, one, len(text), many, copies)
		if many > copies*one*3/2 {
			t.Errorf("%s: work %d on %d copies of a text, %d on one: %.1f times as much for %d times the text",
				name, many, copies, one, float64(many)/float64(one), copies)
		}
	}
}

// redactLargeOutput is n bytes of tool output in which every other line holds something redaction
// replaces or has to look at: labeled assignments, JSON keys, URLs with credentials, Authorization
// headers, flags, cookies, provider keys, and base64 runs, between test, build and log lines that
// name tokens and keys without assigning them. Its credentials come from a few hundred, as a long
// log repeats the ones its programs use; the base64 runs are all different.
func redactLargeOutput(n int) string {
	r := rand.New(rand.NewPCG(1, 2))
	const alnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	word := func(alphabet string, k int) string {
		b := make([]byte, k)
		for i := range b {
			b[i] = alphabet[r.IntN(len(alphabet))]
		}
		return string(b)
	}
	pools := map[int][]string{}
	secret := func(alphabet string, k int) string {
		if pool := pools[k]; len(pool) == 256 {
			return pool[r.IntN(len(pool))]
		}
		s := word(alphabet, k)
		pools[k] = append(pools[k], s)
		return s
	}
	var b strings.Builder
	for b.Len() < n {
		switch r.IntN(20) {
		case 0:
			fmt.Fprintf(&b, "export GITHUB_TOKEN=ghp_%s\n", secret(alnum, 36))
		case 1:
			fmt.Fprintf(&b, "{\"api_key\": \"sk-%s\", \"user\": \"%s\", \"retries\": %d}\n", secret(alnum, 40), word(alnum, 8), r.IntN(9))
		case 2:
			fmt.Fprintf(&b, "DATABASE_URL=postgres://app:%s@db.internal:5432/app?sslmode=require\n", secret(alnum, 16))
		case 3:
			fmt.Fprintf(&b, "curl -sS -H 'Authorization: Bearer eyJ%s.eyJ%s.%s' 'https://api.example.com/v1/items?access_token=%s&page=%d'\n",
				secret(alnum, 20), secret(alnum, 30), secret(alnum, 21), secret(alnum, 24), r.IntN(50))
		case 4:
			for range 4 {
				b.WriteString(word(alnum+"+/", 76))
				b.WriteByte('\n')
			}
		case 5:
			fmt.Fprintf(&b, "password: %s\nclient_secret = '%s'\n", secret(alnum, 12), secret(alnum, 32))
		case 6:
			fmt.Fprintf(&b, "aws_access_key_id = AKIA%s\naws_secret_access_key = %s\n", secret("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 17)[:16], secret(alnum+"/+", 41)[:40])
		case 7:
			fmt.Fprintf(&b, "mysql --password %s -u root -h 10.0.0.%d -e 'select 1'\n", secret(alnum, 10), r.IntN(255))
		case 8:
			fmt.Fprintf(&b, "Set-Cookie: session=%s; Path=/; HttpOnly\n", secret(alnum, 33))
		case 9:
			fmt.Fprintf(&b, "    \"args\": [\"--api-key\", \"%s\", \"--port\", \"%d\"],\n", secret(alnum, 25), 3000+r.IntN(100))
		case 10, 11, 12:
			fmt.Fprintf(&b, "ok  \tgithub.com/example/project/internal/%s\t0.%03ds  // refreshes the api token cache\n", word("abcdefghijklmnopqrstuvwxyz", 8), r.IntN(1000))
		case 13, 14, 15:
			fmt.Fprintf(&b, "2026-10-12T03:47:%02d.515Z INFO request served path=/v1/items/%d status=200 input_tokens=%d key_id=%s\n", r.IntN(60), r.IntN(1e6), r.IntN(5000), word(alnum, 8))
		default:
			fmt.Fprintf(&b, "func load%s(cfg Config) (string, error) { return cfg.Secret.Resolve(ctx, %q) }\n", word(alnum, 6), word(alnum, 10))
		}
	}
	return b.String()[:n]
}

// redactLargeDocs is this repository's documentation, every Markdown page of it in a row, or ""
// where the package is built outside the repository.
func redactLargeDocs() string {
	var b strings.Builder
	filepath.WalkDir(filepath.Join("..", "..", "docs"), func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && (strings.HasSuffix(path, ".md") || strings.HasSuffix(path, ".mdx")) {
			if data, err := os.ReadFile(path); err == nil {
				b.Write(data)
			}
		}
		return nil
	})
	if b.Len() < 64<<10 {
		return ""
	}
	return b.String()
}
