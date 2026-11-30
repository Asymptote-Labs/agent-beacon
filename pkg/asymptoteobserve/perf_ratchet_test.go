package asymptoteobserve

import (
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

// TestRedactStringTimeGrowsLinearly holds what redacting a large text costs to the text's length.
// Every writer redacts a tool result or a pasted file whole before it hashes it, and so does the
// Collector. Past a budget a rule used to run Go's regexp over the rest of the text, at hundreds of
// nanoseconds a byte, and any text of a few hundred kilobytes with a few dozen needles went past
// it: 8 MiB of this repository's documentation took 24 s, 4 MiB about 2.6 times as long a byte as
// 256 KiB. 4 MiB may now cost 1.5 times as much a byte. The sizes are timed in turn, three rounds,
// and each keeps its fastest, so a load on a shared machine slows both rather than one.
func TestRedactStringTimeGrowsLinearly(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("times the redaction of megabytes of text")
	}
	corpora := map[string]func(n int) string{
		"secret-shaped output": redactLargeOutput,
		// The same with a U+212A, which makes the case-insensitive rules look for their needles in
		// the spelling that folds it to k.
		"secret-shaped output with a Kelvin sign": func(n int) string { return "\u212a " + redactLargeOutput(n-4) },
	}
	if docs := redactLargeDocs(); docs != "" {
		corpora["documentation"] = func(n int) string { return repeatTo(docs, n) }
	} else {
		t.Log("no documentation found under ../../docs; timing generated output only")
	}
	fastest := func(runs int, text string) time.Duration {
		best := time.Duration(1<<63 - 1)
		for range runs {
			start := time.Now()
			RedactString(text)
			best = min(best, time.Since(start))
		}
		return best
	}
	for name, text := range corpora {
		small, large := text(256<<10), text(4<<20)
		RedactString(small) // compiles the patterns the text reaches
		smallTime, largeTime := time.Duration(1<<63-1), time.Duration(1<<63-1)
		for range 3 {
			smallTime, largeTime = min(smallTime, fastest(2, small)), min(largeTime, fastest(1, large))
		}
		ratio := float64(largeTime) / float64(smallTime)
		t.Logf("%s: 256 KiB %v, 4 MiB %v: %.1f times as long", name, smallTime, largeTime, ratio)
		if ratio > 24 {
			t.Errorf("%s: 4 MiB took %v, 256 KiB %v: %.1f times as long for 16 times the text", name, largeTime, smallTime, ratio)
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
