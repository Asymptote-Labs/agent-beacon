package socketapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// A record without inputPurl is matched by the package URL built from it: to a request for that
// version, or to one for the package without a version. A record that matches nothing leaves the
// unanswered requests in error, not not_found.
func TestRecordsWithoutInputPURLAreMatched(t *testing.T) {
	s := newSocketServer(t)
	s.orgLines = func([]string) string {
		return strings.Join([]string{
			`{"type":"npm","namespace":"@scope","name":"evil","version":"1.0.0","alerts":[{"type":"malware","severity":"critical","category":"supplyChainRisk","action":"error"}]}`,
			`{"type":"pypi","name":"Flask_Login","version":"0.6.3","alerts":[]}`,
			`{"type":"golang","namespace":"golang.org/x","name":"tools","version":"v0.16.1","alerts":[]}`,
			`{"type":"npm","name":"express","version":"4.19.2","alerts":[]}`,
		}, "\n")
	}
	c := s.client(t, true)
	purls := []string{"pkg:npm/%40scope/evil@1.0.0", "pkg:pypi/flask-login@0.6.3", "pkg:golang/golang.org/x/tools@v0.16.1#gopls", "pkg:npm/express"}
	got, err := c.Check(context.Background(), purls)
	if err != nil {
		t.Fatal(err)
	}
	if !got[0].Malware || got[0].Status != StatusFound || got[0].PURL != purls[0] {
		t.Fatalf("scoped npm = %+v", got[0])
	}
	for i := 1; i < len(purls); i++ {
		if got[i].Status != StatusFound || got[i].PURL != purls[i] {
			t.Fatalf("%s = %+v", purls[i], got[i])
		}
	}

	// A record that matches no request: what it may answer is an error, never not_found.
	s.orgLines = func([]string) string {
		return `{"type":"npm","name":"something-else","version":"9.9.9","alerts":[{"type":"malware","action":"error"}]}`
	}
	got, err = c.Check(context.Background(), []string{"pkg:npm/a@1.0.0", "pkg:npm/b@1.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range got {
		if v.Status != StatusError || v.Error == "" {
			t.Fatalf("unmatched answer left %+v", v)
		}
	}
}

// The token is taken out of a server's message before the message is cut or cleaned: where the
// cut would leave part of it, and where control characters were put inside it.
func TestTokenIsRedactedBeforeTheMessageIsCut(t *testing.T) {
	for name, msg := range map[string]string{
		"across the cut":       strings.Repeat("x", 290) + " " + testToken + " rest",
		"beginning at the cut": strings.Repeat("y", 295) + " " + testToken,
		"control chars inside": "invalid token " + testToken[:10] + "\u0007\u001b" + testToken[10:] + " refused",
		"whole, early":         "token " + testToken + " is wrong",
		// The server echoed only a beginning of the token, which the cut then ends on.
		"partial echo at the cut": strings.Repeat("w", 290) + " " + testToken[:20],
	} {
		t.Run(name, func(t *testing.T) {
			s := newSocketServer(t)
			body, _ := json.Marshal(map[string]any{"error": map[string]string{"message": msg}})
			s.status, s.body = http.StatusUnauthorized, string(body)
			_, err := s.client(t, true).Check(context.Background(), []string{"pkg:npm/a@1.0.0"})
			if err == nil {
				t.Fatal("no error")
			}
			if text := err.Error(); strings.Contains(text, testToken[:minTokenPrefix]) {
				t.Fatalf("part of the token reached the error: %q", text)
			}
		})
	}
	// The same holds for an answer other than 401 and 403.
	s := newSocketServer(t)
	s.status, s.body = http.StatusInternalServerError, `{"message":"`+strings.Repeat("z", 296)+` `+testToken+`"}`
	_, err := s.client(t, true).Check(context.Background(), []string{"pkg:npm/a@1.0.0"})
	if err == nil || strings.Contains(err.Error(), testToken[:minTokenPrefix]) {
		t.Fatalf("500: %v", err)
	}
}
