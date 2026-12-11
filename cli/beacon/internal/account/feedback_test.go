package account

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const feedbackTestToken = "bcn_cli_feedbacktesttoken"

func feedbackSession(baseURL string, scopes ...string) func() (*Session, error) {
	return func() (*Session, error) {
		return &Session{BaseURL: baseURL, AccessToken: feedbackTestToken, User: User{Email: "ada@example.com"}, Scopes: scopes, ExpiresAt: time.Now().Add(time.Hour)}, nil
	}
}

func envOf(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func TestResolveFeedbackSender(t *testing.T) {
	now := time.Now()
	expired := func() (*Session, error) {
		return &Session{BaseURL: DefaultBaseURL, AccessToken: feedbackTestToken, Scopes: []string{ScopeFeedbackWrite}, ExpiresAt: now.Add(-time.Minute)}, nil
	}
	cases := []struct {
		name      string
		opts      ResolveFeedbackSenderOptions
		apiBase   string
		signed    bool
		anonymous string
	}{
		{"not signed in", ResolveFeedbackSenderOptions{Load: func() (*Session, error) { return nil, ErrNotSignedIn }}, DefaultAPIURL, false, AnonymousNoSignIn},
		{"unreadable sign-in", ResolveFeedbackSenderOptions{Load: func() (*Session, error) { return nil, errors.New("bad json") }}, DefaultAPIURL, false, AnonymousUnread},
		{"expired", ResolveFeedbackSenderOptions{Load: expired}, DefaultAPIURL, false, AnonymousExpired},
		{"no scope", ResolveFeedbackSenderOptions{Load: feedbackSession(DefaultBaseURL, ScopeTracesWrite)}, DefaultAPIURL, false, AnonymousNoScope},
		{"scope", ResolveFeedbackSenderOptions{Load: feedbackSession(DefaultBaseURL, ScopeFeedbackWrite)}, DefaultAPIURL, true, ""},
		{"anonymous flag wins over a usable sign-in", ResolveFeedbackSenderOptions{Anonymous: true, Load: feedbackSession(DefaultBaseURL, ScopeFeedbackWrite)}, DefaultAPIURL, false, AnonymousRequested},
		{"sign-in for another service than the flag names", ResolveFeedbackSenderOptions{BaseURL: "https://beacon.example.com", Load: feedbackSession(DefaultBaseURL, ScopeFeedbackWrite)}, "https://beacon.example.com", false, AnonymousOtherHost},
		{"sign-in for another service than the env names", ResolveFeedbackSenderOptions{Getenv: envOf(map[string]string{BaseURLEnv: "https://beacon.example.com"}), Load: feedbackSession(DefaultBaseURL, ScopeFeedbackWrite)}, "https://beacon.example.com", false, AnonymousOtherHost},
		{"self-hosted sign-in with nothing named goes to its own service", ResolveFeedbackSenderOptions{Load: feedbackSession("https://beacon.example.com/", ScopeFeedbackWrite)}, "https://beacon.example.com", true, ""},
		{"self-hosted sign-in without the scope still goes to its own service", ResolveFeedbackSenderOptions{Load: feedbackSession("https://beacon.example.com", ScopeTracesWrite)}, "https://beacon.example.com", false, AnonymousNoScope},
		{"expired self-hosted sign-in still goes to its own service", ResolveFeedbackSenderOptions{Load: func() (*Session, error) {
			return &Session{BaseURL: "https://beacon.example.com", AccessToken: feedbackTestToken, Scopes: []string{ScopeFeedbackWrite}, ExpiresAt: now.Add(-time.Minute)}, nil
		}}, "https://beacon.example.com", false, AnonymousExpired},
		{"--anonymous with a self-hosted sign-in still goes to its own service", ResolveFeedbackSenderOptions{Anonymous: true, Load: feedbackSession("https://beacon.example.com", ScopeFeedbackWrite)}, "https://beacon.example.com", false, AnonymousRequested},
		{"--anonymous without a readable sign-in", ResolveFeedbackSenderOptions{Anonymous: true, Load: func() (*Session, error) { return nil, errors.New("bad json") }}, DefaultAPIURL, false, AnonymousRequested},
		// BEACON_API_URL moves the report, but the sign-in goes only to a host of its own service.
		{"API URL override to another service", ResolveFeedbackSenderOptions{Getenv: envOf(map[string]string{APIURLEnv: "https://api.example.com/"}), Load: feedbackSession(DefaultBaseURL, ScopeFeedbackWrite)}, "https://api.example.com", false, AnonymousOtherHost},
		{"API URL override to the sign-in's own service", ResolveFeedbackSenderOptions{Getenv: envOf(map[string]string{APIURLEnv: "https://api.beacon.example.com/"}), Load: feedbackSession("https://beacon.example.com", ScopeFeedbackWrite)}, "https://api.beacon.example.com", true, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.opts.Now = now
			sender, err := ResolveFeedbackSender(tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			if sender.APIBase != tc.apiBase || sender.Signed() != tc.signed || sender.Anonymous != tc.anonymous {
				t.Fatalf("got base=%q signed=%v anonymous=%q", sender.APIBase, sender.Signed(), sender.Anonymous)
			}
			if !tc.signed && sender.Token != "" {
				t.Fatal("an anonymous sender carries a token")
			}
		})
	}
}

func TestResolveFeedbackSenderRefusesInsecureURLs(t *testing.T) {
	for _, opts := range []ResolveFeedbackSenderOptions{
		{BaseURL: "http://beacon.example.com"},
		{Getenv: envOf(map[string]string{APIURLEnv: "http://api.example.com"})},
		{Load: feedbackSession("http://beacon.example.com", ScopeFeedbackWrite)},
	} {
		if opts.Load == nil {
			opts.Load = func() (*Session, error) { return nil, ErrNotSignedIn }
		}
		if _, err := ResolveFeedbackSender(opts); err == nil {
			t.Fatalf("%+v: an insecure destination was accepted", opts)
		}
	}
}

func TestFeedbackSenderNeverPrintsItsToken(t *testing.T) {
	sender := FeedbackSender{APIBase: DefaultAPIURL, Token: feedbackTestToken, User: User{Email: "ada@example.com"}}
	for _, s := range []string{sender.String(), sender.GoString()} {
		if strings.Contains(s, feedbackTestToken) {
			t.Fatalf("%q shows the token", s)
		}
	}
}

func feedbackServer(t *testing.T, handler http.HandlerFunc) FeedbackSender {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return FeedbackSender{APIBase: server.URL}
}

func TestSendFeedbackPostsTheBodyWithTheToken(t *testing.T) {
	var gotAuth, gotBody, gotPath, gotType string
	sender := feedbackServer(t, func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotPath, gotType = r.Header.Get("Authorization"), r.URL.Path, r.Header.Get("Content-Type")
		data, _ := io.ReadAll(r.Body)
		gotBody = string(data)
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"r1","attributed":true,"duplicate":false}`)
	})
	sender.Token = feedbackTestToken
	result, err := SendFeedback(context.Background(), sender, []byte(`{"schema":"beacon.feedback.v1"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != FeedbackPath || gotAuth != "Bearer "+feedbackTestToken || gotType != "application/json" || gotBody != `{"schema":"beacon.feedback.v1"}` {
		t.Fatalf("path=%q auth=%q type=%q body=%q", gotPath, gotAuth, gotType, gotBody)
	}
	if result.ID != "r1" || !result.Attributed {
		t.Fatalf("result = %+v", result)
	}
}

func TestSendFeedbackAnonymousSendsNoAuthorization(t *testing.T) {
	sender := feedbackServer(t, func(w http.ResponseWriter, r *http.Request) {
		if _, ok := r.Header["Authorization"]; ok {
			t.Error("an anonymous report carried an Authorization header")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"id":"r1","duplicate":true}`)
	})
	result, err := SendFeedback(context.Background(), sender, []byte(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Duplicate {
		t.Fatalf("result = %+v", result)
	}
}

func TestSendFeedbackRefusesRedirects(t *testing.T) {
	var followed bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { followed = true }))
	t.Cleanup(other.Close)
	sender := feedbackServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+FeedbackPath, http.StatusTemporaryRedirect)
	})
	sender.Token = feedbackTestToken
	if _, err := SendFeedback(context.Background(), sender, []byte(`{}`), nil); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("err = %v", err)
	}
	if followed {
		t.Fatal("the redirect was followed")
	}
}

func TestSendFeedbackErrors(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		header  map[string]string
		body    string
		signed  bool
		want    string
		limited time.Duration
	}{
		{name: "rate limited", status: 429, header: map[string]string{"Retry-After": "120"}, body: `{"error":"too many"}`, want: "try again in 2m0s", limited: 2 * time.Minute},
		{name: "rate limited without a usable Retry-After", status: 429, header: map[string]string{"Retry-After": "soon"}, want: "try again later", limited: -1},
		{name: "invalid draft", status: 400, body: `{"error":"answers.summary is required"}`, want: "answers.summary is required"},
		{name: "refused sign-in", status: 401, body: `{"error":"invalid access token"}`, signed: true, want: "--anonymous"},
		{name: "scope refused", status: 403, body: `{"error":"cannot send feedback"}`, signed: true, want: "beacon login"},
		{name: "host without the API", status: 404, body: `<html>not found</html>`, want: "has no feedback API"},
		{name: "token echoed back is redacted", status: 500, body: `{"error":"bad ` + feedbackTestToken + `"}`, signed: true, want: "[REDACTED]"},
		{name: "terminal escapes are dropped", status: 500, body: "{\"error\":\"a\\u001b[31mb\"}", want: "a [31mb"},
		{name: "unparsable success", status: 201, body: `nope`, want: "parse feedback response"},
		{name: "success without an id", status: 201, body: `{}`, want: "did not include a report id"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sender := feedbackServer(t, func(w http.ResponseWriter, r *http.Request) {
				for k, v := range tc.header {
					w.Header().Set(k, v)
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			})
			if tc.signed {
				sender.Token = feedbackTestToken
			}
			_, err := SendFeedback(context.Background(), sender, []byte(`{}`), nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.want)
			}
			if strings.Contains(err.Error(), feedbackTestToken) {
				t.Fatalf("the error shows the token: %v", err)
			}
			var limit *FeedbackRateLimitError
			if tc.limited != 0 {
				if !errors.As(err, &limit) {
					t.Fatalf("err %T is not a rate limit", err)
				}
				if tc.limited > 0 && limit.RetryAfter != tc.limited {
					t.Fatalf("RetryAfter = %s", limit.RetryAfter)
				}
			}
		})
	}
}

func TestSendFeedbackBoundsTheResponse(t *testing.T) {
	sender := feedbackServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"`+strings.Repeat("x", 1<<20)+`"}`)
	})
	_, err := SendFeedback(context.Background(), sender, []byte(`{}`), nil)
	if err == nil || len(err.Error()) > 1000 {
		t.Fatalf("error of %d bytes", len(err.Error()))
	}
}

func TestSendFeedbackRefusesAnInsecureDestination(t *testing.T) {
	if _, err := SendFeedback(context.Background(), FeedbackSender{APIBase: "http://api.example.com", Token: feedbackTestToken}, []byte(`{}`), &http.Client{Transport: failingTransport{t}}); err == nil {
		t.Fatal("sent to an insecure URL")
	}
}

type failingTransport struct{ t *testing.T }

func (f failingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	f.t.Errorf("unexpected request to %s", r.URL)
	return nil, errors.New("no network")
}

func TestLoginDoesNotAskForTheFeedbackScopeYet(t *testing.T) {
	// beacon.sh refuses a sign-in whose scopes its page did not show; until the page lists
	// feedback:write (beacon-cloud#406) everywhere this CLI may sign in, login must not ask for it.
	for _, scope := range LoginScopes {
		if scope == ScopeFeedbackWrite {
			t.Fatal("LoginScopes asks for feedback:write")
		}
	}
}
