package authserver

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

const verifier = "a-code-verifier-that-is-at-least-43-characters-long"

func challengeFor(v string) string {
	h := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func authParams() url.Values {
	return url.Values{"response_type": {"code"}, "client_id": {"assistant"}, "redirect_uri": {redirectURI},
		"resource": {notes}, "scope": {"notes:read notes:write"}, "state": {"st4te"},
		"code_challenge": {challengeFor(verifier)}, "code_challenge_method": {"S256"}}
}

var requestField = regexp.MustCompile(`name="request" value="([^"]+)"`)

// openConsent shows the consent page and returns the pending request's ID.
func (b *browser) openConsent(params url.Values) string {
	b.h.t.Helper()
	resp, body := b.get("/authorize?" + params.Encode())
	m := requestField.FindStringSubmatch(body)
	if resp.StatusCode != http.StatusOK || m == nil {
		b.h.t.Fatalf("consent page: status %d, location %q, body %s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	return m[1]
}

// answer posts a decision and returns the parameters sent back to the agent.
func (b *browser) answer(requestID, decision string, scopes ...string) url.Values {
	b.h.t.Helper()
	resp, body := b.post("/consent", url.Values{"request": {requestID}, "decision": {decision}, "scope": scopes})
	if resp.StatusCode != http.StatusSeeOther {
		b.h.t.Fatalf("consent: status %d, body %s", resp.StatusCode, body)
	}
	return callback(b.h.t, resp)
}

func callback(t *testing.T, resp *http.Response) url.Values {
	t.Helper()
	uri, query, _ := strings.Cut(resp.Header.Get("Location"), "?")
	if uri != redirectURI {
		t.Fatalf("redirected to %q", uri)
	}
	v, err := url.ParseQuery(query)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func (h *harness) countGrants() (n int) {
	h.t.Helper()
	if err := h.pool.QueryRow(context.Background(), "SELECT count(*) FROM grants").Scan(&n); err != nil {
		h.t.Fatal(err)
	}
	return n
}

func TestAuthorizeNeverRedirectsToAnUnverifiedAddress(t *testing.T) {
	h := newHarness(t)
	tests := map[string]func(url.Values){
		"unknown client":         func(v url.Values) { v.Set("client_id", "ghost") },
		"unregistered redirect":  func(v url.Values) { v.Set("redirect_uri", "https://evil.example/cb") },
		"redirect with a suffix": func(v url.Values) { v.Set("redirect_uri", redirectURI+"/../evil") },
		"redirect with a query":  func(v url.Values) { v.Set("redirect_uri", redirectURI+"?x=1") },
		"redirect on other port": func(v url.Values) { v.Set("redirect_uri", "http://127.0.0.1:9999/callback") },
		"two redirects":          func(v url.Values) { v.Add("redirect_uri", "https://evil.example/cb") },
		"no redirect":            func(v url.Values) { v.Del("redirect_uri") },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			v := authParams()
			mutate(v)
			resp, _ := h.browser().get("/authorize?" + v.Encode())
			if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("Location") != "" {
				t.Errorf("status %d, location %q", resp.StatusCode, resp.Header.Get("Location"))
			}
		})
	}
}

func TestAuthorizeReportsErrorsToTheClient(t *testing.T) {
	h := newHarness(t)
	tests := map[string]struct {
		mutate func(url.Values)
		code   string
	}{
		"implicit flow":            {func(v url.Values) { v.Set("response_type", "token") }, "unsupported_response_type"},
		"no PKCE":                  {func(v url.Values) { v.Del("code_challenge") }, "invalid_request"},
		"plain PKCE":               {func(v url.Values) { v.Set("code_challenge_method", "plain") }, "invalid_request"},
		"PKCE method left out":     {func(v url.Values) { v.Del("code_challenge_method") }, "invalid_request"},
		"malformed challenge":      {func(v url.Values) { v.Set("code_challenge", "short") }, "invalid_request"},
		"repeated scope":           {func(v url.Values) { v.Add("scope", "notes:read") }, "invalid_request"},
		"no resource":              {func(v url.Values) { v.Del("resource") }, "invalid_target"},
		"two resources":            {func(v url.Values) { v.Add("resource", calendar) }, "invalid_target"},
		"resource not for client":  {func(v url.Values) { v.Set("resource", calendar) }, "invalid_target"},
		"no scope":                 {func(v url.Values) { v.Del("scope") }, "invalid_scope"},
		"unknown scope":            {func(v url.Values) { v.Set("scope", "notes:admin") }, "invalid_scope"},
		"scope above client limit": {func(v url.Values) { v.Set("scope", "notes:read notes:delete") }, "invalid_scope"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			v := authParams()
			tt.mutate(v)
			resp, _ := h.browser().get("/authorize?" + v.Encode())
			got := callback(t, resp)
			if got.Get("error") != tt.code || got.Get("state") != "st4te" || got.Get("iss") != h.cfg.Issuer {
				t.Errorf("callback = %v, want error %s with state and iss", got, tt.code)
			}
		})
	}
}

func TestConsent(t *testing.T) {
	h := newHarness(t)
	b := h.browser()
	resp, _ := b.get("/authorize?" + authParams().Encode())
	if loc := resp.Header.Get("Location"); !strings.HasPrefix(loc, "/login?next=") {
		t.Fatalf("a logged-out user was sent to %q", loc)
	}
	b.login("alice")

	resp, page := b.get("/authorize?" + authParams().Encode())
	for _, want := range []string{"Assistant wants to act for you", "alice", "Read your notes", "Create notes", "makes changes", "127.0.0.1:9402"} {
		if !strings.Contains(page, want) {
			t.Errorf("the consent page does not say %q", want)
		}
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Errorf("the consent page can be framed: %q", csp)
	}

	got := b.answer(b.openConsent(authParams()), "approve", "notes:read", "notes:write")
	if got.Get("code") == "" || got.Get("state") != "st4te" || got.Get("iss") != h.cfg.Issuer {
		t.Errorf("callback = %v", got)
	}
}

func TestUserCanNarrowTheRequest(t *testing.T) {
	h := newHarness(t)
	b := h.browser()
	b.login("alice")
	b.answer(b.openConsent(authParams()), "approve", "notes:read")
	var scopes []string
	if err := h.pool.QueryRow(context.Background(), "SELECT scopes FROM grants").Scan(&scopes); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(scopes, []string{"notes:read"}) {
		t.Errorf("granted %v", scopes)
	}
}

func TestDenialGrantsNothing(t *testing.T) {
	h := newHarness(t)
	b := h.browser()
	b.login("alice")
	for name, got := range map[string]url.Values{
		"deny":                  b.answer(b.openConsent(authParams()), "deny", "notes:read"),
		"approve nothing":       b.answer(b.openConsent(authParams()), "approve"),
		"unrecognised decision": b.answer(b.openConsent(authParams()), "", "notes:read"),
	} {
		if got.Get("error") != "access_denied" || got.Has("code") {
			t.Errorf("%s: callback = %v", name, got)
		}
	}
	if n := h.countGrants(); n != 0 {
		t.Errorf("%d grants were created", n)
	}
}

func TestConsentCannotBeForged(t *testing.T) {
	h := newHarness(t)
	alice, bob := h.browser(), h.browser()
	alice.login("alice")
	bob.login("bob")
	ok := func(id string) url.Values {
		return url.Values{"request": {id}, "decision": {"approve"}, "scope": {"notes:read"}}
	}
	refused := func(name string, b *browser, form url.Values, headers ...string) {
		t.Helper()
		if resp, _ := b.post("/consent", form, headers...); resp.StatusCode < 400 {
			t.Errorf("%s: status %d", name, resp.StatusCode)
		}
	}
	refused("another user's request", bob, ok(alice.openConsent(authParams())))
	refused("logged out", h.browser(), ok(alice.openConsent(authParams())))
	refused("posted from another site", alice, ok(alice.openConsent(authParams())), "Sec-Fetch-Site", "cross-site")
	refused("made-up request", alice, ok("made-up"))

	widened := ok(alice.openConsent(authParams()))
	widened.Add("scope", "notes:delete")
	refused("scope added to the form", alice, widened)

	expired := alice.openConsent(authParams())
	h.now = h.now.Add(requestTTL)
	refused("expired request", alice, ok(expired))

	if n := h.countGrants(); n != 0 {
		t.Fatalf("%d grants were created", n)
	}
	id := alice.openConsent(authParams())
	alice.answer(id, "approve", "notes:read")
	refused("answered twice", alice, ok(id))
	if n := h.countGrants(); n != 1 {
		t.Errorf("%d grants, want 1", n)
	}
}

func TestHeadersAndLogsKeepSecretsOut(t *testing.T) {
	h := newHarness(t)
	b := h.browser()
	b.login("alice")
	got := b.answer(b.openConsent(authParams()), "approve", "notes:read")
	h.now = h.now.Add(time.Second)
	for name, secret := range map[string]string{"code": got.Get("code"), "state": "st4te"} {
		if strings.Contains(h.logs.String(), secret) {
			t.Errorf("the %s was logged", name)
		}
	}
}
