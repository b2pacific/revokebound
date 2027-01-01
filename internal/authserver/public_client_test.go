package authserver

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/b2pacific/revokebound/dpop"
)

// Claude Code publishes its addresses without a port and then listens on any.
const loopbackRedirect = "http://localhost:53682/callback"

// newPublicSite is newDocumentSite for a client like Claude Code: it has no key,
// and the notes server accepts tokens that are not bound to one.
func (h *harness) newPublicSite() *documentSite {
	h.t.Helper()
	site := h.newDocumentSite()
	h.cfg.UnregisteredPublic = true
	h.cfg.resource(notes).AllowBearer = true
	site.doc = map[string]any{"client_id": documentID, "client_name": "Desktop Agent", "token_endpoint_auth_method": "none",
		"redirect_uris": []string{"http://localhost/callback", "http://127.0.0.1/callback", documentRedirect},
		"grant_types":   []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"}, "application_type": "native"}
	return site
}

func publicParams() url.Values {
	params := authParams()
	params.Set("client_id", documentID)
	params.Set("redirect_uri", loopbackRedirect)
	return params
}

// publicForm is a token request by a client that only says who it is.
func publicForm(values url.Values) url.Values {
	form := url.Values{"client_id": {documentID}, "resource": {notes}}
	maps.Copy(form, values)
	return form
}

func refreshPublic(token string) url.Values {
	return publicForm(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}})
}

// publicCode takes alice through consent for the public client.
func (h *harness) publicCode() string {
	h.t.Helper()
	b := h.browser()
	b.login("alice")
	resp, body := b.post("/consent", url.Values{"request": {b.openConsent(publicParams())}, "decision": {"approve"}, "scope": {"notes:read"}})
	to, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || !strings.HasPrefix(to.String(), loopbackRedirect+"?") {
		h.t.Fatalf("consent: status %d, location %q, body %s", resp.StatusCode, to, body)
	}
	return to.Query().Get("code")
}

func (h *harness) publicToken(headers ...string) tokenResult {
	h.t.Helper()
	got := h.requestTokenWith(publicForm(url.Values{"grant_type": {"authorization_code"}, "code": {h.publicCode()},
		"code_verifier": {verifier}, "redirect_uri": {loopbackRedirect}}), headers...)
	if got.status != http.StatusOK || got.RefreshToken == "" {
		h.t.Fatalf("token = %+v", got)
	}
	return got
}

func (h *harness) active(raw string) bool {
	h.t.Helper()
	got, _, _ := h.introspectAs(notes, raw)
	return got.Active
}

func TestPublicClientFlow(t *testing.T) {
	h := newHarness(t)
	h.newPublicSite()
	b := h.browser()
	b.login("alice")
	_, page := b.get("/authorize?" + publicParams().Encode())
	for _, want := range []string{"not registered here", "goes to a program on your computer", "sent to localhost:53682", "Read your notes"} {
		if !strings.Contains(page, want) {
			t.Errorf("the consent page lacks %q: %s", want, page)
		}
	}
	// It asked for both permissions, and unregistered agents may have one.
	if strings.Contains(page, "Create notes") {
		t.Error("the page offers a permission that unregistered agents may not have")
	}

	first := h.publicToken()
	if first.TokenType != "Bearer" || first.Scope != "notes:read" || !h.active(first.AccessToken) {
		t.Fatalf("token = %+v", first)
	}
	second := h.requestTokenWith(refreshPublic(first.RefreshToken))
	if second.AccessToken == "" || second.RefreshToken == "" || second.RefreshToken == first.RefreshToken {
		t.Fatalf("refresh = %+v, want a new refresh token", second)
	}
	third := h.requestTokenWith(refreshPublic(second.RefreshToken))
	if third.AccessToken == "" {
		t.Fatalf("the replacement does not work: %+v", third)
	}
	// The client logs out.
	if resp, body := h.browser().post("/revoke", url.Values{"client_id": {documentID}, "token": {third.RefreshToken}}); resp.StatusCode != http.StatusOK {
		t.Errorf("revoke: status %d, body %s", resp.StatusCode, body)
	}
	if h.active(third.AccessToken) {
		t.Error("access survived the client's logout")
	}
	if got := h.requestTokenWith(refreshPublic(third.RefreshToken)); got.Code != "invalid_grant" {
		t.Errorf("refresh after logout: %+v", got)
	}
}

func TestReusedRefreshTokenRevokesTheGrant(t *testing.T) {
	h := newHarness(t)
	h.newPublicSite()
	first := h.publicToken()
	// A request that is refused for another reason must not use the token up.
	wider := refreshPublic(first.RefreshToken)
	wider.Set("scope", "notes:write")
	if got := h.requestTokenWith(wider); got.Code != "invalid_scope" {
		t.Errorf("wider scope: %+v", got)
	}
	second := h.requestTokenWith(refreshPublic(first.RefreshToken))
	if !h.active(second.AccessToken) {
		t.Fatalf("refresh = %+v", second)
	}
	if got := h.requestTokenWith(refreshPublic(first.RefreshToken)); got.Code != "invalid_grant" {
		t.Errorf("reuse: %+v", got)
	}
	if h.active(first.AccessToken) || h.active(second.AccessToken) {
		t.Error("an access token survived the reuse")
	}
	if got := h.requestTokenWith(refreshPublic(second.RefreshToken)); got.Code != "invalid_grant" {
		t.Errorf("the replacement survived the reuse: %+v", got)
	}

	// Of several uses at once, only one can be the first.
	again := h.publicToken()
	var accepted atomic.Int32
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			if h.requestTokenWith(refreshPublic(again.RefreshToken)).status == http.StatusOK {
				accepted.Add(1)
			}
		})
	}
	wg.Wait()
	if n := accepted.Load(); n != 1 || h.active(again.AccessToken) {
		t.Errorf("accepted %d times, want 1 and then a revocation", n)
	}
}

func TestPublicClientRefreshTokenIsBoundToItsProofKey(t *testing.T) {
	h := newHarness(t)
	h.newPublicSite()
	tok := h.publicToken(dpop.Header, h.proof(h.dpop))
	if tok.TokenType != "DPoP" {
		t.Fatalf("token = %+v", tok)
	}
	for name, headers := range map[string][]string{"no proof": nil, "another key": {dpop.Header, h.proof(h.newProofKey())}} {
		if got := h.requestTokenWith(refreshPublic(tok.RefreshToken), headers...); got.Code != "invalid_grant" {
			t.Errorf("%s: %+v", name, got)
		}
	}
	if got := h.requestToken(refreshPublic(tok.RefreshToken)); got.TokenType != "DPoP" {
		t.Errorf("the right key: %+v", got)
	}
}

func TestOnlyPublicClientsMayOmitAuthentication(t *testing.T) {
	h := newHarness(t)
	h.newDocumentSite() // it has a key, and also lists "none"
	h.cfg.UnregisteredPublic = true
	h.cfg.resource(notes).AllowBearer = true
	params := authParams()
	params.Set("client_id", documentID)
	params.Set("scope", "notes:read")
	b := h.browser()
	b.login("alice")
	code := b.answer(b.openConsent(params), "approve", "notes:read").Get("code")
	form := publicForm(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}})
	if got := h.requestTokenWith(form); got.Code != "invalid_client" {
		t.Errorf("a client with a key did not need it: %+v", got)
	}
	form = h.codeForm("assistant", h.approve("notes:read"))
	form.Del("client_assertion")
	form.Del("client_assertion_type")
	form.Set("client_id", "assistant")
	if got := h.requestTokenWith(form); got.Code != "invalid_client" {
		t.Errorf("a registered client did not need its key: %+v", got)
	}

	// Switching the setting off stops public clients that were approved before.
	h.newPublicSite()
	clear(h.documents.cache)
	tok := h.publicToken()
	h.cfg.UnregisteredPublic = false
	if got := h.requestTokenWith(refreshPublic(tok.RefreshToken)); got.Code != "invalid_client" {
		t.Errorf("switched off: %+v", got)
	}
	if _, err := h.client(context.Background(), documentID); !errors.Is(err, errNoClient) {
		t.Errorf("switched off: %v", err)
	}
}

func TestOnlyThePortOfALoopbackRedirectMayDiffer(t *testing.T) {
	registered := []string{"http://localhost/callback", "http://127.0.0.1:33418/", "http://[::1]/callback", "https://example.com/callback"}
	for uri, want := range map[string]bool{
		"http://localhost/callback": true, "http://localhost:1/callback": true, "http://localhost:65535/callback": true,
		"http://127.0.0.1:50000/": true, "http://[::1]:50000/callback": true, "https://example.com/callback": true,
		"http://localhost:0/callback": false, "http://localhost:65536/callback": false, "http://localhost:/callback": false,
		"http://localhost:50000/other": false, "http://localhost:50000/callback?x=1": false, "http://localhost:50000/callback#x": false,
		"http://u@localhost:50000/callback": false, "https://localhost:50000/callback": false,
		"http://localhost.evil.example:50000/callback": false, "http://evil.example:50000/callback": false,
		"http://127.0.0.1:50000/callback": false, "http://127.0.0.2:50000/": false,
		"https://example.com:8443/callback": false, "http://localhost:50000/%63allback": false, "": false,
	} {
		if got := (&Client{RedirectURIs: registered, Public: true}).mayRedirect(uri); got != want {
			t.Errorf("mayRedirect(%q) = %t", uri, got)
		}
		if got := (&Client{RedirectURIs: registered}).mayRedirect(uri); got != slices.Contains(registered, uri) {
			t.Errorf("a client with a key: mayRedirect(%q) = %t", uri, got)
		}
	}
}

func TestPublicClientsNeedPermissionsToBeConfigured(t *testing.T) {
	h := newHarness(t)
	h.cfg.UnregisteredPublic = true
	if err := h.cfg.validate(); err == nil {
		t.Error("unregistered_public was accepted without unregistered_scopes")
	}
	h.cfg.UnregisteredScopes = map[string][]string{notes: {"notes:read"}}
	if err := h.cfg.validate(); err != nil {
		t.Error(err)
	}
}

// Two uses at once must not both read the token as unused.
func TestRefreshWaitsForAnotherUseOfTheSameToken(t *testing.T) {
	h := newHarness(t)
	h.newPublicSite()
	tok := h.publicToken()
	ctx := context.Background()
	other, err := h.pool.Begin(ctx) // the other use, not finished yet
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Rollback(ctx) }()
	if _, err := other.Exec(ctx, "UPDATE refresh_tokens SET used_at = now()"); err != nil {
		t.Fatal(err)
	}
	form, result := refreshPublic(tok.RefreshToken), make(chan tokenResult, 1)
	go func() { result <- h.requestTokenWith(form) }()
	for waiting := false; !waiting; time.Sleep(5 * time.Millisecond) {
		if len(result) > 0 {
			t.Fatalf("it did not wait: %+v", <-result)
		}
		if err := h.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
			WHERE datname = current_database() AND wait_event_type = 'Lock')`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
	}
	if err := other.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if got := <-result; got.Code != "invalid_grant" || h.active(tok.AccessToken) {
		t.Errorf("the second use: %+v", got)
	}
}

// These are the documents the clients published on 2027-01-01, without members
// that we do not read.
func TestDocumentsOfRealClientsWork(t *testing.T) {
	for id, tt := range map[string]struct {
		doc           string
		works, doesNt []string
	}{
		"https://cursor.com/oauth/mcp-client.json": {`{"client_id":"https://cursor.com/oauth/mcp-client.json","client_name":"Cursor",
			"redirect_uris":["https://www.cursor.com/agents/mcp/oauth/callback","https://www.cursor.com/bot/mcp/oauth/callback",
				"https://grok.com/connectors-oauth-exchange-code/","http://localhost:8787/callback","http://127.0.0.1:8787/callback"],
			"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none"}`,
			[]string{"http://localhost:8787/callback", "http://127.0.0.1:8787/callback", "https://www.cursor.com/agents/mcp/oauth/callback"},
			[]string{"https://grok.com/connectors-oauth-exchange-code/", "cursor://anysphere.cursor-mcp/oauth/callback"}},
		"https://claude.ai/oauth/claude-code-client-metadata": {`{"client_id":"https://claude.ai/oauth/claude-code-client-metadata","client_name":"Claude Code",
			"redirect_uris":["http://localhost/callback","http://127.0.0.1/callback"],"grant_types":["authorization_code","refresh_token"],
			"response_types":["code"],"token_endpoint_auth_method":"none"}`,
			[]string{"http://localhost:50123/callback"}, []string{"https://claude.ai/callback"}},
		"https://vscode.dev/oauth/client-metadata.json": {`{"client_id":"https://vscode.dev/oauth/client-metadata.json","client_name":"Visual Studio Code",
			"redirect_uris":["http://127.0.0.1:33418/","https://vscode.dev/redirect"],"response_types":["code"],"token_endpoint_auth_method":"none",
			"grant_types":["authorization_code","refresh_token","urn:ietf:params:oauth:grant-type:device_code"]}`,
			[]string{"http://127.0.0.1:33418/", "https://vscode.dev/redirect"}, []string{"http://localhost:33418/"}},
		"https://zed.dev/oauth/client-metadata.json": {`{"client_id":"https://zed.dev/oauth/client-metadata.json","client_name":"Zed",
			"redirect_uris":["http://127.0.0.1/callback"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],
			"token_endpoint_auth_method":"none"}`,
			[]string{"http://127.0.0.1:50123/callback"}, nil},
	} {
		c, err := parseClientDocument(id, []byte(tt.doc))
		if err != nil || !c.Public {
			t.Errorf("%s: %+v, %v", id, c, err)
			continue
		}
		for _, uri := range tt.works {
			if !c.mayRedirect(uri) {
				t.Errorf("%s may not redirect to %s", c.Name, uri)
			}
		}
		for _, uri := range tt.doesNt {
			if c.mayRedirect(uri) {
				t.Errorf("%s may redirect to %s", c.Name, uri)
			}
		}
	}
}

func TestRedirectsStayOnTheClientsSite(t *testing.T) {
	for uri, want := range map[string]bool{
		"https://example.com/cb": true, "https://www.example.com/cb": true, "https://a.b.example.com/cb": true, "http://localhost:1/cb": true,
		"https://evilexample.com/cb": false, "https://example.com.evil.example/cb": false, "https://com/cb": false,
		"https://www.example.com:8443/cb": false, "http://www.example.com/cb": false, "https://u@www.example.com/cb": false, "app://example.com/cb": false,
	} {
		if got := ownRedirect("https://example.com/agent.json", uri); got != want {
			t.Errorf("ownRedirect(%q) = %t", uri, got)
		}
	}
	// It does not work the other way round: www.example.com does not own example.com.
	if ownRedirect("https://www.example.com/agent.json", "https://example.com/cb") {
		t.Error("a subdomain may redirect to its parent")
	}
}
