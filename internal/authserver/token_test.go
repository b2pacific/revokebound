package authserver

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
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

	"github.com/go-jose/go-jose/v4"

	"github.com/b2pacific/revokebound/dpop"
	"github.com/b2pacific/revokebound/resource"
	"github.com/b2pacific/revokebound/token"
)

// approve takes alice through consent and returns an authorization code.
func (h *harness) approve(scopes ...string) string {
	h.t.Helper()
	b := h.browser()
	b.login("alice")
	return b.answer(b.openConsent(authParams()), "approve", scopes...).Get("code")
}

func (h *harness) codeForm(client, code string) url.Values {
	v := h.clientForm(client)
	maps.Copy(v, url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "resource": {notes}})
	return v
}

type tokenResult struct {
	tokenResponse
	oauthError
	status int
}

func (h *harness) proof(key jose.JSONWebKey) string {
	h.t.Helper()
	p, err := dpop.NewProof(key, http.MethodPost, h.cfg.Issuer+"/token", "", h.now)
	if err != nil {
		h.t.Fatal(err)
	}
	return p
}

// requestToken sends a token request with a fresh DPoP proof.
func (h *harness) requestToken(form url.Values) tokenResult {
	h.t.Helper()
	return h.requestTokenWith(form, dpop.Header, h.proof(h.dpop))
}

func (h *harness) requestTokenWith(form url.Values, headers ...string) tokenResult {
	h.t.Helper()
	resp, body := h.browser().post("/token", form, headers...)
	var out tokenResult
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		h.t.Fatalf("status %d, body %q: %v", resp.StatusCode, body, err)
	}
	out.status = resp.StatusCode
	return out
}

func (h *harness) verify(raw, audience string) (*token.Claims, error) {
	h.t.Helper()
	v, err := resource.NewVerifier(resource.Config{Issuer: h.cfg.Issuer, Resource: audience,
		JWKSURL: h.http.URL + "/jwks.json", Now: func() time.Time { return h.now }})
	if err != nil {
		h.t.Fatal(err)
	}
	return v.Verify(context.Background(), raw)
}

func TestTokenIsBoundToUserAgentAudienceAndScope(t *testing.T) {
	h := newHarness(t)
	got := h.requestToken(h.codeForm("assistant", h.approve("notes:read")))
	if got.status != http.StatusOK || got.TokenType != "DPoP" || got.Scope != "notes:read" || got.ExpiresIn != 300 {
		t.Fatalf("response = %+v", got)
	}
	c, err := h.verify(got.AccessToken, notes)
	if err != nil {
		t.Fatal(err)
	}
	if c.Subject != "user-alice" || c.ClientID != "assistant" || c.Actor.Subject != "assistant" || c.Scope != "notes:read" {
		t.Errorf("claims = %+v", c)
	}
	if jkt, err := dpop.Thumbprint(h.dpop); err != nil || c.Confirmation == nil || c.Confirmation.JKT != jkt {
		t.Errorf("confirmation = %+v, want key %s", c.Confirmation, jkt)
	}
	if _, err := h.verify(got.AccessToken, calendar); !errors.Is(err, token.ErrInvalid) {
		t.Errorf("another resource accepted the token: %v", err)
	}
	h.now = h.now.Add(accessTokenTTL + token.ClockSkew)
	if _, err := h.verify(got.AccessToken, notes); !errors.Is(err, token.ErrInvalid) {
		t.Errorf("an expired token was accepted: %v", err)
	}
}

func TestTokenRequestIsRefused(t *testing.T) {
	h := newHarness(t)
	tests := map[string]struct {
		client string
		mutate func(url.Values)
		code   string
	}{
		"wrong verifier":        {"assistant", func(v url.Values) { v.Set("code_verifier", strings.Repeat("x", 43)) }, "invalid_grant"},
		"no verifier":           {"assistant", func(v url.Values) { v.Del("code_verifier") }, "invalid_grant"},
		"another client's code": {"other", func(url.Values) {}, "invalid_grant"},
		"made-up code":          {"assistant", func(v url.Values) { v.Set("code", "guess") }, "invalid_grant"},
		"another resource":      {"assistant", func(v url.Values) { v.Set("resource", calendar) }, "invalid_target"},
		"no resource":           {"assistant", func(v url.Values) { v.Del("resource") }, "invalid_target"},
		"another redirect":      {"assistant", func(v url.Values) { v.Set("redirect_uri", "https://evil.example") }, "invalid_grant"},
		"repeated parameter":    {"assistant", func(v url.Values) { v.Add("code", "x") }, "invalid_request"},
		"unknown grant type":    {"assistant", func(v url.Values) { v.Set("grant_type", "password") }, "unsupported_grant_type"},
		"unauthenticated":       {"assistant", func(v url.Values) { v.Del("client_assertion") }, "invalid_client"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			form := h.codeForm(tt.client, h.approve("notes:read"))
			tt.mutate(form)
			if got := h.requestToken(form); got.Code != tt.code || got.AccessToken != "" {
				t.Errorf("response = %+v, want %s", got, tt.code)
			}
		})
	}
	t.Run("expired code", func(t *testing.T) {
		code := h.approve("notes:read")
		h.now = h.now.Add(codeTTL)
		if got := h.requestToken(h.codeForm("assistant", code)); got.Code != "invalid_grant" {
			t.Errorf("response = %+v", got)
		}
	})
}

func TestScopeInTheTokenRequestCannotWidenTheGrant(t *testing.T) {
	h := newHarness(t)
	form := h.codeForm("assistant", h.approve("notes:read"))
	form.Set("scope", "notes:read notes:write")
	if got := h.requestToken(form); got.Scope != "notes:read" {
		t.Errorf("response = %+v", got)
	}
}

func TestWrongVerifierUsesUpTheCode(t *testing.T) {
	h := newHarness(t)
	code := h.approve("notes:read")
	bad := h.codeForm("assistant", code)
	bad.Set("code_verifier", strings.Repeat("x", 43))
	h.requestToken(bad)
	if got := h.requestToken(h.codeForm("assistant", code)); got.Code != "invalid_grant" {
		t.Errorf("the code still worked: %+v", got)
	}
}

func TestReusedCodeRevokesTheGrant(t *testing.T) {
	h := newHarness(t)
	code := h.approve("notes:read")
	var accepted atomic.Int32
	forms := make([]url.Values, 5)
	for i := range forms {
		forms[i] = h.codeForm("assistant", code)
	}
	var wg sync.WaitGroup
	for _, form := range forms {
		wg.Go(func() {
			if h.requestToken(form).status == http.StatusOK {
				accepted.Add(1)
			}
		})
	}
	wg.Wait()
	if n := accepted.Load(); n != 1 {
		t.Errorf("the code was accepted %d times, want 1", n)
	}
	var revoked bool
	if err := h.pool.QueryRow(context.Background(), "SELECT revoked_at IS NOT NULL FROM grants").Scan(&revoked); err != nil {
		t.Fatal(err)
	}
	if !revoked {
		t.Error("the grant survived reuse of its code")
	}
}

func TestAnotherClientCannotUseUpACode(t *testing.T) {
	h := newHarness(t)
	code := h.approve("notes:read")
	h.requestToken(h.codeForm("other", code))
	if got := h.requestToken(h.codeForm("assistant", code)); got.status != http.StatusOK {
		t.Errorf("the owner was locked out: %+v", got)
	}
}

func TestIssuanceIsAuditedWithoutSecrets(t *testing.T) {
	h := newHarness(t)
	code := h.approve("notes:read")
	got := h.requestToken(h.codeForm("assistant", code))
	rows, err := h.pool.Query(context.Background(), "SELECT event, detail::text FROM audit_events ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var events []string
	for rows.Next() {
		var event, detail string
		if err := rows.Scan(&event, &detail); err != nil {
			t.Fatal(err)
		}
		events = append(events, event)
		if strings.Contains(detail, got.AccessToken) || strings.Contains(detail, code) {
			t.Errorf("%s records a secret", event)
		}
	}
	if want := []string{"login.succeeded", "consent.approved", "token.issued"}; !slices.Equal(events, want) {
		t.Errorf("events = %v, want %v", events, want)
	}
	if strings.Contains(h.logs.String(), got.AccessToken) || strings.Contains(h.logs.String(), code) {
		t.Error("a secret was logged")
	}
}

func TestPurgeKeepsWhatDecisionsNeed(t *testing.T) {
	h := newHarness(t)
	code := h.approve("notes:read")
	h.requestToken(h.codeForm("assistant", code))
	h.now = h.now.Add(10 * time.Minute)
	if err := h.Purge(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Reuse must still be recognised after the code itself has expired.
	h.requestToken(h.codeForm("assistant", code))
	var revoked bool
	if err := h.pool.QueryRow(context.Background(), "SELECT revoked_at IS NOT NULL FROM grants").Scan(&revoked); err != nil {
		t.Fatal(err)
	}
	if !revoked {
		t.Error("purging removed the record needed to detect reuse")
	}
}

func TestTokenRequestNeedsAFreshProof(t *testing.T) {
	h := newHarness(t)
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	used := h.proof(h.dpop)
	h.requestTokenWith(h.clientForm("assistant"), dpop.Header, used)
	forToken, err := dpop.NewProof(h.dpop, http.MethodPost, notes, "", h.now)
	if err != nil {
		t.Fatal(err)
	}
	bind := authParams()
	jkt, err := dpop.Thumbprint(h.dpop)
	if err != nil {
		t.Fatal(err)
	}
	bind.Set("dpop_jkt", jkt)
	tests := map[string]struct {
		params  url.Values
		headers []string
		code    string
	}{
		"no proof":                       {authParams(), nil, "invalid_dpop_proof"},
		"replayed proof":                 {authParams(), []string{dpop.Header, used}, "invalid_dpop_proof"},
		"proof for the MCP server":       {authParams(), []string{dpop.Header, forToken}, "invalid_dpop_proof"},
		"code bound to another key":      {bind, []string{dpop.Header, h.proof(jose.JSONWebKey{Key: k})}, "invalid_grant"},
		"code bound to key, right proof": {bind, []string{dpop.Header, h.proof(h.dpop)}, ""},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			b := h.browser()
			b.login("alice")
			code := b.answer(b.openConsent(tt.params), "approve", "notes:read").Get("code")
			if got := h.requestTokenWith(h.codeForm("assistant", code), tt.headers...); got.Code != tt.code {
				t.Errorf("response = %+v, want %q", got, tt.code)
			}
		})
	}
}

func TestBearerTokensOnlyWhereAllowed(t *testing.T) {
	h := newHarness(t)
	params := authParams()
	params.Set("client_id", "other")
	params.Set("resource", calendar)
	params.Set("scope", "calendar:read")
	b := h.browser()
	b.login("alice")
	form := h.codeForm("other", b.answer(b.openConsent(params), "approve", "calendar:read").Get("code"))
	form.Set("resource", calendar)
	got := h.requestTokenWith(form)
	if got.status != http.StatusOK || got.TokenType != "Bearer" {
		t.Fatalf("response = %+v", got)
	}
	if c, err := h.verify(got.AccessToken, calendar); err != nil || c.Confirmation != nil {
		t.Errorf("claims = %+v, err = %v", c, err)
	}
}
