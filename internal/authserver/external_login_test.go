package authserver

import (
	"crypto/ecdsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// provider is a small OpenID Connect provider that a test can make misbehave.
type provider struct {
	*httptest.Server
	key       *ecdsa.PrivateKey
	signWith  *ecdsa.PrivateKey
	claims    map[string]any // overrides
	challenge string
}

func (h *harness) newProvider() *provider {
	h.t.Helper()
	p := &provider{key: newECKey(h.t)}
	p.signWith = p.key
	mux := http.NewServeMux()
	p.Server = httptest.NewServer(mux)
	h.t.Cleanup(p.Close)
	reply := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, map[string]any{"issuer": p.URL, "authorization_endpoint": p.URL + "/authorize", "token_endpoint": p.URL + "/token",
			"jwks_uri": p.URL + "/jwks", "id_token_signing_alg_values_supported": []string{"ES256"}})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &p.key.PublicKey, KeyID: "p", Algorithm: "ES256", Use: "sig"}}})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		if !verifyPKCE(r.FormValue("code_verifier"), p.challenge) {
			http.Error(w, "PKCE", http.StatusBadRequest)
			return
		}
		claims := map[string]any{"iss": p.URL, "aud": "revokebound", "sub": "ext-1", "preferred_username": "alice",
			"nonce": r.FormValue("code"), "iat": h.now.Unix(), "exp": h.now.Add(time.Minute).Unix()}
		for k, v := range p.claims {
			claims[k] = v
		}
		s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: p.signWith}, (&jose.SignerOptions{}).WithHeader("kid", "p"))
		if err != nil {
			h.t.Error(err)
			return
		}
		raw, err := jwt.Signed(s).Claims(claims).Serialize()
		if err != nil {
			h.t.Error(err)
			return
		}
		reply(w, map[string]any{"access_token": "x", "token_type": "Bearer", "id_token": raw})
	})
	h.external = &externalLogin{cfg: ExternalLogin{Name: "Example ID", Issuer: p.URL, ClientID: "revokebound"},
		redirect: h.cfg.Issuer + externalCallbackPath, client: &http.Client{Timeout: 5 * time.Second}}
	return p
}

// begin starts a login and returns the callback the provider would send. The
// fake provider uses the nonce as the code, to hand it back in the ID token.
func (p *provider) begin(b *browser) url.Values {
	b.h.t.Helper()
	resp, body := b.get(externalLoginPath + "?next=" + grantsPath)
	u, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || !strings.HasPrefix(u.String(), p.URL+"/authorize?") {
		b.h.t.Fatalf("status %d, location %q, body %s", resp.StatusCode, u, body)
	}
	p.challenge = u.Query().Get("code_challenge")
	return url.Values{"state": {u.Query().Get("state")}, "code": {u.Query().Get("nonce")}, "iss": {p.URL}}
}

func TestExternalLogin(t *testing.T) {
	h := newHarness(t)
	p := h.newProvider()
	if _, page := h.browser().get("/login?next=" + grantsPath); !strings.Contains(page, "Continue with Example ID") {
		t.Errorf("login page = %s", page)
	}
	h.approve("notes:read") // the local alice has a grant
	var ids []string
	for range 2 { // the second login finds the same user
		b := h.browser()
		resp, _ := b.get(externalCallbackPath + "?" + p.begin(b).Encode())
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != grantsPath {
			t.Fatalf("status %d, location %s", resp.StatusCode, resp.Header.Get("Location"))
		}
		_, page := b.get(grantsPath)
		if !strings.Contains(page, "<strong>alice</strong>") {
			t.Fatalf("not logged in: %s", page)
		}
		if !strings.Contains(page, "No agent can act for you") {
			t.Error("an external user called alice became the local alice")
		}
		var id string
		if err := h.pool.QueryRow(t.Context(), "SELECT user_id FROM external_identities").Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if ids[0] != ids[1] {
		t.Error("the same person got two accounts")
	}
	if resp, _ := h.browser().post("/login", url.Values{"username": {ids[0]}, "password": {""}, "next": {grantsPath}}); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("an external user could log in locally: status %d", resp.StatusCode)
	}
}

func TestExternalLoginRefusals(t *testing.T) {
	h := newHarness(t)
	p := h.newProvider()
	refused := func(name string, b *browser, q url.Values) {
		t.Helper()
		resp, _ := b.get(externalCallbackPath + "?" + q.Encode())
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: status %d", name, resp.StatusCode)
		}
		if resp, _ := b.get(grantsPath); resp.StatusCode != http.StatusSeeOther {
			t.Errorf("%s: a session was created", name)
		}
	}
	for name, claims := range map[string]map[string]any{
		"another audience": {"aud": "someone-else"}, "another issuer": {"iss": "https://evil.example"},
		"another nonce": {"nonce": "x"}, "expired": {"exp": h.now.Add(-time.Hour).Unix()},
	} {
		p.claims = claims
		b := h.browser()
		refused(name, b, p.begin(b))
	}
	p.claims = nil
	p.signWith = newECKey(t)
	b := h.browser()
	refused("forged signature", b, p.begin(b))
	p.signWith = p.key

	attacker, victim := h.browser(), h.browser()
	refused("another browser", victim, p.begin(attacker))
	p.begin(victim)
	refused("another browser that has its own login under way", victim, p.begin(attacker))

	b = h.browser()
	q := p.begin(b)
	q.Set("iss", "https://evil.example")
	refused("mix-up", b, q)
	b = h.browser()
	q = p.begin(b)
	p.challenge = "other"
	refused("wrong PKCE", b, q)
	b = h.browser()
	q = p.begin(b)
	q.Del("code")
	refused("no code", b, q)
	b = h.browser()
	q = p.begin(b)
	h.now = h.now.Add(requestTTL)
	refused("too late", b, q)
	if resp, _ := h.browser().get(externalLoginPath + "?next=https://evil.example"); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("open redirect: status %d", resp.StatusCode)
	}
}
