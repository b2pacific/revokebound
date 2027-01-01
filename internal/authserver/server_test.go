package authserver

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"golang.org/x/crypto/bcrypt"

	"github.com/b2pacific/revokebound/internal/assertion"
	"github.com/b2pacific/revokebound/internal/pgtest"
)

const (
	notes        = "https://notes.example/mcp"
	calendar     = "https://calendar.example/mcp"
	redirectURI  = "http://127.0.0.1:9402/callback"
	testPassword = "correct horse"
)

type harness struct {
	*Server
	t          *testing.T
	http       *httptest.Server
	now        time.Time
	clientKeys map[string]*ecdsa.PrivateKey
	dpop       jose.JSONWebKey // the agent's proof key
	logs       *bytes.Buffer
}

// newHarness starts a server with two users (alice, bob), two agents
// (assistant, other) and two resources. Its clock only moves when a test moves it.
func newHarness(t *testing.T) *harness {
	t.Parallel()
	t.Helper()
	h := &harness{t: t, now: time.Now().Truncate(time.Second), clientKeys: map[string]*ecdsa.PrivateKey{}, logs: &bytes.Buffer{}}
	h.http = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.Handler().ServeHTTP(w, r)
	}))
	hash, err := bcrypt.GenerateFromPassword([]byte(testPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	proofKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h.dpop = jose.JSONWebKey{Key: proofKey}
	client := func(id, name string, allowed map[string][]string) Client {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		h.clientKeys[id] = k
		return Client{ID: id, Name: name, RedirectURIs: []string{redirectURI}, Allowed: allowed,
			Keys: jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &k.PublicKey, KeyID: id, Algorithm: "ES256", Use: "sig"}}}}
	}
	resourceKeys := func(id string) jose.JSONWebKeySet {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		h.clientKeys[id] = k
		return jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &k.PublicKey, KeyID: id, Algorithm: "ES256", Use: "sig"}}}
	}
	cfg := &Config{
		Issuer: "http://" + h.http.Listener.Addr().String(),
		Resources: []Resource{
			{ID: notes, Name: "Notes", Keys: resourceKeys(notes), Scopes: []Scope{
				{Name: "notes:read", Description: "Read your notes"},
				{Name: "notes:write", Description: "Create notes", Writes: true},
				{Name: "notes:delete", Description: "Delete notes", Writes: true}}},
			{ID: calendar, Name: "Calendar", Keys: resourceKeys(calendar), AllowBearer: true, Scopes: []Scope{{Name: "calendar:read", Description: "Read your calendar"}}},
		},
		Clients: []Client{
			client("assistant", "Assistant", map[string][]string{notes: {"notes:read", "notes:write"}}),
			client("other", "Other", map[string][]string{notes: {"notes:read"}, calendar: {"calendar:read"}}),
			client("researcher", "Research Helper", map[string][]string{notes: {"notes:read", "notes:write"}}),
			client("d1", "D1", map[string][]string{notes: {"notes:read"}}),
			client("d2", "D2", map[string][]string{notes: {"notes:read"}}),
			client("d3", "D3", map[string][]string{notes: {"notes:read"}}),
		},
		Users: []User{{ID: "user-alice", Username: "alice", PasswordHash: string(hash)},
			{ID: "user-bob", Username: "bob", PasswordHash: string(hash)}},
	}
	for id, to := range map[string][]string{"assistant": {"researcher"}, "researcher": {"assistant", "d1"}, "d1": {"d2"}, "d2": {"d3"}} {
		cfg.client(id).DelegatesTo = to
	}
	h.Server, err = New(context.Background(), Options{
		Config: cfg, DatabaseURL: pgtest.NewDatabase(t), KeyEncryptionKey: bytes.Repeat([]byte{7}, KeyEncryptionKeySize),
		Log: slog.New(slog.NewTextHandler(h.logs, nil)), Now: func() time.Time { return h.now },
	})
	if err != nil {
		t.Fatal(err)
	}
	h.http.Start()
	t.Cleanup(func() { h.http.Close(); h.Close() })
	return h
}

// browser is a user agent that keeps cookies and never follows redirects.
type browser struct {
	h *harness
	c *http.Client
}

func (h *harness) browser() *browser {
	jar, err := cookiejar.New(nil)
	if err != nil {
		h.t.Fatal(err)
	}
	return &browser{h, &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (b *browser) do(req *http.Request) (*http.Response, string) {
	b.h.t.Helper()
	resp, err := b.c.Do(req)
	if err != nil {
		b.h.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		b.h.t.Fatal(err)
	}
	return resp, string(body)
}

func (b *browser) get(path string) (*http.Response, string) {
	b.h.t.Helper()
	req, err := http.NewRequest(http.MethodGet, b.h.http.URL+path, nil)
	if err != nil {
		b.h.t.Fatal(err)
	}
	return b.do(req)
}

func (b *browser) post(path string, form url.Values, headers ...string) (*http.Response, string) {
	b.h.t.Helper()
	req, err := http.NewRequest(http.MethodPost, b.h.http.URL+path, strings.NewReader(form.Encode()))
	if err != nil {
		b.h.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for i := 0; i < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	return b.do(req)
}

func (b *browser) login(username string) {
	b.h.t.Helper()
	resp, body := b.post("/login", url.Values{"username": {username}, "password": {testPassword}, "next": {"/authorize?x=1"}})
	if resp.StatusCode != http.StatusSeeOther {
		b.h.t.Fatalf("login: status %d, body %s", resp.StatusCode, body)
	}
}

func newECKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// PostgreSQL cannot store a zero byte or broken UTF-8. Sending one is the
// caller's mistake and must not look like a failure of this server.
func TestTextThatCannotBeStoredIsRefused(t *testing.T) {
	h := newHarness(t)
	b := h.browser()
	b.login("alice")
	for _, bad := range []string{"a\x00b", "a\xffb"} {
		if resp, _ := b.post("/login", url.Values{"username": {bad}, "password": {"x"}, "next": {grantsPath}}); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("username %q: status %d", bad, resp.StatusCode)
		}
		params := authParams()
		params.Set("state", bad)
		if resp, _ := b.get("/authorize?" + params.Encode()); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("state %q: status %d", bad, resp.StatusCode)
		}
	}
	form := h.clientForm("assistant")
	form.Set("client_assertion", h.assertion("assistant", assertion.JWTType, h.assertionClaims("a\x00b")))
	form.Set("grant_type", "refresh_token")
	if resp, _ := b.post("/token", form); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("client ID with a zero byte: status %d", resp.StatusCode)
	}
}
