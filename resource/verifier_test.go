package resource

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/b2pacific/revokebound/token"
)

const (
	testIssuer   = "https://as.example"
	testResource = "https://notes.example/mcp"
)

var testNow = time.Unix(1_800_000_000, 0)

type issuer struct {
	key     *ecdsa.PrivateKey
	jwks    *httptest.Server
	fetches atomic.Int32
	down    atomic.Bool
}

func newIssuer(t testing.TB) *issuer {
	t.Helper()
	is := &issuer{key: newKey(t)}
	is.jwks = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		is.fetches.Add(1)
		if is.down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &is.key.PublicKey, KeyID: "k1", Algorithm: "ES256", Use: "sig"},
		}})
	}))
	t.Cleanup(is.jwks.Close)
	return is
}

func newKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func (is *issuer) verifier(t testing.TB, now func() time.Time) *Verifier {
	t.Helper()
	v, err := NewVerifier(Config{Issuer: testIssuer, Resource: testResource, JWKSURL: is.jwks.URL, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func validClaims() token.Claims {
	return token.Claims{
		Issuer: testIssuer, Subject: "user-1", Audience: testResource, ClientID: "assistant",
		Scope: "notes:read", ID: "t1", IssuedAt: testNow.Unix(), Expiry: testNow.Add(5 * time.Minute).Unix(),
		Actor: &token.Actor{Issuer: testIssuer, Subject: "assistant"},
	}
}

func sign(t testing.TB, alg jose.SignatureAlgorithm, key any, kid, typ string, claims any) string {
	t.Helper()
	opts := (&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader("kid", kid)
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, opts)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jwt.Signed(s).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func fixed() time.Time { return testNow }

func TestVerifyAcceptsAValidToken(t *testing.T) {
	is := newIssuer(t)
	c, err := is.verifier(t, fixed).Verify(context.Background(), sign(t, jose.ES256, is.key, "k1", token.Type, validClaims()))
	if err != nil {
		t.Fatal(err)
	}
	if c.Subject != "user-1" || c.Actor.Subject != "assistant" {
		t.Errorf("claims = %+v", c)
	}
}

func TestVerifyRejectsBadClaims(t *testing.T) {
	is := newIssuer(t)
	v := is.verifier(t, fixed)
	tests := map[string]func(*token.Claims){
		"another resource's token": func(c *token.Claims) { c.Audience = "https://calendar.example/mcp" },
		"audience prefix":          func(c *token.Claims) { c.Audience = "https://notes.example" },
		"another issuer":           func(c *token.Claims) { c.Issuer = "https://evil.example" },
		"expired":                  func(c *token.Claims) { c.Expiry = testNow.Add(-token.ClockSkew).Unix() },
		"no expiry":                func(c *token.Claims) { c.Expiry = 0 },
		"issued in the future":     func(c *token.Claims) { c.IssuedAt = testNow.Add(time.Minute).Unix() },
		"no subject":               func(c *token.Claims) { c.Subject = "" },
		"no client":                func(c *token.Claims) { c.ClientID = "" },
		"no token ID":              func(c *token.Claims) { c.ID = "" },
		"no actor":                 func(c *token.Claims) { c.Actor = nil },
		"unknown key confirmation": func(c *token.Claims) { c.Confirmation = &token.Confirmation{} },
		"actor without issuer":     func(c *token.Claims) { c.Actor.Issuer = "" },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			c := validClaims()
			mutate(&c)
			_, err := v.Verify(context.Background(), sign(t, jose.ES256, is.key, "k1", token.Type, c))
			if !errors.Is(err, token.ErrInvalid) {
				t.Errorf("err = %v, want token.ErrInvalid", err)
			}
		})
	}
}

func TestVerifyRejectsForgeries(t *testing.T) {
	is := newIssuer(t)
	v := is.verifier(t, fixed)
	pub, err := x509.MarshalPKIXPublicKey(&is.key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	good := sign(t, jose.ES256, is.key, "k1", token.Type, validClaims())
	parts := strings.Split(good, ".")
	multi := map[string]any{
		"iss": testIssuer, "sub": "user-1", "aud": []string{testResource, "https://calendar.example/mcp"},
		"client_id": "assistant", "jti": "t1", "iat": testNow.Unix(), "exp": testNow.Add(time.Minute).Unix(),
		"act": map[string]string{"iss": testIssuer, "sub": "assistant"},
	}
	tests := map[string]string{
		"empty":                      "",
		"garbage":                    "a.b.c",
		"alg none":                   "eyJhbGciOiJub25lIiwidHlwIjoiYXQrand0Iiwia2lkIjoiazEifQ." + parts[1] + ".",
		"no signature":               parts[0] + "." + parts[1] + ".",
		"another key, same key ID":   sign(t, jose.ES256, newKey(t), "k1", token.Type, validClaims()),
		"unknown key ID":             sign(t, jose.ES256, is.key, "k2", token.Type, validClaims()),
		"HMAC with the public key":   sign(t, jose.HS256, pub, "k1", token.Type, validClaims()),
		"client assertion as token":  sign(t, jose.ES256, is.key, "k1", "client-authentication+jwt", validClaims()),
		"plain JWT":                  sign(t, jose.ES256, is.key, "k1", "JWT", validClaims()),
		"valid for several audience": sign(t, jose.ES256, is.key, "k1", token.Type, multi),
	}
	for name, raw := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := v.Verify(context.Background(), raw); !errors.Is(err, token.ErrInvalid) {
				t.Errorf("err = %v, want token.ErrInvalid", err)
			}
		})
	}
}

func TestUnknownKeyIDsDoNotFloodTheIssuer(t *testing.T) {
	is := newIssuer(t)
	v := is.verifier(t, fixed)
	raw := sign(t, jose.ES256, is.key, "made-up", token.Type, validClaims())
	for range 20 {
		if _, err := v.Verify(context.Background(), raw); !errors.Is(err, token.ErrInvalid) {
			t.Fatalf("err = %v", err)
		}
	}
	if n := is.fetches.Load(); n != 1 {
		t.Errorf("fetches = %d, want 1", n)
	}
}

func TestStaleKeysAreNotTrustedWhenTheIssuerIsDown(t *testing.T) {
	is := newIssuer(t)
	now := testNow
	v := is.verifier(t, func() time.Time { return now })
	c := validClaims()
	c.Expiry = testNow.Add(time.Hour).Unix()
	raw := sign(t, jose.ES256, is.key, "k1", token.Type, c)
	if _, err := v.Verify(context.Background(), raw); err != nil {
		t.Fatal(err)
	}
	is.down.Store(true)
	now = testNow.Add(keySetMaxAge - time.Second)
	if _, err := v.Verify(context.Background(), raw); err != nil {
		t.Errorf("cached key should still work: %v", err)
	}
	now = testNow.Add(keySetMaxAge)
	for range 2 { // the second call hits the retry limit, and must also refuse
		if _, err := v.Verify(context.Background(), raw); err == nil {
			t.Error("a stale key was trusted")
		}
	}
}
