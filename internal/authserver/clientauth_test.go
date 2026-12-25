package authserver

import (
	"context"
	"errors"
	"maps"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/b2pacific/revokebound/internal/assertion"
	"github.com/b2pacific/revokebound/token"
)

func (h *harness) assertion(signWith, typ string, claims map[string]any) string {
	h.t.Helper()
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: h.clientKeys[signWith]},
		(&jose.SignerOptions{}).WithType(jose.ContentType(typ)))
	if err != nil {
		h.t.Fatal(err)
	}
	raw, err := jwt.Signed(s).Claims(claims).Serialize()
	if err != nil {
		h.t.Fatal(err)
	}
	return raw
}

func (h *harness) assertionClaims(client string) map[string]any {
	jti, _ := newSecret()
	return map[string]any{"iss": client, "sub": client, "aud": h.cfg.Issuer, "jti": jti,
		"iat": h.now.Unix(), "exp": h.now.Add(time.Minute).Unix()}
}

// clientForm returns form values that authenticate the client once.
func (h *harness) clientForm(client string) url.Values {
	return url.Values{"client_assertion_type": {assertion.Type},
		"client_assertion": {h.assertion(client, assertion.JWTType, h.assertionClaims(client))}}
}

func TestClientAuthentication(t *testing.T) {
	h := newHarness(t)
	with := func(k string, v any) map[string]any {
		c := h.assertionClaims("assistant")
		maps.Copy(c, map[string]any{k: v})
		return c
	}
	tests := []struct {
		name string
		raw  string
		ok   bool
	}{
		{"valid", h.assertion("assistant", assertion.JWTType, h.assertionClaims("assistant")), true},
		{"valid, untyped JWT", h.assertion("assistant", "JWT", h.assertionClaims("assistant")), true},
		{"signed by another client", h.assertion("other", assertion.JWTType, h.assertionClaims("assistant")), false},
		{"access token as assertion", h.assertion("assistant", token.Type, h.assertionClaims("assistant")), false},
		{"unknown client", h.assertion("assistant", assertion.JWTType, h.assertionClaims("ghost")), false},
		{"issuer is not the client", h.assertion("assistant", assertion.JWTType, with("iss", "other")), false},
		{"for another server", h.assertion("assistant", assertion.JWTType, with("aud", "https://evil.example")), false},
		{"for the token endpoint", h.assertion("assistant", assertion.JWTType, with("aud", h.cfg.Issuer+"/token")), false},
		{"for several servers", h.assertion("assistant", assertion.JWTType, with("aud", []string{h.cfg.Issuer, "https://evil.example"})), false},
		{"expired", h.assertion("assistant", assertion.JWTType, with("exp", h.now.Add(-time.Minute).Unix())), false},
		{"no expiry", h.assertion("assistant", assertion.JWTType, with("exp", nil)), false},
		{"lives too long", h.assertion("assistant", assertion.JWTType, with("exp", h.now.Add(time.Hour).Unix())), false},
		{"no jti", h.assertion("assistant", assertion.JWTType, with("jti", "")), false},
		{"huge jti", h.assertion("assistant", assertion.JWTType, with("jti", strings.Repeat("x", 1000))), false},
		{"missing", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := h.authenticateClient(context.Background(),
				url.Values{"client_assertion_type": {assertion.Type}, "client_assertion": {tt.raw}})
			if tt.ok && (err != nil || c.ID != "assistant") {
				t.Errorf("client = %v, err = %v", c, err)
			}
			if !tt.ok && !errors.Is(err, errClient) {
				t.Errorf("err = %v, want invalid_client", err)
			}
		})
	}
	form := h.clientForm("assistant")
	form.Set("client_id", "other")
	if _, err := h.authenticateClient(context.Background(), form); !errors.Is(err, errClient) {
		t.Errorf("mismatched client_id: err = %v", err)
	}
}

func TestClientAssertionWorksOnceEvenConcurrently(t *testing.T) {
	h := newHarness(t)
	form := h.clientForm("assistant")
	var accepted atomic.Int32
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			if _, err := h.authenticateClient(context.Background(), form); err == nil {
				accepted.Add(1)
			}
		})
	}
	wg.Wait()
	if n := accepted.Load(); n != 1 {
		t.Errorf("accepted %d times, want 1", n)
	}
}
