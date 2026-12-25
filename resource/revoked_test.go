package resource

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/b2pacific/revokebound/revocation"
	"github.com/b2pacific/revokebound/token"
)

func TestRevocationEventsMustBeGenuine(t *testing.T) {
	g := newGuarded(t, false)
	asKey := jose.JSONWebKey{Key: g.is.key, KeyID: "k1"}
	make := func(key jose.JSONWebKey, issuer, audience string) string {
		raw, err := revocation.Sign(key, issuer, audience, revocation.Event{Grant: "g1", RevokedAt: time.Now()}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	// Right in every way except the declared type.
	untyped := sign(t, jose.ES256, g.is.key, "k1", "JWT", map[string]any{"iss": testIssuer, "aud": testResource,
		"sub_id": map[string]string{"format": "delegation", "iss": testIssuer, "dlg_id": "g1"},
		"events": map[string]any{"urn:ietf:params:oauth:event-type:delegation-revoked": map[string]any{"revoked_at": 1}}})
	tests := []struct {
		name, body, contentType string
		status                  int
	}{
		{"forged signature", make(jose.JSONWebKey{Key: newKey(t), KeyID: "k1"}, testIssuer, testResource), revocation.ContentType, http.StatusBadRequest},
		{"unknown key", make(jose.JSONWebKey{Key: newKey(t), KeyID: "k9"}, testIssuer, testResource), revocation.ContentType, http.StatusBadRequest},
		{"for another server", make(asKey, testIssuer, "https://other.example/mcp"), revocation.ContentType, http.StatusBadRequest},
		{"from another issuer", make(asKey, "https://evil.example", testResource), revocation.ContentType, http.StatusBadRequest},
		{"an access token", g.token(t, "notes:read"), revocation.ContentType, http.StatusBadRequest},
		{"another JWT type", untyped, revocation.ContentType, http.StatusBadRequest},
		{"wrong media type", make(asKey, testIssuer, testResource), "application/json", http.StatusUnsupportedMediaType},
		{"too large", strings.Repeat("a", maxEvent+1), revocation.ContentType, http.StatusRequestEntityTooLarge},
		{"genuine", make(asKey, testIssuer, testResource), revocation.ContentType, http.StatusAccepted},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := len(g.revoked)
			resp, err := http.Post(g.URL+revocation.Path, tt.contentType, strings.NewReader(tt.body))
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != tt.status || (len(g.revoked) > before) != (tt.status == http.StatusAccepted) {
				t.Errorf("status %d, want %d; revoked %v", resp.StatusCode, tt.status, g.revoked)
			}
		})
	}
}

// A signed revocation event must not pass as an access token either.
func TestRevocationEventIsNotAnAccessToken(t *testing.T) {
	g := newGuarded(t, true)
	raw := sign(t, jose.ES256, g.is.key, "k1", revocation.Type, liveClaims())
	if resp, _ := g.send(t, call("read"), "Authorization", "Bearer "+raw); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status %d (type %s accepted as %s)", resp.StatusCode, revocation.Type, token.Type)
	}
}
