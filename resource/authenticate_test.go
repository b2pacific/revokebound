package resource

import (
	"net/http"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"

	"github.com/b2pacific/revokebound/dpop"
	"github.com/b2pacific/revokebound/token"
)

func TestStolenTokenIsUseless(t *testing.T) {
	g := newGuarded(t, true) // even a server that accepts bearer tokens
	raw := g.token(t, "notes:read")
	thief := jose.JSONWebKey{Key: newKey(t)}
	used := g.proof(t, g.key, raw)
	if resp, body := g.send(t, call("read"), "Authorization", "DPoP "+raw, dpop.Header, used); resp.StatusCode != http.StatusOK {
		t.Fatalf("the agent itself was refused: %d %s", resp.StatusCode, body)
	}
	before := g.as.calls.Load()
	tests := map[string][]string{
		"as a bearer token":            {"Authorization", "Bearer " + raw},
		"as a bearer token with proof": {"Authorization", "Bearer " + raw, dpop.Header, g.proof(t, g.key, raw)},
		"without a proof":              {"Authorization", "DPoP " + raw},
		"with the thief's own proof":   {"Authorization", "DPoP " + raw, dpop.Header, g.proof(t, thief, raw)},
		"with a captured proof":        {"Authorization", "DPoP " + raw, dpop.Header, used},
		"with a proof for another one": {"Authorization", "DPoP " + raw, dpop.Header, g.proof(t, g.key, "another")},
		"two Authorization headers":    {"Authorization", "DPoP " + raw, "Authorization", "Bearer " + raw},
	}
	for name, headers := range tests {
		t.Run(name, func(t *testing.T) {
			resp, body := g.send(t, call("read"), headers...)
			if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(resp.Header.Get("WWW-Authenticate"), "DPoP algs=") {
				t.Errorf("status %d, challenge %q, body %s", resp.StatusCode, resp.Header.Get("WWW-Authenticate"), body)
			}
		})
	}
	if n := g.reads.Load(); n != 1 {
		t.Errorf("the tool ran %d times, want 1", n)
	}
	if g.as.calls.Load() != before {
		t.Error("a refused presentation reached the authorization server")
	}
}

func TestBearerTokenOnlyWhereAllowed(t *testing.T) {
	for _, allowed := range []bool{true, false} {
		g := newGuarded(t, allowed)
		raw := sign(t, jose.ES256, g.is.key, "k1", token.Type, liveClaims())
		resp, _ := g.send(t, call("read"), "Authorization", "Bearer "+raw)
		if ok := resp.StatusCode == http.StatusOK; ok != allowed {
			t.Errorf("allowed = %t, status %d", allowed, resp.StatusCode)
		}
	}
}

func TestInactiveTokenIsRefusedAtOnce(t *testing.T) {
	g := newGuarded(t, false)
	raw := g.token(t, "notes:read")
	if resp, _ := g.post(t, raw, call("read")); resp.StatusCode != http.StatusOK {
		t.Fatal("the token should work first")
	}
	g.as.inactive.Store(true)
	resp, _ := g.post(t, raw, call("read"))
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(resp.Header.Get("WWW-Authenticate"), "invalid_token") || g.reads.Load() != 1 {
		t.Errorf("status %d after revocation, tool ran %d times", resp.StatusCode, g.reads.Load())
	}
}

func TestUnavailableAuthorizationServerMeansNoAccess(t *testing.T) {
	for name, status := range map[string]int32{"failing": http.StatusInternalServerError, "redirecting": http.StatusTemporaryRedirect} {
		t.Run(name, func(t *testing.T) {
			g := newGuarded(t, false)
			g.as.status.Store(status)
			resp, body := g.post(t, g.token(t, "notes:read"), call("read"))
			if resp.StatusCode != http.StatusServiceUnavailable || g.reads.Load() != 0 {
				t.Errorf("status %d, body %s, tool ran %d times", resp.StatusCode, body, g.reads.Load())
			}
			if n := g.as.calls.Load(); n != 1 {
				t.Errorf("%d requests, want 1: the token must not follow a redirect", n)
			}
		})
	}
	t.Run("unreachable", func(t *testing.T) {
		g := newGuarded(t, false)
		g.as.Close()
		if resp, _ := g.post(t, g.token(t, "notes:read"), call("read")); resp.StatusCode != http.StatusServiceUnavailable || g.reads.Load() != 0 {
			t.Errorf("status %d, tool ran %d times", resp.StatusCode, g.reads.Load())
		}
	})
}
