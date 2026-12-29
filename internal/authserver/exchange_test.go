package authserver

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/b2pacific/revokebound/dpop"
	"github.com/b2pacific/revokebound/token"
)

func (h *harness) newProofKey() jose.JSONWebKey {
	h.t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		h.t.Fatal(err)
	}
	return jose.JSONWebKey{Key: k}
}

func (h *harness) exchangeForm(client, subject, scope string) url.Values {
	form := h.clientForm(client)
	form.Set("grant_type", exchangeGrantType)
	form.Set("subject_token", subject)
	form.Set("subject_token_type", token.TypeURI)
	form.Set("resource", notes)
	if scope != "" {
		form.Set("scope", scope)
	}
	return form
}

// offerForm asks for a hand-off token for another agent.
func (h *harness) offerForm(from, subject, to, scope string) url.Values {
	form := h.exchangeForm(from, subject, scope)
	form.Set(delegateParam, to)
	return form
}

// delegate performs both steps. Each agent proves its own key.
func (h *harness) delegate(from string, fromKey jose.JSONWebKey, subject, to string, toKey jose.JSONWebKey, scope string) tokenResult {
	h.t.Helper()
	offer := h.requestTokenWith(h.offerForm(from, subject, to, scope), dpop.Header, h.proof(fromKey))
	if offer.status != http.StatusOK {
		h.t.Fatalf("offer from %s to %s: %+v", from, to, offer)
	}
	return h.requestTokenWith(h.exchangeForm(to, offer.AccessToken, ""), dpop.Header, h.proof(toKey))
}

func TestDelegationNarrowsAndShowsTheChain(t *testing.T) {
	h := newHarness(t)
	parent := h.requestToken(h.codeForm("assistant", h.approve("notes:read", "notes:write")))
	key := h.newProofKey()

	offer := h.requestToken(h.offerForm("assistant", parent.AccessToken, "researcher", "notes:read"))
	c, err := h.verify(offer.AccessToken, notes)
	if err != nil || c.MayAct == nil || c.MayAct.Subject != "researcher" || c.Actor.String() != "assistant" || offer.RefreshToken != "" {
		t.Fatalf("offer: claims %+v, err %v", c, err)
	}
	child := h.requestTokenWith(h.exchangeForm("researcher", offer.AccessToken, ""), dpop.Header, h.proof(key))
	c, err = h.verify(child.AccessToken, notes)
	if err != nil {
		t.Fatal(err)
	}
	jkt, err := dpop.Thumbprint(key)
	if err != nil {
		t.Fatal(err)
	}
	if c.Subject != "user-alice" || c.ClientID != "researcher" || c.Scope != "notes:read" || c.MayAct != nil ||
		c.Actor.String() != "researcher <- assistant" || c.Confirmation.JKT != jkt || child.IssuedTokenType != token.TypeURI {
		t.Errorf("claims = %+v (chain %s)", c, c.Actor)
	}
	got, _, _ := h.introspectAs(notes, child.AccessToken)
	if !got.Active || got.Actor.Subject != "researcher" {
		t.Errorf("introspection = %+v", got)
	}
	h.now = h.now.Add(accessTokenTTL + time.Minute)
	if got := h.requestTokenWith(h.refreshForm("researcher", child.RefreshToken), dpop.Header, h.proof(key)); got.Scope != "notes:read" {
		t.Errorf("the sub-agent cannot refresh: %+v", got)
	}
}

func TestDelegationRefusals(t *testing.T) {
	h := newHarness(t)
	// The user removed notes:write, although the assistant could have had it.
	parent := h.requestToken(h.codeForm("assistant", h.approve("notes:read"))).AccessToken
	key, thief := h.newProofKey(), h.newProofKey()
	hand := func() string {
		return h.requestToken(h.offerForm("assistant", parent, "researcher", "notes:read")).AccessToken
	}
	used := hand()
	h.requestTokenWith(h.exchangeForm("researcher", used, ""), dpop.Header, h.proof(key))

	tests := map[string]struct {
		form url.Values
		key  jose.JSONWebKey
		code string
	}{
		"offer more than was granted":       {h.offerForm("assistant", parent, "researcher", "notes:read notes:write"), h.dpop, "invalid_scope"},
		"offer nothing":                     {h.offerForm("assistant", parent, "researcher", " "), h.dpop, "invalid_scope"},
		"offer to an agent not on the list": {h.offerForm("assistant", parent, "other", "notes:read"), h.dpop, "actor_unauthorized"},
		"offer to an unknown agent":         {h.offerForm("assistant", parent, "ghost", "notes:read"), h.dpop, "actor_unauthorized"},
		"offer with a stolen token":         {h.offerForm("other", parent, "researcher", "notes:read"), h.dpop, "actor_unauthorized"},
		"offer without the token's key":     {h.offerForm("assistant", parent, "researcher", "notes:read"), thief, "invalid_dpop_proof"},
		"redeem someone else's hand-off":    {h.exchangeForm("other", hand(), ""), key, "actor_unauthorized"},
		"redeem an ordinary token":          {h.exchangeForm("researcher", parent, ""), key, "actor_unauthorized"},
		"redeem a hand-off twice":           {h.exchangeForm("researcher", used, ""), key, "invalid_request"},
		"redeem for more than offered":      {h.exchangeForm("researcher", hand(), "notes:read notes:write"), key, "invalid_scope"},
		"garbage subject token":             {h.exchangeForm("researcher", "x", ""), key, "invalid_request"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			if got := h.requestTokenWith(tt.form, dpop.Header, h.proof(tt.key)); got.Code != tt.code || got.AccessToken != "" {
				t.Errorf("response = %+v, want %q", got, tt.code)
			}
		})
	}
	for param, code := range map[string]string{"actor_token": "invalid_request", "audience": "invalid_target",
		"requested_token_type": "invalid_request", "subject_token_type": "invalid_request", "resource": "invalid_target"} {
		form := h.exchangeForm("researcher", hand(), "")
		form.Set(param, "something else")
		if got := h.requestTokenWith(form, dpop.Header, h.proof(key)); got.Code != code {
			t.Errorf("odd %s: %+v, want %q", param, got, code)
		}
	}
	t.Run("late", func(t *testing.T) {
		form := h.exchangeForm("researcher", hand(), "")
		h.now = h.now.Add(handOffTTL + 10*time.Second)
		form2 := h.exchangeForm("researcher", form.Get("subject_token"), "")
		if got := h.requestTokenWith(form2, dpop.Header, h.proof(key)); got.Code != "invalid_request" {
			t.Errorf("response = %+v", got)
		}
	})
}

func TestHandOffIsRedeemedOnceUnderConcurrency(t *testing.T) {
	h := newHarness(t)
	parent := h.requestToken(h.codeForm("assistant", h.approve("notes:read"))).AccessToken
	hand := h.requestToken(h.offerForm("assistant", parent, "researcher", "notes:read")).AccessToken
	key := h.newProofKey()
	results := make([]tokenResult, 8)
	var wg sync.WaitGroup
	for i := range results {
		wg.Go(func() {
			results[i] = h.requestTokenWith(h.exchangeForm("researcher", hand, ""), dpop.Header, h.proof(key))
		})
	}
	wg.Wait()
	ok := 0
	for _, r := range results {
		if r.status == http.StatusOK {
			ok++
		}
	}
	if ok != 1 {
		t.Errorf("redeemed %d times, want 1", ok)
	}
}

func TestChainDepthIsLimited(t *testing.T) {
	h := newHarness(t)
	raw := h.requestToken(h.codeForm("assistant", h.approve("notes:read"))).AccessToken
	key := h.dpop
	chain := []string{"assistant", "researcher", "d1", "d2"}
	for i := range len(chain) - 1 {
		next := h.newProofKey()
		got := h.delegate(chain[i], key, raw, chain[i+1], next, "notes:read")
		if got.status != http.StatusOK {
			t.Fatalf("hop %d: %+v", i, got)
		}
		raw, key = got.AccessToken, next
	}
	if c, err := h.verify(raw, notes); err != nil || c.Actor.String() != "d2 <- d1 <- researcher <- assistant" {
		t.Fatalf("chain %v, err %v", c, err)
	}
	if got := h.requestTokenWith(h.offerForm("d2", raw, "d3", "notes:read"), dpop.Header, h.proof(key)); got.Code != "invalid_request" {
		t.Errorf("a fifth actor: %+v", got)
	}
}

func TestChainCannotLoop(t *testing.T) {
	h := newHarness(t)
	raw := h.requestToken(h.codeForm("assistant", h.approve("notes:read"))).AccessToken
	key := h.newProofKey()
	child := h.delegate("assistant", h.dpop, raw, "researcher", key, "notes:read")
	if got := h.requestTokenWith(h.offerForm("researcher", child.AccessToken, "assistant", "notes:read"), dpop.Header, h.proof(key)); got.Code != "actor_unauthorized" {
		t.Errorf("response = %+v", got)
	}
}

// Revoking the user's grant must end every token below it, at every depth, and
// revoking in the middle must leave the part above alone.
func TestRevokedAncestorEndsItsDescendants(t *testing.T) {
	h := newHarness(t)
	parent := h.requestToken(h.codeForm("assistant", h.approve("notes:read")))
	k1, k2 := h.newProofKey(), h.newProofKey()
	child := h.delegate("assistant", h.dpop, parent.AccessToken, "researcher", k1, "notes:read")
	grandchild := h.delegate("researcher", k1, child.AccessToken, "d1", k2, "notes:read")
	pending := h.requestToken(h.offerForm("assistant", parent.AccessToken, "researcher", "notes:read")).AccessToken
	active := func(raw string) bool {
		got, _, _ := h.introspectAs(notes, raw)
		return got.Active
	}
	revoke := func(client string) {
		if _, err := h.pool.Exec(context.Background(), "UPDATE grants SET revoked_at = now() WHERE client_id = $1", client); err != nil {
			t.Fatal(err)
		}
	}
	if !active(parent.AccessToken) || !active(child.AccessToken) || !active(grandchild.AccessToken) {
		t.Fatal("all three should start active")
	}
	revoke("researcher")
	if !active(parent.AccessToken) || active(child.AccessToken) || active(grandchild.AccessToken) {
		t.Error("revoking the middle must end the lower part only")
	}
	revoke("assistant")
	if active(parent.AccessToken) {
		t.Error("the parent is still active")
	}
	for name, form := range map[string]url.Values{
		"redeem a pending hand-off": h.exchangeForm("researcher", pending, ""),
		"refresh a grandchild":      h.refreshForm("d1", grandchild.RefreshToken),
	} {
		if got := h.requestTokenWith(form, dpop.Header, h.proof(h.newProofKey())); got.AccessToken != "" {
			t.Errorf("%s still works after revocation", name)
		}
	}
}

func TestConsentNamesTheAgentsThatMayReceiveAuthority(t *testing.T) {
	h := newHarness(t)
	b := h.browser()
	b.login("alice")
	page := func(scope string) string {
		params := authParams()
		params.Set("scope", scope)
		_, body := b.get("/authorize?" + params.Encode())
		return body
	}
	// The chain is assistant, researcher, d1, d2, d3, and only four may be in it.
	// Neither d1 nor those after it may write.
	for scope, want := range map[string][]string{
		"notes:read":  {"Research Helper", "D1", "D2"},
		"notes:write": {"Research Helper"},
	} {
		body := page(scope)
		for _, name := range []string{"Research Helper", "D1", "D2", "D3"} {
			if got := strings.Contains(body, "<strong>"+name+"</strong>"); got != slices.Contains(want, name) {
				t.Errorf("%s: page names %s = %v", scope, name, got)
			}
		}
	}
}

// The sub-agent's own ceiling is a second limit, next to what the parent holds.
func TestDelegationStaysWithinTheSubAgentsCeiling(t *testing.T) {
	h := newHarness(t)
	key := h.newProofKey()
	parent := h.requestToken(h.codeForm("assistant", h.approve("notes:read", "notes:write"))).AccessToken
	child := h.delegate("assistant", h.dpop, parent, "researcher", key, "notes:read notes:write")
	if child.Scope != "notes:read notes:write" {
		t.Fatalf("child = %+v", child)
	}
	got := h.requestTokenWith(h.offerForm("researcher", child.AccessToken, "d1", "notes:write"), dpop.Header, h.proof(key))
	if got.Code != "invalid_scope" {
		t.Errorf("an agent that may only read was offered writing: %+v", got)
	}
}
