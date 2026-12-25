package authserver

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"
)

func (h *harness) refreshForm(client, refreshToken string) url.Values {
	form := h.clientForm(client)
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refreshToken)
	form.Set("resource", notes)
	return form
}

func TestRefreshOutlivesTheAccessTokenButNotTheGrant(t *testing.T) {
	h := newHarness(t)
	first := h.requestToken(h.codeForm("assistant", h.approve("notes:read", "notes:write")))
	h.now = h.now.Add(accessTokenTTL + time.Minute)
	// The same refresh token works again, so a lost response is harmless.
	for range 2 {
		got := h.requestToken(h.refreshForm("assistant", first.RefreshToken))
		if got.status != http.StatusOK || got.Scope != "notes:read notes:write" || got.RefreshToken != "" {
			t.Fatalf("refresh = %+v", got)
		}
		if live, _, _ := h.introspectAs(notes, got.AccessToken); !live.Active {
			t.Error("the refreshed token is not active")
		}
	}
	h.now = h.now.Add(grantTTL)
	if got := h.requestToken(h.refreshForm("assistant", first.RefreshToken)); got.Code != "invalid_grant" {
		t.Errorf("after the grant expired: %+v", got)
	}
}

func TestRefreshRefusals(t *testing.T) {
	h := newHarness(t)
	rt := h.requestToken(h.codeForm("assistant", h.approve("notes:read"))).RefreshToken
	tests := map[string]struct {
		client string
		change func(url.Values)
		code   string
	}{
		"stolen by another agent": {"other", func(url.Values) {}, "invalid_grant"},
		"unknown token":           {"assistant", func(v url.Values) { v.Set("refresh_token", "x") }, "invalid_grant"},
		"wider scope":             {"assistant", func(v url.Values) { v.Set("scope", "notes:read notes:write") }, "invalid_scope"},
		"empty scope":             {"assistant", func(v url.Values) { v.Set("scope", " ") }, "invalid_scope"},
		"another resource":        {"assistant", func(v url.Values) { v.Set("resource", calendar) }, "invalid_target"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			form := h.refreshForm(tt.client, rt)
			tt.change(form)
			if got := h.requestToken(form); got.Code != tt.code || got.AccessToken != "" {
				t.Errorf("response = %+v, want %q", got, tt.code)
			}
		})
	}
	if got := h.requestTokenWith(h.refreshForm("assistant", rt)); got.Code != "invalid_dpop_proof" {
		t.Errorf("without a proof: %+v", got)
	}
	if _, err := h.pool.Exec(context.Background(), "UPDATE grants SET revoked_at = now()"); err != nil {
		t.Fatal(err)
	}
	if got := h.requestToken(h.refreshForm("assistant", rt)); got.Code != "invalid_grant" {
		t.Errorf("after revocation: %+v", got)
	}
}

func TestRefreshCanNarrowOneToken(t *testing.T) {
	h := newHarness(t)
	rt := h.requestToken(h.codeForm("assistant", h.approve("notes:read", "notes:write"))).RefreshToken
	form := h.refreshForm("assistant", rt)
	form.Set("scope", "notes:read")
	if got := h.requestToken(form); got.Scope != "notes:read" {
		t.Errorf("scope = %q", got.Scope)
	}
	if got := h.requestToken(h.refreshForm("assistant", rt)); got.Scope != "notes:read notes:write" {
		t.Errorf("the grant itself was narrowed to %q", got.Scope)
	}
}
