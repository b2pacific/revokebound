package authserver

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

type introspectionResult struct {
	Active    bool   `json:"active"`
	Subject   string `json:"sub"`
	Scope     string `json:"scope"`
	TokenType string `json:"token_type"`
	Actor     struct {
		Issuer  string `json:"iss"`
		Subject string `json:"sub"`
	} `json:"act"`
	Confirmation struct {
		JKT string `json:"jkt"`
	} `json:"cnf"`
	Error string `json:"error"`
}

func (h *harness) introspectAs(party, raw string) (introspectionResult, int, string) {
	h.t.Helper()
	form := h.clientForm(party)
	form.Set("token", raw)
	resp, body := h.browser().post("/introspect", form)
	var out introspectionResult
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		h.t.Fatal(err)
	}
	return out, resp.StatusCode, body
}

func TestIntrospectionDescribesALiveToken(t *testing.T) {
	h := newHarness(t)
	tok := h.requestToken(h.codeForm("assistant", h.approve("notes:read"))).AccessToken
	got, _, _ := h.introspectAs(notes, tok)
	if !got.Active || got.Subject != "user-alice" || got.Scope != "notes:read" || got.TokenType != "DPoP" ||
		got.Actor.Subject != "assistant" || got.Actor.Issuer != h.cfg.Issuer || got.Confirmation.JKT == "" {
		t.Errorf("introspection = %+v", got)
	}
}

func TestIntrospectionOfUnusableTokensRevealsNothing(t *testing.T) {
	h := newHarness(t)
	tok := h.requestToken(h.codeForm("assistant", h.approve("notes:read"))).AccessToken
	inactive := func(name, party, raw string) {
		t.Helper()
		if _, status, body := h.introspectAs(party, raw); status != http.StatusOK || body != "{\"active\":false}\n" {
			t.Errorf("%s: status %d, body %s", name, status, body)
		}
	}
	inactive("another resource's token", calendar, tok)
	inactive("garbage", notes, "x")
	inactive("empty", notes, "")
	if _, err := h.pool.Exec(context.Background(), "UPDATE grants SET revoked_at = now()"); err != nil {
		t.Fatal(err)
	}
	inactive("revoked grant", notes, tok)
	if _, err := h.pool.Exec(context.Background(), "UPDATE grants SET revoked_at = NULL"); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := h.introspectAs(notes, tok); !got.Active {
		t.Fatal("the token should be live again")
	}
	h.now = h.now.Add(accessTokenTTL + time.Minute)
	inactive("expired", notes, tok)
}

func TestOnlyResourcesMayIntrospect(t *testing.T) {
	h := newHarness(t)
	tok := h.requestToken(h.codeForm("assistant", h.approve("notes:read"))).AccessToken
	if got, status, _ := h.introspectAs("assistant", tok); status != http.StatusUnauthorized || got.Error != "invalid_client" {
		t.Errorf("an agent got status %d, %+v", status, got)
	}
}
