package authserver

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

const replaceBox = `name="replace"`

func TestNewApprovalCanReplaceTheOldOnes(t *testing.T) {
	h := newHarness(t)
	sink := h.newEventSink()
	b := h.browser()
	b.login("alice")
	// again approves the assistant and returns its tokens.
	again := func(replace bool) tokenResult {
		t.Helper()
		form := url.Values{"request": {b.openConsent(authParams())}, "decision": {"approve"}, "scope": {"notes:read"}}
		if replace {
			form.Set("replace", "1")
		}
		resp, body := b.post("/consent", form)
		if resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("status %d, body %s", resp.StatusCode, body)
		}
		return h.requestToken(h.codeForm("assistant", callback(t, resp).Get("code")))
	}
	page := func() string {
		_, body := b.get("/authorize?" + authParams().Encode())
		return body
	}
	if strings.Contains(page(), replaceBox) {
		t.Error("the first approval offers to end earlier access")
	}
	first := again(false)
	child := h.delegate("assistant", h.dpop, first.AccessToken, "researcher", h.newProofKey(), "notes:read")
	if p := page(); !strings.Contains(p, replaceBox) || strings.Contains(p, "times)") || strings.Contains(p, replaceBox+` value="1" checked`) {
		t.Errorf("one earlier approval: %s", p)
	}
	second := again(false)
	if !h.active(first.AccessToken) || !h.active(second.AccessToken) {
		t.Error("an approval ended another one without being asked to")
	}
	if p := page(); !strings.Contains(p, "(2 times)") {
		t.Errorf("two earlier approvals: %s", p)
	}

	// What belongs to another user or another agent must stay.
	bob := h.browser()
	bob.login("bob")
	if _, p := bob.get("/authorize?" + authParams().Encode()); strings.Contains(p, replaceBox) {
		t.Error("bob sees alice's approvals")
	}
	bobs := h.requestToken(h.codeForm("assistant", bob.answer(bob.openConsent(authParams()), "approve", "notes:read").Get("code")))
	params := authParams()
	params.Set("client_id", "other")
	params.Set("scope", "notes:read")
	others := h.requestToken(h.codeForm("other", b.answer(b.openConsent(params), "approve", "notes:read").Get("code")))

	// Refusing changes nothing, whatever is ticked.
	b.post("/consent", url.Values{"request": {b.openConsent(authParams())}, "decision": {"deny"}, "scope": {"notes:read"}, "replace": {"1"}})
	if !h.active(first.AccessToken) {
		t.Error("a refusal ended earlier access")
	}

	third := again(true)
	for name, raw := range map[string]string{"first": first.AccessToken, "second": second.AccessToken, "sub-agent's": child.AccessToken} {
		if h.active(raw) {
			t.Errorf("the %s access was not replaced", name)
		}
	}
	for name, raw := range map[string]string{"new": third.AccessToken, "bob's": bobs.AccessToken, "other agent's": others.AccessToken} {
		if !h.active(raw) {
			t.Errorf("the %s access ended too", name)
		}
	}
	if err := h.Deliver(context.Background()); err != nil || len(sink.events) != 2 {
		t.Errorf("%d events, err %v; want one for each replaced approval", len(sink.events), err)
	}
}

func TestApprovalThatIsNeverUsedEnds(t *testing.T) {
	h := newHarness(t)
	h.cfg.MaxGrantMinutes = 7 * 24 * 60
	b := h.browser()
	b.login("alice")
	used := h.approveFor(b, "10080")
	code := b.answer(b.openConsent(authParams()), "approve", "notes:read").Get("code")
	active := func() int {
		if err := h.Purge(context.Background()); err != nil {
			t.Fatal(err)
		}
		_, page := b.get(grantsPath)
		return len(grantField.FindAllString(page, -1))
	}
	h.now = h.now.Add(codeTTL)
	if n := active(); n != 2 {
		t.Errorf("%d active just after the code ended, want 2", n)
	}
	h.now = h.now.Add(codeTTL + time.Second)
	if n := active(); n != 1 {
		t.Errorf("%d active, want only the one in use", n)
	}
	if got := h.requestToken(h.codeForm("assistant", code)); got.Code != "invalid_grant" {
		t.Errorf("the old code: %+v", got)
	}
	if got := h.requestToken(h.refreshForm("assistant", used.RefreshToken)); got.AccessToken == "" {
		t.Errorf("the one in use ended: %+v", got)
	}
}
