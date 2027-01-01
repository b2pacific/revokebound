package authserver

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestDurationsStayWithinTheLimit(t *testing.T) {
	for _, tt := range []struct {
		limit       int
		want, usual string
	}{
		{0, "15 minutes, 30 minutes, 1 hour", "1 hour"},
		{5, "5 minutes", "5 minutes"},
		{45, "15 minutes, 30 minutes, 45 minutes", "45 minutes"},
		{60, "15 minutes, 30 minutes, 1 hour", "1 hour"},
		{90, "15 minutes, 30 minutes, 1 hour, 90 minutes", "1 hour"},
		{30 * 24 * 60, "15 minutes, 30 minutes, 1 hour, 8 hours, 1 day, 7 days, 30 days", "1 hour"},
	} {
		c := &Config{Issuer: "https://as.example", MaxGrantMinutes: tt.limit}
		if err := c.validate(); err != nil {
			t.Error(err)
		}
		var got []string
		usual := ""
		for _, v := range c.durationViews() {
			got = append(got, v.Text)
			if v.Usual {
				usual += v.Text
			}
		}
		if s := strings.Join(got, ", "); s != tt.want || usual != tt.usual {
			t.Errorf("limit %d: %s, usually %q", tt.limit, s, usual)
		}
	}
	for _, limit := range []int{-1, 4, 30*24*60 + 1} {
		if (&Config{Issuer: "https://as.example", MaxGrantMinutes: limit}).validate() == nil {
			t.Errorf("a limit of %d minutes was accepted", limit)
		}
	}
}

// approveFor takes alice through consent and returns the agent's tokens.
func (h *harness) approveFor(b *browser, minutes string) tokenResult {
	h.t.Helper()
	form := url.Values{"request": {b.openConsent(authParams())}, "decision": {"approve"},
		"scope": {"notes:read", "notes:write"}, "minutes": {minutes}}
	resp, body := b.post("/consent", form)
	if resp.StatusCode != http.StatusSeeOther {
		h.t.Fatalf("consent: status %d, body %s", resp.StatusCode, body)
	}
	return h.requestToken(h.codeForm("assistant", callback(h.t, resp).Get("code")))
}

func TestUserChoosesHowLongAnAgentMayAct(t *testing.T) {
	h := newHarness(t)
	h.cfg.MaxGrantMinutes = 7 * 24 * 60
	b := h.browser()
	b.login("alice")
	start := h.now
	works := func(tok tokenResult) bool {
		return h.requestToken(h.refreshForm("assistant", tok.RefreshToken)).AccessToken != ""
	}
	for minutes, want := range map[string]time.Duration{"15": 15 * time.Minute, "": time.Hour, "480": 8 * time.Hour} {
		h.now = start
		tok := h.approveFor(b, minutes)
		h.now = start.Add(want - time.Second)
		if !works(tok) {
			t.Errorf("%q minutes: it ended early", minutes)
		}
		h.now = start.Add(want)
		if works(tok) {
			t.Errorf("%q minutes: it did not end", minutes)
		}
	}
	h.now = start
	before := h.countGrants()
	for _, minutes := range []string{"43200", "16", "0", "-15", "15.0", "x", "9223372036854775807"} {
		id := b.openConsent(authParams())
		resp, _ := b.post("/consent", url.Values{"request": {id}, "decision": {"approve"}, "scope": {"notes:read"}, "minutes": {minutes}})
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%q minutes, which was not offered: status %d", minutes, resp.StatusCode)
		}
	}
	if n := h.countGrants(); n != before {
		t.Errorf("%d grants were created", n-before)
	}
}

func TestGrantsPageShowsLongGrantsUntilTheyEnd(t *testing.T) {
	h := newHarness(t)
	h.cfg.MaxGrantMinutes = 7 * 24 * 60
	b := h.browser()
	b.login("alice")
	tok := h.approveFor(b, "10080")
	end := h.now.Add(7 * 24 * time.Hour)
	later := func(d time.Duration) string {
		h.now = h.now.Add(d)
		b.login("alice") // the session is shorter than the grant
		_, page := b.get(grantsPath)
		return page
	}
	if page := later(2 * 24 * time.Hour); !strings.Contains(page, "Ends by itself on "+end.UTC().Format("2 January 2006")+" at") {
		t.Errorf("the page does not name the day: %s", page)
	}
	h.revokeAs("assistant", tok.RefreshToken)
	if page := later(recentlyEnded - time.Minute); !strings.Contains(page, "Revoked.") {
		t.Errorf("a recent revocation is missing: %s", page)
	}
	if page := later(time.Minute); strings.Contains(page, "Assistant") {
		t.Errorf("an old revocation is still shown: %s", page)
	}
}

// A grant can last long after the operator took a permission away from an agent.
func TestRefreshFollowsTheConfiguration(t *testing.T) {
	h := newHarness(t)
	b := h.browser()
	b.login("alice")
	tok := h.approveFor(b, "60")
	h.cfg.client("assistant").Allowed[notes] = []string{"notes:read"}
	if got := h.requestToken(h.refreshForm("assistant", tok.RefreshToken)); got.Scope != "notes:read" {
		t.Errorf("refresh = %+v, want notes:read only", got)
	}
	form := h.refreshForm("assistant", tok.RefreshToken)
	form.Set("scope", "notes:read notes:write")
	if got := h.requestToken(form); got.Code != "invalid_scope" {
		t.Errorf("asking for it again: %+v", got)
	}
	h.cfg.client("assistant").Allowed[notes] = nil
	if got := h.requestToken(h.refreshForm("assistant", tok.RefreshToken)); got.Code != "invalid_scope" {
		t.Errorf("with nothing left: %+v", got)
	}
}
