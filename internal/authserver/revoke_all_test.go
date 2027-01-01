package authserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/b2pacific/revokebound/dpop"
)

const revokeAllButton = `action="/grants/all"`

// waitForLock returns once a connection to this test's database waits for a lock
// of this type.
func (h *harness) waitForLock(event string, done <-chan struct{}) {
	h.t.Helper()
	for waiting := false; !waiting; time.Sleep(5 * time.Millisecond) {
		select {
		case <-done:
			h.t.Fatalf("it finished without waiting for a lock (%s)", event)
		default:
		}
		if err := h.pool.QueryRow(context.Background(), `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
			WHERE datname = current_database() AND wait_event_type = 'Lock' AND wait_event = $1)`, event).Scan(&waiting); err != nil {
			h.t.Fatal(err)
		}
	}
}

func TestUserRevokesAllAgents(t *testing.T) {
	h := newHarness(t)
	sink := h.newEventSink()
	// The calendar server never answers. That must not delay the notes server.
	stuck := make(chan struct{})
	silent := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-stuck }))
	t.Cleanup(func() { close(stuck); silent.Close() })
	h.cfg.resource(calendar).EventsURL = silent.URL

	alice, bob := h.browser(), h.browser()
	alice.login("alice")
	bob.login("bob")
	first := h.requestToken(h.codeForm("assistant", h.approve("notes:read")))
	if _, page := alice.get(grantsPath); strings.Contains(page, revokeAllButton) {
		t.Error("the button is offered for a single agent")
	}
	child := h.delegate("assistant", h.dpop, first.AccessToken, "researcher", h.newProofKey(), "notes:read")
	second := h.requestToken(h.codeForm("assistant", h.approve("notes:read")))
	params := authParams()
	params.Set("client_id", "other")
	params.Set("resource", calendar)
	params.Set("scope", "calendar:read")
	form := h.codeForm("other", alice.answer(alice.openConsent(params), "approve", "calendar:read").Get("code"))
	form.Set("resource", calendar)
	third := h.requestToken(form)
	bobs := h.requestToken(h.codeForm("assistant", bob.answer(bob.openConsent(authParams()), "approve", "notes:read").Get("code")))

	tokens := []struct{ name, server, raw string }{{"first", notes, first.AccessToken}, {"sub-agent's", notes, child.AccessToken},
		{"second", notes, second.AccessToken}, {"calendar", calendar, third.AccessToken}}
	if resp, _ := alice.post("/grants/all", nil, "Sec-Fetch-Site", "cross-site"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("from another site: status %d", resp.StatusCode)
	}
	if resp, _ := h.browser().post("/grants/all", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("without a session: status %d", resp.StatusCode)
	}
	for _, tok := range tokens {
		if got, _, _ := h.introspectAs(tok.server, tok.raw); !got.Active {
			t.Fatalf("the %s token is not active before", tok.name)
		}
	}
	if _, page := alice.get(grantsPath); !strings.Contains(page, revokeAllButton) {
		t.Error("the button is missing")
	}

	if resp, _ := alice.post("/grants/all", nil); resp.Header.Get("Location") != grantsPath {
		t.Errorf("status %d, location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	for _, tok := range tokens {
		if got, _, _ := h.introspectAs(tok.server, tok.raw); got.Active {
			t.Errorf("the %s token is still active", tok.name)
		}
	}
	if got, _, _ := h.introspectAs(notes, bobs.AccessToken); !got.Active {
		t.Error("another user's agent was revoked")
	}
	if n := len(sink.events); n != 2 {
		t.Errorf("the notes server got %d events, want one for each grant the user gave", n)
	}
	_, page := alice.get(grantsPath)
	if strings.Count(page, "nothing can be") != 2 || strings.Count(page, "has not confirmed yet") != 1 {
		t.Errorf("the page does not say which server confirmed: %s", page)
	}
	if strings.Contains(page, revokeAllButton) || grantField.MatchString(page) {
		t.Error("the page still offers something to revoke")
	}
	if _, page := alice.get(activityPath); strings.Count(page, "with all other agents") != 3 {
		t.Errorf("the activity page does not show the three revocations: %s", page)
	}
	if resp, _ := alice.post("/grants/all", nil); resp.StatusCode != http.StatusSeeOther || len(sink.events) != 2 {
		t.Errorf("with nothing left: status %d, %d events", resp.StatusCode, len(sink.events))
	}
}

func TestRevokeAllReachesAnApprovalThatIsNotFinished(t *testing.T) {
	h := newHarness(t)
	h.newEventSink()
	ctx := context.Background()
	approving, revoking := h.browser(), h.browser()
	approving.login("alice")
	revoking.login("alice")
	id := approving.openConsent(authParams())
	// Stop the approval after it created the grant and before it commits.
	block, err := h.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = block.Rollback(ctx) }()
	if _, err := block.Exec(ctx, "LOCK TABLE authorization_codes IN EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	approved, revoked := make(chan struct{}), make(chan struct{})
	var code string
	go func() {
		defer close(approved)
		resp, _ := approving.post("/consent", url.Values{"request": {id}, "decision": {"approve"}, "scope": {"notes:read"}})
		_, query, _ := strings.Cut(resp.Header.Get("Location"), "?")
		v, _ := url.ParseQuery(query)
		code = v.Get("code")
	}()
	h.waitForLock("relation", approved)
	go func() {
		defer close(revoked)
		revoking.post("/grants/all", nil)
	}()
	h.waitForLock("advisory", revoked)
	if err := block.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	<-approved
	<-revoked
	if code == "" {
		t.Fatal("the approval failed")
	}
	if got := h.requestTokenWith(h.codeForm("assistant", code), dpop.Header, h.proof(h.dpop)); got.Code != "invalid_grant" {
		t.Errorf("the approval escaped the revocation: %+v", got)
	}
	// A later approval is a new decision.
	if got := h.requestToken(h.codeForm("assistant", h.approve("notes:read"))); got.AccessToken == "" {
		t.Errorf("a later approval does not work: %+v", got)
	}
}

// More than the regular run sends at a time.
func TestRevokeAllConfirmsManyGrants(t *testing.T) {
	h := newHarness(t)
	sink := h.newEventSink()
	const n = deliverBatch + 4
	b := h.browser()
	b.login("alice")
	for range n {
		b.answer(b.openConsent(authParams()), "approve", "notes:read")
	}
	go func() {
		for range sink.events { //nolint:revive // make room for more
		}
	}()
	b.post("/grants/all", nil)
	if _, page := b.get(grantsPath); strings.Count(page, "nothing can be") != n {
		t.Errorf("%d of %d are confirmed", strings.Count(page, "nothing can be"), n)
	}
}
