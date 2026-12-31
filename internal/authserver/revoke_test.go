package authserver

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/b2pacific/revokebound/dpop"
	"github.com/b2pacific/revokebound/revocation"
)

// eventSink plays the MCP server's side of revocation delivery.
type eventSink struct {
	*httptest.Server
	status atomic.Int32
	events chan revocation.Event
}

func (h *harness) newEventSink() *eventSink {
	s := &eventSink{events: make(chan revocation.Event, 10)}
	s.status.Store(http.StatusAccepted)
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		e, err := revocation.Verify(r.Context(), string(body), h.keys.verificationKey, h.cfg.Issuer, notes)
		if err != nil {
			h.t.Errorf("bad event: %v", err)
		}
		s.events <- e
		w.WriteHeader(int(s.status.Load()))
	}))
	h.t.Cleanup(s.Close)
	h.cfg.resource(notes).EventsURL = s.URL
	return s
}

func (s *eventSink) next(t *testing.T) revocation.Event {
	t.Helper()
	select {
	case e := <-s.events:
		return e
	case <-time.After(5 * time.Second):
		t.Fatal("no event arrived")
		return revocation.Event{}
	}
}

func (h *harness) revokeAs(client, raw string) (int, string) {
	h.t.Helper()
	form := h.clientForm(client)
	form.Set("token", raw)
	resp, body := h.browser().post("/revoke", form)
	return resp.StatusCode, body
}

// The server's clock is rarely in the user's time zone, so times need a label.
func TestGrantsPageSaysWhichTimeZone(t *testing.T) {
	h := newHarness(t)
	sink := h.newEventSink()
	b := h.browser()
	b.login("alice")
	tok := h.requestToken(h.codeForm("assistant", h.approve("notes:read")))
	clock := func(d time.Duration, layout string) string { return h.now.Add(d).UTC().Format(layout) + " UTC" }
	shows := func(want string) {
		t.Helper()
		if _, body := b.get(grantsPath); !strings.Contains(body, want) {
			t.Errorf("the page does not show %q: %s", want, body)
		}
	}
	shows("Ends by itself at " + clock(grantTTL, "15:04"))
	sink.status.Store(http.StatusServiceUnavailable)
	h.revokeAs("assistant", tok.AccessToken)
	shows("until " + clock(revocation.CallLimit, "15:04:05"))
	sink.status.Store(http.StatusAccepted)
	h.now = h.now.Add(time.Minute)
	if err := h.Deliver(t.Context()); err != nil {
		t.Fatal(err)
	}
	shows("confirmed at " + clock(0, "15:04:05"))
}

func TestAgentCanGiveUpItsGrant(t *testing.T) {
	for _, kind := range []string{"access", "refresh"} {
		t.Run(kind, func(t *testing.T) {
			h := newHarness(t)
			sink := h.newEventSink()
			tok := h.requestToken(h.codeForm("assistant", h.approve("notes:read")))
			child := h.delegate("assistant", h.dpop, tok.AccessToken, "researcher", h.newProofKey(), "notes:read")
			raw := tok.AccessToken
			if kind == "refresh" {
				raw = tok.RefreshToken
			}
			if status, _ := h.revokeAs("other", raw); status != http.StatusOK || len(sink.events) != 0 {
				t.Errorf("another agent: status %d, %d events; want 200 and no effect", status, len(sink.events))
			}
			if got, _, _ := h.introspectAs(notes, tok.AccessToken); !got.Active {
				t.Fatal("another agent revoked the grant")
			}
			if status, body := h.revokeAs("assistant", raw); status != http.StatusOK {
				t.Fatalf("status %d, body %s", status, body)
			}
			if len(sink.events) != 1 {
				t.Errorf("%d events when the response arrived, want 1", len(sink.events))
			}
			for name, tk := range map[string]string{"own": tok.AccessToken, "sub-agent's": child.AccessToken} {
				if got, _, _ := h.introspectAs(notes, tk); got.Active {
					t.Errorf("the %s token is still active", name)
				}
			}
			if status, _ := h.revokeAs("assistant", "unknown"); status != http.StatusOK {
				t.Errorf("unknown token: status %d", status)
			}
		})
	}
}

// Otherwise an MCP server that does not answer delays the revocations of others.
func TestRevocationSendsOnlyItsOwnEvent(t *testing.T) {
	h := newHarness(t)
	sink := h.newEventSink()
	revoked := func() string {
		t.Helper()
		tok := h.requestToken(h.codeForm("assistant", h.approve("notes:read")))
		h.revokeAs("assistant", tok.AccessToken)
		return sink.next(t).Grant
	}
	sink.status.Store(http.StatusServiceUnavailable)
	waiting := revoked()
	sink.status.Store(http.StatusAccepted)
	h.now = h.now.Add(time.Minute) // the first event is due again
	if revoked() == waiting || len(sink.events) != 0 {
		t.Error("a revocation sent the event of another one")
	}
	if err := h.Deliver(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := sink.next(t).Grant; got != waiting {
		t.Errorf("the regular run sent %s, want %s", got, waiting)
	}
}

func TestUndeliveredRevocationIsRetriedUntilConfirmed(t *testing.T) {
	h := newHarness(t)
	sink := h.newEventSink()
	sink.status.Store(http.StatusServiceUnavailable)
	tok := h.requestToken(h.codeForm("assistant", h.approve("notes:read")))
	h.revokeAs("assistant", tok.AccessToken)
	first := sink.next(t)
	if got, _, _ := h.introspectAs(notes, tok.AccessToken); got.Active {
		t.Error("new calls must stop even though the event was not delivered")
	}
	if err := h.Deliver(context.Background()); err != nil || len(sink.events) != 0 {
		t.Errorf("retried at once, before the backoff: err %v", err)
	}
	sink.status.Store(http.StatusAccepted)
	h.now = h.now.Add(time.Second)
	if err := h.Deliver(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(sink.events) != 1 || sink.next(t).Grant != first.Grant {
		t.Error("the event was not sent again")
	}
	h.now = h.now.Add(time.Minute)
	if err := h.Deliver(context.Background()); err != nil || len(sink.events) != 0 {
		t.Errorf("sent again after the confirmation: err %v", err)
	}
}

var grantField = regexp.MustCompile(`name="grant" value="([^"]+)"`)

func TestUserRevokesOnTheGrantsPage(t *testing.T) {
	h := newHarness(t)
	sink := h.newEventSink()
	sink.status.Store(http.StatusServiceUnavailable)
	tok := h.requestToken(h.codeForm("assistant", h.approve("notes:read")))
	child := h.delegate("assistant", h.dpop, tok.AccessToken, "researcher", h.newProofKey(), "notes:read")

	if resp, _ := h.browser().get("/grants"); resp.Header.Get("Location") != "/login?next=%2Fgrants" {
		t.Errorf("without a session: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	alice, bob := h.browser(), h.browser()
	alice.login("alice")
	bob.login("bob")
	_, page := alice.get("/grants")
	ids := grantField.FindAllStringSubmatch(page, -1)
	if len(ids) != 2 || !strings.Contains(page, "Received from Assistant") {
		t.Fatalf("page = %s", page)
	}
	if _, page := bob.get("/grants"); strings.Contains(page, "Assistant") {
		t.Error("bob sees alice's agents")
	}
	form := url.Values{"grant": {ids[0][1]}} // the parent comes first
	if resp, _ := bob.post("/grants", form); resp.StatusCode != http.StatusNotFound {
		t.Errorf("bob revoking alice's grant: status %d", resp.StatusCode)
	}
	if resp, _ := alice.post("/grants", form, "Sec-Fetch-Site", "cross-site"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("posted from another site: status %d", resp.StatusCode)
	}
	if resp, _ := alice.post("/grants", url.Values{"grant": {"' OR 1=1"}}); resp.StatusCode != http.StatusNotFound {
		t.Errorf("junk grant: status %d", resp.StatusCode)
	}
	if got, _, _ := h.introspectAs(notes, child.AccessToken); !got.Active {
		t.Fatal("a refused request revoked something")
	}

	if resp, _ := alice.post("/grants", form); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if got, _, _ := h.introspectAs(notes, child.AccessToken); got.Active {
		t.Error("the sub-agent's token is still active")
	}
	if _, page = alice.get("/grants"); grantField.MatchString(page) || !strings.Contains(page, "has not confirmed yet") {
		t.Errorf("the page claims too much: %s", page)
	}
	sink.status.Store(http.StatusAccepted)
	h.now = h.now.Add(time.Second)
	if err := h.Deliver(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, page = alice.get("/grants"); !strings.Contains(page, "nothing can be") {
		t.Errorf("no confirmation shown: %s", page)
	}
}

func TestReusedCodeAlsoNotifiesTheServer(t *testing.T) {
	h := newHarness(t)
	sink := h.newEventSink()
	code := h.approve("notes:read")
	h.requestToken(h.codeForm("assistant", code))
	h.requestTokenWith(h.codeForm("assistant", code), dpop.Header, h.proof(h.dpop))
	if err := h.Deliver(context.Background()); err != nil || len(sink.events) != 1 {
		t.Errorf("%d events, err %v", len(sink.events), err)
	}
}
