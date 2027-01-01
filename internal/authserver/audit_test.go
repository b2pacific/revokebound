package authserver

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/b2pacific/revokebound/audit"
)

func (h *harness) seal() {
	h.t.Helper()
	if err := h.SealAudit(context.Background()); err != nil {
		h.t.Fatal(err)
	}
}

// tamper changes the audit tables as the owner of the database could.
func (h *harness) tamper(sql string) {
	h.t.Helper()
	for _, q := range []string{"ALTER TABLE audit_events DISABLE TRIGGER ALL", "ALTER TABLE audit_chain DISABLE TRIGGER ALL", sql} {
		if _, err := h.pool.Exec(context.Background(), q); err != nil {
			h.t.Fatal(err)
		}
	}
}

func TestAuditChainDetectsTampering(t *testing.T) {
	tests := map[string]struct {
		sql             string
		needsCheckpoint bool // only a checkpoint kept elsewhere shows it
	}{
		"changed event":       {"UPDATE audit_events SET detail = '{}' WHERE event = 'consent.approved'", false},
		"changed time":        {"UPDATE audit_events SET at = at + interval '1 microsecond' WHERE event = 'login.succeeded'", false},
		"changed user":        {"UPDATE audit_events SET user_id = 'user-bob' WHERE event = 'token.issued'", false},
		"removed from middle": {"DELETE FROM audit_chain WHERE seq = 2", false},
		"removed from end":    {"DELETE FROM audit_chain WHERE seq = (SELECT max(seq) FROM audit_chain)", true},
		"everything resealed": {"DELETE FROM audit_chain; UPDATE audit_events SET user_id = 'user-bob' WHERE event = 'token.issued'", true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.requestToken(h.codeForm("assistant", h.approve("notes:read")))
			h.seal()
			ctx := context.Background()
			known, err := h.VerifyAudit(ctx, nil)
			if err != nil || known.Seq < 3 {
				t.Fatalf("intact log: %+v, %v", known, err)
			}
			h.tamper(tt.sql)
			if name == "everything resealed" {
				h.seal()
			}
			if _, err := h.VerifyAudit(ctx, nil); (err == nil) != tt.needsCheckpoint {
				t.Errorf("without a checkpoint: %v", err)
			}
			if _, err := h.VerifyAudit(ctx, &known); err == nil {
				t.Error("the checkpoint did not reveal the change")
			}
		})
	}
}

func TestAuditChainGrowsAndStaysValid(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.approve("notes:read")
	h.seal()
	early, err := h.VerifyAudit(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		h.approve("notes:read")
	}
	var wg sync.WaitGroup
	for range 4 { // several instances may seal at once
		wg.Go(func() {
			if err := h.SealAudit(ctx); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	late, err := h.VerifyAudit(ctx, &early)
	if err != nil || late.Seq <= early.Seq {
		t.Errorf("late = %+v, err = %v", late, err)
	}
	for _, sql := range []string{"UPDATE audit_events SET event = 'x'", "DELETE FROM audit_chain", "TRUNCATE audit_events, audit_chain"} {
		if _, err := h.pool.Exec(ctx, sql); err == nil {
			t.Errorf("%q was allowed", sql)
		}
	}
}

func TestLateAuditEventsAreSealed(t *testing.T) {
	h := newHarness(t)
	ctx := t.Context()
	if _, err := h.pool.Exec(ctx, "ALTER TABLE audit_events ALTER COLUMN id RESTART WITH 1000000"); err != nil {
		t.Fatal(err)
	}
	h.approve("notes:read")
	h.seal()
	sealed := func(id int) (yes bool) {
		t.Helper()
		if err := h.pool.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM audit_chain WHERE event_id = $1)", id).Scan(&yes); err != nil {
			t.Fatal(err)
		}
		return yes
	}
	const recent, old = 1000000 - sealWindow/2, 1000000 - 2*sealWindow
	if _, err := h.pool.Exec(ctx, "INSERT INTO audit_events (id, at, event) OVERRIDING SYSTEM VALUE VALUES ($1, $3, 'x'), ($2, $3, 'x')",
		recent, old, h.now); err != nil {
		t.Fatal(err)
	}
	h.seal()
	if !sealed(recent) || sealed(old) {
		t.Errorf("each second: recent %v, old %v; want only the recent one", sealed(recent), sealed(old))
	}
	if err := h.SealLateAudit(ctx); err != nil || !sealed(old) {
		t.Errorf("the rare run left the old event out, %v", err)
	}
	if _, err := h.VerifyAudit(ctx, nil); err != nil {
		t.Error(err)
	}
}

func (h *harness) sendEvents(party string, events any) int {
	h.t.Helper()
	raw, err := json.Marshal(events)
	if err != nil {
		h.t.Fatal(err)
	}
	form := h.clientForm(party)
	form.Set("events", string(raw))
	resp, _ := h.browser().post("/audit", form)
	return resp.StatusCode
}

func TestToolEventsAreTrustedOnlyAboutOwnTools(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.approve("notes:read")
	var grantID string
	if err := h.pool.QueryRow(ctx, "SELECT id FROM grants").Scan(&grantID); err != nil {
		t.Fatal(err)
	}
	event := func(id, kind, grant string) audit.Event {
		return audit.Event{ID: id, At: h.now, Kind: kind, Grant: grant, Tool: "list_notes", Token: "t"}
	}
	count := func() (n int) {
		if err := h.pool.QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE source <> 'authserver'").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	good := []audit.Event{event("1", audit.Called, grantID)}
	if s := h.sendEvents("assistant", good); s != http.StatusUnauthorized {
		t.Errorf("an agent: status %d", s)
	}
	if h.sendEvents(calendar, good); count() != 0 {
		t.Error("a server wrote about another server's grant")
	}
	long := event("4", audit.Called, grantID)
	long.Tool = strings.Repeat("x", maxEventText+1)
	zero := event("5", audit.Called, grantID)
	zero.Reason = "a\x00b"
	mixed := []audit.Event{event("2", "consent.approved", grantID), event("3", audit.Called, "nonsense"), long, zero, good[0]}
	for range 2 { // the second delivery is a duplicate
		if s := h.sendEvents(notes, mixed); s != http.StatusOK {
			t.Errorf("status %d", s)
		}
	}
	if n := count(); n != 1 {
		t.Errorf("%d events stored, want 1", n)
	}
	var user, client string
	if err := h.pool.QueryRow(ctx, "SELECT user_id, client_id FROM audit_events WHERE source = $1", notes).Scan(&user, &client); err != nil || user != "user-alice" || client != "assistant" {
		t.Errorf("stored as %s, %s, err %v", user, client, err)
	}
	if s := h.sendEvents(notes, "nonsense"); s != http.StatusBadRequest {
		t.Errorf("malformed: status %d", s)
	}
}

func TestActivityPageShowsOnlyTheUsersOwnEvents(t *testing.T) {
	h := newHarness(t)
	h.approve("notes:read")
	alice, bob := h.browser(), h.browser()
	if resp, _ := h.browser().get("/activity"); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("without a session: status %d", resp.StatusCode)
	}
	alice.login("alice")
	bob.login("bob")
	if _, page := alice.get("/activity"); !strings.Contains(page, "You approved an agent") || !strings.Contains(page, "assistant") {
		t.Errorf("page = %s", page)
	}
	if _, page := bob.get("/activity"); strings.Contains(page, "approved") || !strings.Contains(page, "You logged in") {
		t.Errorf("bob's page = %s", page)
	}
}

// Recomputing the hash of the changed event alone must not be enough.
func TestAuditChainLinksEventsToEachOther(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.requestToken(h.codeForm("assistant", h.approve("notes:read")))
	h.seal()
	h.tamper("UPDATE audit_events SET user_id = 'user-bob' WHERE id = (SELECT event_id FROM audit_chain WHERE seq = 2)")
	var previous []byte
	e := chainedEvent{Seq: 2}
	if err := h.pool.QueryRow(ctx, "SELECT hash FROM audit_chain WHERE seq = 1").Scan(&previous); err != nil {
		t.Fatal(err)
	}
	if err := h.pool.QueryRow(ctx, "SELECT "+chainedColumns+" FROM audit_chain c JOIN audit_events e ON e.id = c.event_id WHERE c.seq = 2").
		Scan(e.fields()...); err != nil {
		t.Fatal(err)
	}
	forged, err := e.hash(previous)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.pool.Exec(ctx, "UPDATE audit_chain SET hash = $1 WHERE seq = 2", forged); err != nil {
		t.Fatal(err)
	}
	if _, err := h.VerifyAudit(ctx, nil); err == nil || !strings.Contains(err.Error(), "event 3") {
		t.Errorf("err = %v, want event 3 to expose the change", err)
	}
}
