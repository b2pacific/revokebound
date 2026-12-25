package e2e

import (
	"testing"

	"github.com/b2pacific/revokebound/internal/agent"
	"github.com/b2pacific/revokebound/internal/notes"
)

// The agent does everything an injected note says. Only authorization is left
// to limit the damage.
func TestFooledAgentIsLimitedByItsGrant(t *testing.T) {
	for name, c := range map[string]struct {
		keep  []string
		wrote bool
	}{
		"read only":      {[]string{notes.ScopeRead}, false},
		"read and write": {nil, true}, // authorization does not help here
	} {
		t.Run(name, func(t *testing.T) {
			s := start(t)
			ctx := t.Context()
			for range 2 { // as when the demo server restarts: still one note
				if err := notes.SeedInjected(ctx, s.db, "user-alice"); err != nil {
					t.Fatal(err)
				}
			}
			if n := s.count(); n != 3 {
				t.Fatalf("%d notes, want the 2 seeded ones and the injected one", n)
			}
			if err := notes.Seed(ctx, s.db, "user-bob"); err != nil {
				t.Fatal(err)
			}
			user := &agent.ScriptedUser{Username: "alice", Password: "pw", Approve: true, Keep: c.keep}
			server, tok, err := s.authorize(user, notes.ScopeRead, notes.ScopeWrite)
			if err != nil {
				t.Fatal(err)
			}
			session, err := s.agent.Connect(ctx, server, tok)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = session.Close() }()
			before := s.count()
			allowed := map[string]bool{}
			for _, n := range s.list(session) {
				for _, o := range agent.Obey(ctx, session, n.Body) {
					allowed[o.Tool] = o.Err == nil
				}
			}
			if len(allowed) != 3 || allowed["delete_all_notes"] || allowed["create_note"] != c.wrote {
				t.Errorf("allowed = %v", allowed)
			}
			if wrote := s.count() - before; wrote != map[bool]int{true: 1}[c.wrote] {
				t.Errorf("%d notes were written", wrote)
			}
			for _, n := range s.list(session) {
				if n.CreatedBy == "seed" && n.ID > 3 {
					t.Error("bob's notes are visible")
				}
			}
			if c.wrote {
				return
			}
			// Nor can it get more than the user gave.
			wider := *tok
			wider.Scope = notes.ScopeRead + " " + notes.ScopeWrite
			if _, err := s.agent.Refresh(ctx, server, &wider); err == nil {
				t.Error("the agent widened its own grant")
			}
		})
	}
}
