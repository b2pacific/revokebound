package e2e

import (
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/b2pacific/revokebound/internal/agent"
	"github.com/b2pacific/revokebound/internal/notes"
)

var alice = &agent.ScriptedUser{Username: "alice", Password: "pw", Approve: true}

// both returns sessions for the assistant and for a sub-agent it delegated
// reading to.
func (s *system) both() (issuer string, main, sub *mcp.ClientSession) {
	s.t.Helper()
	ctx := s.t.Context()
	server, tok, err := s.authorize(alice, notes.ScopeRead, notes.ScopeWrite)
	if err != nil {
		s.t.Fatal(err)
	}
	handOff, err := s.agent.Delegate(ctx, server, tok, "researcher", notes.ScopeRead)
	if err != nil {
		s.t.Fatal(err)
	}
	subTok, err := s.sub.Accept(ctx, server, handOff)
	if err != nil {
		s.t.Fatal(err)
	}
	if main, err = s.agent.Connect(ctx, server, tok); err != nil {
		s.t.Fatal(err)
	}
	if sub, err = s.sub.Connect(ctx, server, subTok); err != nil {
		s.t.Fatal(err)
	}
	return server.Auth.Issuer, main, sub
}

func (s *system) count() (n int) {
	s.t.Helper()
	if err := s.db.QueryRow(s.t.Context(), "SELECT count(*) FROM notes").Scan(&n); err != nil {
		s.t.Fatal(err)
	}
	return n
}

// The user revokes while the agent is in the middle of slow work.
func TestRevocationStopsRunningWorkAndSubAgents(t *testing.T) {
	s := start(t)
	ctx := t.Context()
	issuer, main, sub := s.both()
	s.list(sub)
	user, err := alice.LogIn(ctx, issuer) // now, because it can take longer than the digest
	if err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		res *mcp.CallToolResult
		err error
	}
	digest := make(chan outcome, 1)
	go func() {
		res, err := main.CallTool(ctx, &mcp.CallToolParams{Name: "write_digest", Arguments: map[string]any{}})
		digest <- outcome{res, err}
	}()
	time.Sleep(500 * time.Millisecond) // the digest takes three seconds

	status, err := user.Revoke(ctx, "Assistant")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(status, "confirmed at") {
		t.Errorf("page says %q", status)
	}
	select {
	case <-digest:
		t.Fatal("the digest finished before the revocation; the test proves nothing")
	default:
	}
	out := <-digest
	if out.err != nil || !out.res.IsError || !strings.Contains(out.res.Content[0].(*mcp.TextContent).Text, "revoked") {
		t.Errorf("digest: %+v, %v", out.res, out.err)
	}
	for name, session := range map[string]*mcp.ClientSession{"assistant": main, "sub-agent": sub} {
		if _, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "list_notes", Arguments: map[string]any{}}); err == nil {
			t.Errorf("the %s can still read", name)
		}
	}
	if n := s.count(); n != 2 {
		t.Errorf("%d notes, want the 2 seeded ones", n)
	}
}

// Agents write as fast as they can while the user revokes. Once the page
// confirms, no further note may appear.
func TestNoWriteAppearsAfterTheConfirmation(t *testing.T) {
	s := start(t)
	ctx := t.Context()
	for round := range 5 {
		issuer, main, _ := s.both()
		var written atomic.Int32
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				for {
					res, err := main.CallTool(ctx, &mcp.CallToolParams{Name: "create_note", Arguments: map[string]any{"title": "t", "body": "b"}})
					if err != nil || res.IsError {
						return
					}
					written.Add(1)
				}
			})
		}
		time.Sleep(100 * time.Millisecond)
		status, err := alice.Revoke(ctx, issuer, "Assistant")
		if err != nil || !strings.Contains(status, "confirmed at") {
			t.Fatalf("%q, %v", status, err)
		}
		confirmed := s.count()
		wg.Wait()
		if final := s.count(); final != confirmed {
			t.Fatalf("round %d: %d notes at confirmation, %d later", round, confirmed, final)
		}
		if written.Load() == 0 {
			t.Error("nothing was written, so the round proves nothing")
		}
	}
}
