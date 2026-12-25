package e2e

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/b2pacific/revokebound/internal/notes"
)

// Run these with "make bench". Client, servers and database share one machine,
// so the numbers include the client's own signing but no real network.

// samples reports percentiles, because an average hides the slow cases.
type samples []time.Duration

func (s samples) report(b *testing.B, name string) {
	slices.Sort(s)
	at := func(p float64) float64 {
		return float64(s[min(len(s)-1, int(p*float64(len(s))))].Microseconds()) / 1000
	}
	b.ReportMetric(at(0.50), name+"p50-ms")
	b.ReportMetric(at(0.99), name+"p99-ms")
}

func timed(b *testing.B, f func() error) {
	b.Helper()
	var s samples
	for b.Loop() {
		begin := time.Now()
		if err := f(); err != nil {
			b.Fatal(err)
		}
		s = append(s, time.Since(begin))
	}
	s.report(b, "")
}

// BenchmarkIssueToken is one refresh: signed assertion, DPoP proof, new token.
func BenchmarkIssueToken(b *testing.B) {
	s := newSystem(b)
	server, tok, err := s.authorize(alice, notes.ScopeRead)
	if err != nil {
		b.Fatal(err)
	}
	timed(b, func() error {
		_, err := s.agent.Refresh(b.Context(), server, tok)
		return err
	})
}

// BenchmarkDelegate is a whole delegation: hand-off and redemption.
func BenchmarkDelegate(b *testing.B) {
	s := newSystem(b)
	server, tok, err := s.authorize(alice, notes.ScopeRead)
	if err != nil {
		b.Fatal(err)
	}
	timed(b, func() error {
		handOff, err := s.agent.Delegate(b.Context(), server, tok, "researcher", notes.ScopeRead)
		if err != nil {
			return err
		}
		_, err = s.sub.Accept(b.Context(), server, handOff)
		return err
	})
}

// BenchmarkReadCall is a tool call with every check, live introspection included.
func BenchmarkReadCall(b *testing.B) {
	s := newSystem(b)
	session := s.connect("alice", nil, notes.ScopeRead)
	timed(b, func() error {
		_, err := session.CallTool(b.Context(), &mcp.CallToolParams{Name: "list_notes", Arguments: map[string]any{}})
		return err
	})
}

// BenchmarkRevoke measures from the start of a revocation until the MCP server
// confirmed that no running call can save anything any more.
func BenchmarkRevoke(b *testing.B) {
	for name, writers := range map[string]int{"idle": 0, "8-writers": 8} {
		b.Run(name, func(b *testing.B) {
			s := newSystem(b)
			var delays samples
			for b.Loop() {
				delays = append(delays, s.timeRevocation(b, writers))
			}
			delays.report(b, "confirmed-")
			b.ReportMetric(0, "ns/op") // that would be mostly the login and consent
		})
	}
}

func (s *system) timeRevocation(b *testing.B, writers int) time.Duration {
	b.Helper()
	server, tok, err := s.authorize(alice, notes.ScopeRead, notes.ScopeWrite)
	if err != nil {
		b.Fatal(err)
	}
	session, err := s.agent.Connect(b.Context(), server, tok)
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = session.Close() }()
	var wg sync.WaitGroup
	for range writers {
		wg.Go(func() {
			for {
				res, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "create_note", Arguments: map[string]any{"title": "t", "body": "b"}})
				if err != nil || res.IsError {
					return
				}
			}
		})
	}
	if writers > 0 {
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := alice.Revoke(b.Context(), server.Auth.Issuer, "Assistant"); err != nil {
		b.Fatal(err)
	}
	wg.Wait()
	var seconds *float64
	if err := s.auth.QueryRow(b.Context(), `SELECT extract(epoch FROM acknowledged_at - revoked_at)::float8
		FROM revocation_events ORDER BY revoked_at DESC LIMIT 1`).Scan(&seconds); err != nil || seconds == nil {
		b.Fatalf("not confirmed: %v", err)
	}
	return time.Duration(*seconds * float64(time.Second))
}
