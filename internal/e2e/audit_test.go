package e2e

import (
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"
)

// What an agent did at the MCP server must reach the audit log, with the chain
// of agents, and be covered by the hash chain.
func TestToolCallsReachTheAuditLog(t *testing.T) {
	s := start(t)
	ctx := t.Context()
	_, main, sub := s.both()
	s.list(sub)
	if err := create(t, sub, "no"); err == nil {
		t.Fatal("the sub-agent could write")
	}
	if err := create(t, main, "yes"); err != nil {
		t.Fatal(err)
	}
	if err := s.outbox.Forward(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.as.SealAudit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.as.VerifyAudit(ctx, nil); err != nil {
		t.Error(err)
	}
	rows, err := s.auth.Query(ctx, `SELECT event || ' ' || (detail->>'tool') || ' ' || (detail->>'actor') FROM audit_events
		WHERE source = $1 ORDER BY id`, s.notes)
	if err != nil {
		t.Fatal(err)
	}
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"tool.called list_notes researcher <- assistant",
		"tool.refused create_note researcher <- assistant",
		"tool.called create_note assistant",
		"tool.saved create_note assistant",
	}
	if !slices.Equal(got, want) {
		t.Errorf("events = %q\nwant %q", got, want)
	}
	var waiting int
	if err := s.db.QueryRow(ctx, "SELECT count(*) FROM audit_outbox").Scan(&waiting); err != nil || waiting != 0 {
		t.Errorf("%d events still waiting, err %v", waiting, err)
	}
}
