package authserver

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/b2pacific/revokebound/audit"
)

const maxEventText = 200

// receiveEvents takes audit events from an MCP server. The server is trusted
// about what happened at its own tools and nothing else: the user and the agent
// come from our record of the grant.
func (s *Server) receiveEvents(w http.ResponseWriter, r *http.Request) {
	res, err := s.authenticateResource(r.Context(), r.PostForm)
	if err == nil {
		err = s.storeEvents(r.Context(), res, r.PostForm.Get("events"))
	}
	var oerr *oauthError
	switch {
	case errors.As(err, &oerr):
		writeJSON(w, oerr.Status, oerr)
	case err != nil:
		s.log.ErrorContext(r.Context(), "cannot store audit events", "error", err)
		writeJSON(w, http.StatusInternalServerError, &oauthError{Code: "server_error"})
	default:
		w.WriteHeader(http.StatusOK)
	}
}

func (s *Server) storeEvents(ctx context.Context, res *Resource, raw string) error {
	var events []audit.Event
	if err := json.Unmarshal([]byte(raw), &events); err != nil || len(events) > audit.MaxBatch {
		return badRequest("invalid_request", "events are malformed or too many")
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		for _, e := range events {
			if !validEvent(e) {
				// Refusing the batch would block the sender's queue forever.
				s.log.WarnContext(ctx, "dropped a malformed audit event", "source", res.ID)
				continue
			}
			var g grant
			err := tx.QueryRow(ctx, "SELECT "+grantColumns+" FROM grants g WHERE g.id::text = $1 AND g.resource = $2", e.Grant, res.ID).Scan(g.fields()...)
			if errors.Is(err, pgx.ErrNoRows) {
				s.log.WarnContext(ctx, "dropped an audit event about a grant for another resource", "source", res.ID)
				continue
			}
			if err != nil {
				return err
			}
			detail := map[string]any{"tool": e.Tool, "jti": e.Token, "actor": s.actor(&g).String(), "reported_at": e.At}
			if e.Reason != "" {
				detail["reason"] = e.Reason
			}
			if _, err := tx.Exec(ctx, `INSERT INTO audit_events (at, event, user_id, client_id, grant_id, detail, source, source_id)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (source, source_id) DO NOTHING`,
				s.now(), e.Kind, g.userID, g.clientID, g.id, detail, res.ID, e.ID); err != nil {
				return err
			}
		}
		return nil
	})
}

func validEvent(e audit.Event) bool {
	if e.ID == "" || !slices.Contains([]string{audit.Called, audit.Refused, audit.Saved, audit.Stopped}, e.Kind) {
		return false
	}
	for _, text := range []string{e.ID, e.Token, e.Tool, e.Reason} {
		if len(text) > maxEventText || slices.Contains([]byte(text), 0) {
			return false // PostgreSQL cannot store a zero byte
		}
	}
	return true
}
