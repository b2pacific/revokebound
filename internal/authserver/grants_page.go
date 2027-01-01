package authserver

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/b2pacific/revokebound/revocation"
)

const grantsPath = "/grants"

// grantsPage shows a user which agents can act for them.
func (s *Server) grantsPage(w http.ResponseWriter, r *http.Request) {
	ses, err := s.currentSession(r)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if ses == nil {
		http.Redirect(w, r, "/login?"+url.Values{"next": {grantsPath}}.Encode(), http.StatusSeeOther)
		return
	}
	views, err := s.userGrants(r.Context(), ses.userID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	separate := 0
	for _, v := range views {
		if v.Active && v.Depth == 0 {
			separate++
		}
	}
	s.render(w, r, http.StatusOK, "grants", struct {
		Username string
		Several  bool // more than one to revoke
		Grants   []grantView
	}{ses.username, separate > 1, views})
}

// recentlyEnded is how long a grant stays on the page after it ended.
const recentlyEnded = time.Hour

// userGrants lists a user's grants that are active or ended recently, children
// below their parents.
func (s *Server) userGrants(ctx context.Context, userID string) ([]grantView, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+grantColumns+`, g.revoked_at, e.acknowledged_at,
			(SELECT bool_and(l.revoked_at IS NULL AND l.expires_at > $2) FROM grants l WHERE l.id = ANY(g.lineage))
		FROM grants g JOIN grants root ON root.id = g.lineage[1] LEFT JOIN revocation_events e ON e.grant_id = g.id
		WHERE g.user_id = $1 AND root.expires_at > $3
			AND NOT EXISTS (SELECT 1 FROM grants l WHERE l.id = ANY(g.lineage) AND l.revoked_at <= $3)
		ORDER BY root.created_at DESC, g.lineage`, userID, s.now(), s.now().Add(-recentlyEnded))
	if err != nil {
		return nil, err
	}
	views, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (grantView, error) {
		var g grant
		var revokedAt, confirmedAt *time.Time
		var v grantView
		if err := row.Scan(append(g.fields(), &revokedAt, &confirmedAt, &v.Active)...); err != nil {
			return v, err
		}
		v.ID, v.Agent, v.Resource = g.id, s.clientName(g.clientID), g.resource
		v.Depth, v.Ends = len(g.lineage)-1, endText(g.expiresAt, s.now())
		if len(g.actors) > 1 {
			v.Via = s.clientName(g.actors[1])
		}
		if revokedAt != nil {
			v.Revoked = &revokedView{Latest: revokedAt.Add(revocation.CallLimit)}
			if confirmedAt != nil {
				v.Revoked.Confirmed = *confirmedAt
			}
		}
		res := s.cfg.resource(g.resource)
		if res != nil {
			v.Resource = res.Name
		}
		for _, name := range g.scopes {
			description := name
			if res != nil && res.scope(name) != nil {
				description = res.scope(name).Description
			}
			v.Scopes = append(v.Scopes, description)
		}
		return v, nil
	})
	return views, err
}

func (s *Server) clientName(id string) string {
	if c := s.cfg.client(id); c != nil {
		return c.Name
	}
	return id // for an unregistered agent, its URL says more than its name
}

// revokeFromPage ends a grant at the user's request.
func (s *Server) revokeFromPage(w http.ResponseWriter, r *http.Request) {
	ses, err := s.currentSession(r)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if ses == nil {
		s.errorPage(w, r, http.StatusUnauthorized, "You are no longer logged in.")
		return
	}
	var g grant
	err = pgx.BeginFunc(r.Context(), s.pool, func(tx pgx.Tx) error {
		var id pgtype.UUID
		if id.Scan(r.PostForm.Get("grant")) != nil {
			return pgx.ErrNoRows
		}
		// Only the user's own grants.
		if err := tx.QueryRow(r.Context(), "SELECT "+grantColumns+" FROM grants g WHERE g.id = $1 AND g.user_id = $2",
			id, ses.userID).Scan(g.fields()...); err != nil {
			return err
		}
		return s.revoke(r.Context(), tx, &g, "revoked by the user")
	})
	if errors.Is(err, pgx.ErrNoRows) {
		s.errorPage(w, r, http.StatusNotFound, "There is no such grant.")
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.deliverNow(r.Context(), g.id)
	http.Redirect(w, r, grantsPath, http.StatusSeeOther)
}

// revokeAllFromPage ends the access of all the user's agents.
func (s *Server) revokeAllFromPage(w http.ResponseWriter, r *http.Request) {
	ses, err := s.currentSession(r)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if ses == nil {
		s.errorPage(w, r, http.StatusUnauthorized, "You are no longer logged in.")
		return
	}
	ids, err := s.revokeAll(r.Context(), ses.userID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if len(ids) > 0 {
		s.deliverNow(r.Context(), ids...)
	}
	http.Redirect(w, r, grantsPath, http.StatusSeeOther)
}
