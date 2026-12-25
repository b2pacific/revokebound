package authserver

import (
	"context"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/b2pacific/revokebound/token"
)

// grant is what one agent may do for a user at one resource. It comes from the
// user's consent, or from another agent's grant.
type grant struct {
	id, userID, clientID, resource string
	scopes                         []string
	expiresAt                      time.Time
	lineage                        []string // grant IDs, from the user's down to this one
	actors                         []string // client IDs, the current actor first
}

const grantColumns = "g.id, g.user_id, g.client_id, g.resource, g.scopes, g.expires_at, g.lineage, g.actors"

func (g *grant) fields() []any {
	return []any{&g.id, &g.userID, &g.clientID, &g.resource, &g.scopes, &g.expiresAt, &g.lineage, &g.actors}
}

// createGrant stores a grant under parent, or a root grant if parent is nil.
func (s *Server) createGrant(ctx context.Context, tx pgx.Tx, g *grant, parent *grant) error {
	if err := tx.QueryRow(ctx, "SELECT gen_random_uuid()").Scan(&g.id); err != nil {
		return err
	}
	g.lineage, g.actors = []string{g.id}, []string{g.clientID}
	if parent != nil {
		g.lineage = append(slices.Clone(parent.lineage), g.id)
		g.actors = append([]string{g.clientID}, parent.actors...)
	}
	_, err := tx.Exec(ctx, `INSERT INTO grants (id, user_id, client_id, resource, scopes, created_at, expires_at, lineage, actors)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		g.id, g.userID, g.clientID, g.resource, g.scopes, s.now(), g.expiresAt, g.lineage, g.actors)
	return err
}

// lockAlive reports whether a grant and everything it descends from are still
// alive. It keeps them that way until the transaction ends: a revocation either
// came first, and is seen here, or waits and then covers what was just issued.
func (s *Server) lockAlive(ctx context.Context, tx pgx.Tx, g *grant) (bool, error) {
	var alive bool
	err := tx.QueryRow(ctx, `WITH line AS (
			SELECT revoked_at, expires_at FROM grants WHERE id = ANY($1) ORDER BY id FOR SHARE)
		SELECT count(*) = cardinality($1) AND bool_and(revoked_at IS NULL AND expires_at > $2) FROM line`,
		g.lineage, s.now()).Scan(&alive)
	return alive, err
}

// actor returns the delegation chain in the form tokens carry.
func (s *Server) actor(g *grant) *token.Actor {
	var chain *token.Actor
	for _, id := range slices.Backward(g.actors) {
		chain = &token.Actor{Issuer: s.cfg.Issuer, Subject: id, Actor: chain}
	}
	return chain
}
