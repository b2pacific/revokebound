package authserver

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

func newRefreshToken(ctx context.Context, tx pgx.Tx, grantID string) (string, error) {
	secret, hash := newSecret()
	_, err := tx.Exec(ctx, "INSERT INTO refresh_tokens (token_hash, grant_id) VALUES ($1, $2)", hash, grantID)
	return secret, err
}

// refresh issues another access token under a grant that is still alive.
//
// Every client here is confidential, so a stolen refresh token is useless
// without the client's private key. For that reason it is neither bound to a
// DPoP key (RFC 9449, section 5) nor rotated, which would cost the agent its
// grant whenever a response got lost (OAuth 2.1, section 4.3.3).
func (s *Server) refresh(ctx context.Context, client *Client, form url.Values, jkt string) (*tokenResponse, error) {
	var resp *tokenResponse
	var refusal error
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		g := grant{clientID: client.ID}
		// The lock on the grant means a revocation happens either before this,
		// and is seen, or after the new token is recorded, and covers it.
		err := tx.QueryRow(ctx, `SELECT g.id, g.user_id, g.resource, g.scopes, g.expires_at, g.revoked_at IS NOT NULL
			FROM refresh_tokens r JOIN grants g ON g.id = r.grant_id
			WHERE r.token_hash = $1 AND g.client_id = $2 FOR SHARE OF g`, hashSecret(form.Get("refresh_token")), client.ID).
			Scan(&g.id, &g.userID, &g.resource, &g.scopes, &g.expiresAt, &g.revoked)
		if errors.Is(err, pgx.ErrNoRows) {
			refusal = badRequest("invalid_grant", "the refresh token is invalid or its grant has ended")
			return nil
		}
		if err != nil {
			return err
		}
		scopes := g.scopes
		if form.Has("scope") {
			scopes = strings.Fields(form.Get("scope"))
		}
		switch {
		case g.revoked, !s.now().Before(g.expiresAt):
			refusal = badRequest("invalid_grant", "the refresh token is invalid or its grant has ended")
		case len(scopes) == 0 || slices.ContainsFunc(scopes, func(sc string) bool { return !slices.Contains(g.scopes, sc) }):
			refusal = badRequest("invalid_scope", "the user did not approve these permissions")
		default:
			refusal = s.checkTarget(form, &g, jkt)
		}
		if refusal != nil {
			return s.auditRefusal(ctx, tx, &g, refusal)
		}
		g.scopes = scopes
		resp, err = s.mint(ctx, tx, &g, jkt)
		return err
	})
	if err != nil {
		return nil, err
	}
	return resp, refusal
}
