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
		var g grant
		err := tx.QueryRow(ctx, `SELECT `+grantColumns+`
			FROM refresh_tokens r JOIN grants g ON g.id = r.grant_id
			WHERE r.token_hash = $1 AND g.client_id = $2`, hashSecret(form.Get("refresh_token")), client.ID).
			Scan(g.fields()...)
		if errors.Is(err, pgx.ErrNoRows) {
			refusal = badRequest("invalid_grant", "the refresh token is invalid or its grant has ended")
			return nil
		}
		if err != nil {
			return err
		}
		alive, err := s.lockAlive(ctx, tx, &g)
		if err != nil {
			return err
		}
		scopes := g.scopes
		if form.Has("scope") {
			scopes = strings.Fields(form.Get("scope"))
		}
		switch {
		case !alive:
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
		resp, err = s.mint(ctx, tx, &g, jkt, "")
		return err
	})
	if err != nil {
		return nil, err
	}
	return resp, refusal
}
