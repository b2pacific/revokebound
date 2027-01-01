package authserver

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// newRefreshToken stores a refresh token. That of a public client is bound to
// the DPoP key jkt, if there is one.
func newRefreshToken(ctx context.Context, tx pgx.Tx, client *Client, grantID, jkt string) (string, error) {
	if !client.Public {
		jkt = ""
	}
	secret, hash := newSecret()
	_, err := tx.Exec(ctx, "INSERT INTO refresh_tokens (token_hash, grant_id, dpop_jkt) VALUES ($1, $2, $3)", hash, grantID, jkt)
	return secret, err
}

// refresh issues another access token under a grant that is still alive.
//
// A stolen refresh token is useless without the client's private key. For that
// reason it is neither bound to a DPoP key (RFC 9449, section 5) nor rotated,
// which would cost the agent its grant whenever a response got lost (OAuth 2.1,
// section 4.3.3).
//
// A public client has no such key, so its refresh token works once and comes
// with a replacement. If one is used again, somebody else may hold it, and the
// whole grant is revoked.
func (s *Server) refresh(ctx context.Context, client *Client, form url.Values, jkt string) (*tokenResponse, error) {
	var resp *tokenResponse
	var refusal error
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var g grant
		var usedAt *time.Time
		var boundTo string
		hash := hashSecret(form.Get("refresh_token"))
		// The row lock makes concurrent uses of one token take turns.
		err := tx.QueryRow(ctx, `SELECT r.used_at, r.dpop_jkt, `+grantColumns+`
			FROM refresh_tokens r JOIN grants g ON g.id = r.grant_id
			WHERE r.token_hash = $1 AND g.client_id = $2 FOR UPDATE OF r`, hash, client.ID).
			Scan(append([]any{&usedAt, &boundTo}, g.fields()...)...)
		if errors.Is(err, pgx.ErrNoRows) {
			refusal = badRequest("invalid_grant", "the refresh token is invalid or its grant has ended")
			return nil
		}
		if err != nil {
			return err
		}
		if usedAt != nil {
			refusal = badRequest("invalid_grant", "the refresh token was already used, so its grant has ended")
			return s.revoke(ctx, tx, &g, "refresh token reused")
		}
		alive, err := s.lockAlive(ctx, tx, &g)
		if err != nil {
			return err
		}
		// The configuration may allow this agent less than when the user approved it.
		allowed := slices.DeleteFunc(slices.Clone(g.scopes), func(sc string) bool { return !slices.Contains(client.Allowed[g.resource], sc) })
		scopes := allowed
		if form.Has("scope") {
			scopes = strings.Fields(form.Get("scope"))
		}
		switch {
		case !alive:
			refusal = badRequest("invalid_grant", "the refresh token is invalid or its grant has ended")
		case boundTo != "" && boundTo != jkt:
			refusal = badRequest("invalid_grant", "the refresh token is bound to another DPoP key")
		case len(scopes) == 0 || slices.ContainsFunc(scopes, func(sc string) bool { return !slices.Contains(allowed, sc) }):
			refusal = badRequest("invalid_scope", "the user did not approve these permissions, or this agent may no longer have them")
		default:
			refusal = s.checkTarget(form, &g, jkt)
		}
		if refusal != nil {
			return s.auditRefusal(ctx, tx, &g, refusal)
		}
		g.scopes = scopes
		if resp, err = s.mint(ctx, tx, &g, jkt, ""); err != nil || !client.Public {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE refresh_tokens SET used_at = $2 WHERE token_hash = $1", hash, s.now()); err != nil {
			return err
		}
		resp.RefreshToken, err = newRefreshToken(ctx, tx, client, g.id, jkt)
		return err
	})
	if err != nil {
		return nil, err
	}
	return resp, refusal
}
