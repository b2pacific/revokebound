package authserver

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"

	"github.com/b2pacific/revokebound/token"
)

// introspection is the answer about one token (RFC 7662), with the members
// that draft-ietf-oauth-actor-profile-00, section 8.3, requires.
type introspection struct {
	Active bool `json:"active"`
	*token.Claims
	TokenType string `json:"token_type,omitempty"`
	// Lineage is our own extension: the grants the token depends on. The MCP
	// server uses it to connect a running call to a later revocation.
	Lineage []string `json:"revokebound_lineage,omitempty"`
}

// introspect tells an MCP server whether a token is usable right now. Unlike
// the token itself, the answer reflects revocation.
func (s *Server) introspect(w http.ResponseWriter, r *http.Request) {
	res, err := s.authenticateResource(r.Context(), r.PostForm)
	var oerr *oauthError
	if errors.As(err, &oerr) {
		writeJSON(w, oerr.Status, oerr)
		return
	}
	var out introspection
	if err == nil {
		out, err = s.tokenState(r.Context(), res, r.PostForm.Get("token"))
	}
	if err != nil {
		s.log.ErrorContext(r.Context(), "introspection failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, &oauthError{Code: "server_error"})
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// tokenState never says why a token is inactive, and treats a token for another
// resource as inactive, so callers cannot learn about tokens that are not theirs.
func (s *Server) tokenState(ctx context.Context, res *Resource, raw string) (introspection, error) {
	c, err := token.Verify(ctx, raw, s.signer.key, token.Expected{Issuer: s.cfg.Issuer, Audience: res.ID, Now: s.now()})
	if errors.Is(err, token.ErrInvalid) {
		return introspection{}, nil
	}
	if err != nil {
		return introspection{}, err
	}
	var live bool
	var lineage []string
	err = s.pool.QueryRow(ctx, `SELECT bool_and(line.revoked_at IS NULL AND line.expires_at > $2), g.lineage::text[]
		FROM access_tokens t JOIN grants g ON g.id = t.grant_id JOIN grants line ON line.id = ANY(g.lineage)
		WHERE t.jti = $1 GROUP BY g.id`, c.ID, s.now()).Scan(&live, &lineage)
	if errors.Is(err, pgx.ErrNoRows) {
		return introspection{}, nil
	}
	if err != nil || !live {
		return introspection{}, err
	}
	out := introspection{Active: true, Claims: c, TokenType: "Bearer", Lineage: lineage}
	if c.Confirmation != nil {
		out.TokenType = "DPoP"
	}
	return out, nil
}

func (s *signer) key(_ context.Context, kid string) (*jose.JSONWebKey, error) {
	if keys := s.public.Key(kid); len(keys) == 1 {
		return &keys[0], nil
	}
	return nil, token.ErrUnknownKey
}

func (s *Server) recordToken(ctx context.Context, tx pgx.Tx, jti, grantID string, expires time.Time) error {
	_, err := tx.Exec(ctx, "INSERT INTO access_tokens (jti, grant_id, expires_at) VALUES ($1, $2, $3)", jti, grantID, expires)
	return err
}
