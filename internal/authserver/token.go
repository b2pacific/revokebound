package authserver

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/b2pacific/revokebound/dpop"
	"github.com/b2pacific/revokebound/token"
)

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	Scope        string `json:"scope"`
	RefreshToken string `json:"refresh_token,omitempty"`
}

// grant is what a user allowed one client to do.
type grant struct {
	id, userID, clientID, resource string
	scopes                         []string
	expiresAt                      time.Time
	revoked                        bool
}

// tokenEndpoint issues access tokens.
func (s *Server) tokenEndpoint(w http.ResponseWriter, r *http.Request) {
	resp, err := s.issueToken(r)
	var oerr *oauthError
	switch {
	case errors.As(err, &oerr):
		writeJSON(w, oerr.Status, oerr)
	case err != nil:
		s.log.ErrorContext(r.Context(), "token request failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, &oauthError{Code: "server_error"})
	default:
		writeJSON(w, http.StatusOK, resp)
	}
}

func (s *Server) issueToken(r *http.Request) (*tokenResponse, error) {
	if ct, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || ct != "application/x-www-form-urlencoded" {
		return nil, badRequest("invalid_request", "the body must be form encoded")
	}
	if r.URL.RawQuery != "" {
		return nil, badRequest("invalid_request", "parameters belong in the body")
	}
	for _, values := range r.PostForm {
		if len(values) > 1 {
			return nil, badRequest("invalid_request", "repeated parameter")
		}
	}
	client, err := s.authenticateClient(r.Context(), r.PostForm)
	if err != nil {
		return nil, err
	}
	jkt, err := s.checkProof(r)
	if err != nil {
		return nil, err
	}
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		return s.exchangeCode(r.Context(), client, r.PostForm, jkt)
	case "refresh_token":
		return s.refresh(r.Context(), client, r.PostForm, jkt)
	case "":
		return nil, badRequest("invalid_request", "grant_type is missing")
	default:
		return nil, badRequest("unsupported_grant_type", "")
	}
}

// checkProof verifies the request's DPoP proof and returns the thumbprint of its
// key, or "" if there is no proof. checkTarget decides whether one is needed.
func (s *Server) checkProof(r *http.Request) (string, error) {
	if len(r.Header.Values(dpop.Header)) == 0 {
		return "", nil
	}
	jkt, err := s.proofs.Verify(r.Context(), r.Header, dpop.Expected{Method: http.MethodPost, URL: s.cfg.Issuer + "/token"})
	if errors.Is(err, dpop.ErrInvalid) {
		return "", badRequest("invalid_dpop_proof", err.Error())
	}
	return jkt, err
}

var errCode = badRequest("invalid_grant", "the code is invalid, expired or already used")

// exchangeCode redeems an authorization code. A code works once. If it is
// presented again, one of the two holders stole it, and there is no way to tell
// which, so the whole grant is revoked.
func (s *Server) exchangeCode(ctx context.Context, client *Client, form url.Values, jkt string) (*tokenResponse, error) {
	var resp *tokenResponse
	var refusal error // refusals commit, because they record what happened
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var redirectURI, challenge, codeJKT string
		var codeExpiry time.Time
		var consumedAt *time.Time
		g := grant{clientID: client.ID}
		hash := hashSecret(form.Get("code"))
		// The row lock makes concurrent attempts take turns. Another client's
		// attempt matches nothing, so it cannot use up a code it does not own.
		err := tx.QueryRow(ctx, `SELECT c.redirect_uri, c.code_challenge, c.dpop_jkt, c.expires_at, c.consumed_at,
				g.id, g.user_id, g.resource, g.scopes, g.expires_at, g.revoked_at IS NOT NULL
			FROM authorization_codes c JOIN grants g ON g.id = c.grant_id
			WHERE c.code_hash = $1 AND c.client_id = $2 FOR UPDATE`, hash, client.ID).
			Scan(&redirectURI, &challenge, &codeJKT, &codeExpiry, &consumedAt,
				&g.id, &g.userID, &g.resource, &g.scopes, &g.expiresAt, &g.revoked)
		if errors.Is(err, pgx.ErrNoRows) {
			refusal = errCode
			return nil
		}
		if err != nil {
			return err
		}
		if consumedAt != nil {
			refusal = errCode
			if _, err := tx.Exec(ctx, "UPDATE grants SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL", g.id, s.now()); err != nil {
				return err
			}
			return s.audit(ctx, tx, auditEvent{event: "grant.revoked", userID: g.userID, clientID: client.ID, grantID: g.id,
				detail: map[string]any{"reason": "authorization code reused"}})
		}
		// One attempt per code: a wrong verifier means the code was injected.
		if _, err := tx.Exec(ctx, "UPDATE authorization_codes SET consumed_at = $2 WHERE code_hash = $1", hash, s.now()); err != nil {
			return err
		}
		switch {
		case !s.now().Before(codeExpiry), g.revoked, !s.now().Before(g.expiresAt):
			refusal = errCode
		case !verifyPKCE(form.Get("code_verifier"), challenge):
			refusal = badRequest("invalid_grant", "code_verifier does not match")
		case codeJKT != "" && codeJKT != jkt:
			refusal = badRequest("invalid_grant", "the code is bound to another DPoP key")
		// OAuth 2.1 drops redirect_uri here, but it must match when it is sent.
		case form.Has("redirect_uri") && form.Get("redirect_uri") != redirectURI:
			refusal = badRequest("invalid_grant", "redirect_uri does not match")
		default:
			refusal = s.checkTarget(form, &g, jkt)
		}
		if refusal != nil {
			return s.auditRefusal(ctx, tx, &g, refusal)
		}
		if resp, err = s.mint(ctx, tx, &g, jkt); err != nil {
			return err
		}
		resp.RefreshToken, err = newRefreshToken(ctx, tx, g.id)
		return err
	})
	if err != nil {
		return nil, err
	}
	return resp, refusal
}

// checkTarget checks that a token request is for the grant's own resource, and
// that the token will be bound to a key if that resource demands it.
func (s *Server) checkTarget(form url.Values, g *grant, jkt string) error {
	res := s.cfg.resource(g.resource)
	switch {
	case res == nil || form.Get("resource") != g.resource:
		return badRequest("invalid_target", "resource must be the one the user approved")
	case jkt == "" && !res.AllowBearer:
		return badRequest("invalid_dpop_proof", "this resource requires a DPoP proof")
	}
	return nil
}

func (s *Server) auditRefusal(ctx context.Context, tx pgx.Tx, g *grant, refusal error) error {
	return s.audit(ctx, tx, auditEvent{event: "token.refused", userID: g.userID, clientID: g.clientID, grantID: g.id,
		detail: map[string]any{"error": refusal.Error()}})
}

// verifyPKCE checks a code verifier against its S256 challenge (RFC 7636).
func verifyPKCE(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	got := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(got), []byte(challenge)) == 1
}

// mint signs an access token for the grant's own agent and records it. The
// token never outlives the grant. It is bound to the DPoP key jkt, or is a
// bearer token if jkt is empty.
//
// The consent record is the "independent delegation basis" that lets a token
// from the authorization code grant carry act (draft-ietf-oauth-actor-profile-00,
// section 6.5).
func (s *Server) mint(ctx context.Context, tx pgx.Tx, g *grant, jkt string) (*tokenResponse, error) {
	now := s.now()
	expires := now.Add(accessTokenTTL)
	if g.expiresAt.Before(expires) {
		expires = g.expiresAt
	}
	jti, _ := newSecret()
	claims := token.Claims{
		Issuer: s.cfg.Issuer, Subject: g.userID, Audience: g.resource, ClientID: g.clientID,
		Scope: strings.Join(g.scopes, " "), ID: jti, IssuedAt: now.Unix(), Expiry: expires.Unix(),
		Actor: &token.Actor{Issuer: s.cfg.Issuer, Subject: g.clientID},
	}
	tokenType := "Bearer"
	if jkt != "" {
		tokenType, claims.Confirmation = "DPoP", &token.Confirmation{JKT: jkt}
	}
	raw, err := s.signer.sign(claims)
	if err != nil {
		return nil, err
	}
	if err := s.recordToken(ctx, tx, jti, g.id, expires); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, auditEvent{event: "token.issued", userID: g.userID, clientID: g.clientID, grantID: g.id,
		detail: map[string]any{"jti": jti, "resource": g.resource, "scope": claims.Scope, "actor": claims.Actor.String(), "type": tokenType}}); err != nil {
		return nil, err
	}
	return &tokenResponse{AccessToken: raw, TokenType: tokenType, ExpiresIn: claims.Expiry - claims.IssuedAt, Scope: claims.Scope}, nil
}
