package authserver

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/b2pacific/revokebound/token"
)

const (
	assertionType    = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	assertionJWTType = "client-authentication+jwt"
	maxAssertionLife = 5 * time.Minute
	maxJTILength     = 256
	clockSkew        = token.ClockSkew
)

var errClient = &oauthError{Status: http.StatusUnauthorized, Code: "invalid_client", Description: "client authentication failed"}

// authenticateClient checks a private_key_jwt client assertion (RFC 7523 as
// updated by RFC 10070). The caller learns only that it failed; the reason goes
// to the log.
func (s *Server) authenticateClient(ctx context.Context, form url.Values) (*Client, error) {
	client, reason, err := s.checkAssertion(ctx, form)
	if err != nil {
		return nil, err
	}
	if reason != "" {
		s.log.WarnContext(ctx, "client authentication failed", "reason", reason)
		return nil, errClient
	}
	return client, nil
}

func (s *Server) checkAssertion(ctx context.Context, form url.Values) (_ *Client, reason string, _ error) {
	if form.Get("client_assertion_type") != assertionType {
		return nil, "no client assertion", nil
	}
	parsed, err := jwt.ParseSigned(form.Get("client_assertion"), []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return nil, "malformed assertion or algorithm not allowed", nil
	}
	header := parsed.Headers[0]
	// RFC 10070 recommends the explicit type. Older clients send "JWT" or none.
	switch typ, _ := header.ExtraHeaders[jose.HeaderType].(string); typ {
	case assertionJWTType, "JWT", "":
	default:
		return nil, "JWT of another type", nil
	}
	// The claims are not trusted yet. They only select which key must verify them.
	var claims jwt.Claims
	if err := parsed.UnsafeClaimsWithoutVerification(&claims); err != nil {
		return nil, "malformed claims", nil
	}
	client := s.cfg.client(claims.Subject)
	if client == nil {
		return nil, "unknown client", nil
	}
	if err := verifyWithKeys(parsed, client.Keys, header.KeyID, &claims); err != nil {
		return nil, "bad signature", nil
	}
	now := s.now()
	switch {
	case claims.Issuer != client.ID || claims.Subject != client.ID:
		return nil, "iss and sub must be the client ID", nil
	case form.Has("client_id") && form.Get("client_id") != client.ID:
		return nil, "client_id does not match the assertion", nil
	// The issuer must be the only audience. Accepting the token endpoint URL, or
	// a list, lets a malicious server replay the assertion here (RFC 10070).
	case len(claims.Audience) != 1 || claims.Audience[0] != s.cfg.Issuer:
		return nil, "wrong audience", nil
	case claims.Expiry == nil || !now.Before(claims.Expiry.Time().Add(clockSkew)):
		return nil, "expired", nil
	case claims.Expiry.Time().After(now.Add(maxAssertionLife + clockSkew)):
		return nil, "lifetime too long", nil
	case claims.NotBefore != nil && claims.NotBefore.Time().After(now.Add(clockSkew)):
		return nil, "not valid yet", nil
	case claims.ID == "" || len(claims.ID) > maxJTILength:
		return nil, "missing or oversized jti", nil
	}
	tag, err := s.pool.Exec(ctx, `INSERT INTO client_assertions (client_id, jti_hash, expires_at)
		VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
		client.ID, hashSecret(claims.ID), claims.Expiry.Time().Add(clockSkew))
	if err != nil {
		return nil, "", err
	}
	if tag.RowsAffected() == 0 {
		return nil, "assertion replayed", nil
	}
	return client, "", nil
}

func verifyWithKeys(t *jwt.JSONWebToken, keys jose.JSONWebKeySet, kid string, dest any) error {
	for _, k := range keys.Keys {
		if (kid == "" || k.KeyID == kid) && t.Claims(k, dest) == nil {
			return nil
		}
	}
	return errors.New("no key verifies the signature")
}
