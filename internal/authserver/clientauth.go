package authserver

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/b2pacific/revokebound/internal/assertion"
	"github.com/b2pacific/revokebound/token"
)

const (
	maxAssertionLife = 5 * time.Minute
	maxJTILength     = 256
	clockSkew        = token.ClockSkew
)

var errClient = &oauthError{Status: http.StatusUnauthorized, Code: "invalid_client", Description: "client authentication failed"}

// authenticateClient identifies the agent behind a request. A public client only
// says who it is. What protects its codes and tokens is that they are secret.
func (s *Server) authenticateClient(ctx context.Context, form url.Values) (*Client, error) {
	id, asserted := form.Get("client_id"), form.Has("client_assertion") || form.Has("client_assertion_type")
	if asserted {
		id = assertedID(form.Get("client_assertion"))
	}
	client, err := s.claimedClient(ctx, id)
	if err != nil {
		return nil, err
	}
	if !asserted && client != nil && client.Public {
		return client, nil
	}
	err = s.authenticate(ctx, form, func(id string) (jose.JSONWebKeySet, bool) {
		if client == nil || client.ID != id {
			return jose.JSONWebKeySet{}, false
		}
		return client.Keys, true
	})
	if err != nil {
		return nil, err
	}
	return client, nil
}

// assertedID returns the client an assertion says it is from, before that is
// verified, or "" if it is malformed. Then authenticate gives the reason.
func assertedID(raw string) string {
	parsed, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return ""
	}
	var claims jwt.Claims
	if err := parsed.UnsafeClaimsWithoutVerification(&claims); err != nil {
		return ""
	}
	return claims.Subject
}

// claimedClient looks up the client a request says it is from, before that is
// verified. An unregistered client is looked up on its site only if a user has
// already approved it, so strangers cannot make this server send requests.
func (s *Server) claimedClient(ctx context.Context, id string) (*Client, error) {
	if s.cfg.client(id) == nil {
		if !isDocumentURL(id) {
			return nil, nil // neither registered nor self-published
		}
		var approved bool
		if err := s.pool.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM grants WHERE client_id = $1 AND expires_at > $2)", id, s.now()).Scan(&approved); err != nil {
			return nil, err
		}
		if !approved {
			return nil, nil
		}
	}
	client, err := s.client(ctx, id)
	switch {
	case errors.Is(err, errNoClient):
		s.log.WarnContext(ctx, "client refused", "client", id, "error", err)
		return nil, nil
	case errors.Is(err, errClientUnavailable):
		return nil, &oauthError{Status: http.StatusServiceUnavailable, Code: "temporarily_unavailable", Description: "client metadata cannot be fetched right now"}
	}
	return client, err
}

// authenticateResource identifies the MCP server behind a request. Its client
// ID is its resource identifier.
func (s *Server) authenticateResource(ctx context.Context, form url.Values) (*Resource, error) {
	var res *Resource
	err := s.authenticate(ctx, form, func(id string) (jose.JSONWebKeySet, bool) {
		if res = s.cfg.resource(id); res == nil {
			return jose.JSONWebKeySet{}, false
		}
		return res.Keys, true
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

// authenticate checks a private_key_jwt client assertion (RFC 7523 as updated
// by RFC 10070) against the keys that find returns for the claimed ID. The
// caller learns only that it failed; the reason goes to the log.
func (s *Server) authenticate(ctx context.Context, form url.Values, find findKeys) error {
	reason, err := s.checkAssertion(ctx, form, find)
	if err != nil {
		return err
	}
	if reason != "" {
		s.log.WarnContext(ctx, "client authentication failed", "reason", reason)
		return errClient
	}
	return nil
}

// findKeys returns the public keys of a party, and whether it is known.
type findKeys func(id string) (jose.JSONWebKeySet, bool)

func (s *Server) checkAssertion(ctx context.Context, form url.Values, find findKeys) (reason string, _ error) {
	if form.Get("client_assertion_type") != assertion.Type {
		return "no client assertion", nil
	}
	parsed, err := jwt.ParseSigned(form.Get("client_assertion"), []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return "malformed assertion or algorithm not allowed", nil
	}
	header := parsed.Headers[0]
	// RFC 10070 recommends the explicit type. Older clients send "JWT" or none.
	switch typ, _ := header.ExtraHeaders[jose.HeaderType].(string); typ {
	case assertion.JWTType, "JWT", "":
	default:
		return "JWT of another type", nil
	}
	// The claims are not trusted yet. They only select which key must verify them.
	var claims jwt.Claims
	if err := parsed.UnsafeClaimsWithoutVerification(&claims); err != nil {
		return "malformed claims", nil
	}
	id := claims.Subject
	keys, known := find(id)
	if !known {
		return "unknown client", nil
	}
	if err := verifyWithKeys(parsed, keys, header.KeyID, &claims); err != nil {
		return "bad signature", nil
	}
	now := s.now()
	switch {
	case claims.Issuer != id || claims.Subject != id:
		return "iss and sub must be the client ID", nil
	case form.Has("client_id") && form.Get("client_id") != id:
		return "client_id does not match the assertion", nil
	// The issuer must be the only audience. Accepting the token endpoint URL, or
	// a list, lets a malicious server replay the assertion here (RFC 10070).
	case len(claims.Audience) != 1 || claims.Audience[0] != s.cfg.Issuer:
		return "wrong audience", nil
	case claims.Expiry == nil || !now.Before(claims.Expiry.Time().Add(clockSkew)):
		return "expired", nil
	case claims.Expiry.Time().After(now.Add(maxAssertionLife + clockSkew)):
		return "lifetime too long", nil
	case claims.NotBefore != nil && claims.NotBefore.Time().After(now.Add(clockSkew)):
		return "not valid yet", nil
	case claims.ID == "" || len(claims.ID) > maxJTILength:
		return "missing or oversized jti", nil
	}
	tag, err := s.pool.Exec(ctx, `INSERT INTO client_assertions (client_id, jti_hash, expires_at)
		VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
		id, hashSecret(claims.ID), claims.Expiry.Time().Add(clockSkew))
	if err != nil {
		return "", err
	}
	if tag.RowsAffected() == 0 {
		return "assertion replayed", nil
	}
	return "", nil
}

func verifyWithKeys(t *jwt.JSONWebToken, keys jose.JSONWebKeySet, kid string, dest any) error {
	for _, k := range keys.Keys {
		if (kid == "" || k.KeyID == kid) && t.Claims(k, dest) == nil {
			return nil
		}
	}
	return errors.New("no key verifies the signature")
}
