// Package resource protects an MCP server with access tokens from a
// revokebound authorization server.
package resource

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/b2pacific/revokebound/token"
)

// clockSkew is the tolerated clock difference between issuer and resource
// server. It extends the usable life of every token, so it is small.
const clockSkew = 5 * time.Second

// ErrInvalidToken wraps every reason a token is refused. Other errors mean the
// token could not be checked, which is also a refusal.
var ErrInvalidToken = errors.New("invalid token")

// Verifier checks access tokens locally: signature, type, issuer, audience,
// lifetime and actor chain. It cannot see revocation.
type Verifier struct {
	issuer   string
	resource string
	keys     *keySet
	now      func() time.Time
}

// Config configures a Verifier.
type Config struct {
	Issuer   string // expected "iss", compared exactly
	Resource string // this server's identifier, the only accepted "aud"
	JWKSURL  string
	Client   *http.Client     // defaults to http.DefaultClient
	Now      func() time.Time // defaults to time.Now
}

// NewVerifier returns a Verifier for the given configuration.
func NewVerifier(cfg Config) (*Verifier, error) {
	if cfg.Issuer == "" || cfg.Resource == "" || cfg.JWKSURL == "" {
		return nil, errors.New("issuer, resource and JWKS URL are required")
	}
	if cfg.Client == nil {
		cfg.Client = http.DefaultClient
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Verifier{
		issuer:   cfg.Issuer,
		resource: cfg.Resource,
		keys:     &keySet{url: cfg.JWKSURL, client: cfg.Client, now: cfg.Now},
		now:      cfg.Now,
	}, nil
}

// Verify checks a raw access token and returns its claims.
func (v *Verifier) Verify(ctx context.Context, raw string) (*token.Claims, error) {
	// Naming the algorithm here, not reading it from the token, is what stops
	// "none" and HMAC-with-the-public-key forgeries.
	parsed, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return nil, invalid("malformed token or algorithm not allowed")
	}
	header := parsed.Headers[0]
	if typ, _ := header.ExtraHeaders[jose.HeaderType].(string); typ != token.Type {
		return nil, invalid("not an access token")
	}
	key, err := v.keys.key(ctx, header.KeyID)
	if errors.Is(err, errUnknownKey) {
		return nil, invalid("unknown signing key")
	}
	if err != nil {
		return nil, err
	}
	var c token.Claims
	if err := parsed.Claims(key, &c); err != nil {
		return nil, invalid("bad signature or claims")
	}
	now := v.now()
	switch {
	case c.Issuer != v.issuer:
		return nil, invalid("wrong issuer")
	case c.Audience != v.resource:
		return nil, invalid("wrong audience")
	case c.Expiry == 0 || !now.Before(time.Unix(c.Expiry, 0).Add(clockSkew)):
		return nil, invalid("expired")
	case c.IssuedAt == 0 || time.Unix(c.IssuedAt, 0).After(now.Add(clockSkew)):
		return nil, invalid("issued in the future")
	case c.Subject == "" || c.ClientID == "" || c.ID == "":
		return nil, invalid("missing claims")
	}
	if err := c.Actor.Validate(); err != nil {
		return nil, invalid(err.Error())
	}
	return &c, nil
}

func invalid(reason string) error { return fmt.Errorf("%w: %s", ErrInvalidToken, reason) }
