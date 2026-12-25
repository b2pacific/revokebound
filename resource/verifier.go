// Package resource protects an MCP server with access tokens from a
// revokebound authorization server.
package resource

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/b2pacific/revokebound/token"
)

// Verifier checks access tokens locally: signature, type, issuer, audience,
// lifetime and actor chain. It cannot see revocation; Introspector can.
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
	return token.Verify(ctx, raw, v.keys.key, token.Expected{Issuer: v.issuer, Audience: v.resource, Now: v.now()})
}
