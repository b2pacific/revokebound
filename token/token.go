// Package token defines the claims of the access tokens that the authorization
// server issues and resource servers accept.
package token

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Type is the JWT "typ" header of an access token (RFC 9068, section 2.1).
// Checking it stops other JWTs signed by the same issuer from being used as
// access tokens.
const Type = "at+jwt"

// TypeURI names access tokens in a token exchange (RFC 8693, section 3).
const TypeURI = "urn:ietf:params:oauth:token-type:access_token" //nolint:gosec // a public identifier

// MaxDepth is the largest number of actors accepted in a delegation chain.
const MaxDepth = 4

// Claims are the claims of a delegated access token.
type Claims struct {
	Issuer   string `json:"iss"`
	Subject  string `json:"sub"`
	Audience string `json:"aud"`
	ClientID string `json:"client_id"`
	Scope    string `json:"scope"`
	ID       string `json:"jti"`
	IssuedAt int64  `json:"iat"`
	Expiry   int64  `json:"exp"`
	Actor    *Actor `json:"act"`
	// MayAct names the one party that may redeem this token to act next. Only
	// hand-off tokens carry it.
	MayAct *Actor `json:"may_act,omitempty"`
	// Confirmation names the key the presenter must prove it holds. A token
	// without it is a bearer token.
	Confirmation *Confirmation `json:"cnf,omitempty"`
}

// Confirmation binds a token to a DPoP key (RFC 9449, section 6.1).
type Confirmation struct {
	JKT string `json:"jkt"` // SHA-256 thumbprint of the public key
}

// Actor identifies a party acting for the subject. The outermost actor is the
// current one; nested actors are earlier ones and are informational only
// (RFC 8693, section 4.1). Never base an access decision on a nested actor.
//
// The issuer is mandatory because draft-ietf-oauth-actor-profile-00 identifies
// an actor by the (iss, sub) pair.
type Actor struct {
	Issuer  string `json:"iss"`
	Subject string `json:"sub"`
	Actor   *Actor `json:"act,omitempty"`
}

// Scopes returns the individual scopes of the token.
func (c *Claims) Scopes() []string { return strings.Fields(c.Scope) }

// ExpiresAt returns when the token expires.
func (c *Claims) ExpiresAt() time.Time { return time.Unix(c.Expiry, 0) }

// HasScope reports whether the token carries the scope.
func (c *Claims) HasScope(scope string) bool { return slices.Contains(c.Scopes(), scope) }

// Validate reports whether the actor chain is well formed and not too deep.
func (a *Actor) Validate() error {
	if a == nil {
		return errors.New("missing actor")
	}
	depth := 0
	for ; a != nil; a = a.Actor {
		if depth++; depth > MaxDepth {
			return fmt.Errorf("delegation chain is deeper than %d", MaxDepth)
		}
		if a.Issuer == "" || a.Subject == "" {
			return errors.New("actor without iss or sub")
		}
	}
	return nil
}

// String renders the chain from the current actor back to the first one.
func (a *Actor) String() string {
	var parts []string
	for ; a != nil; a = a.Actor {
		parts = append(parts, a.Subject)
	}
	return strings.Join(parts, " <- ")
}
