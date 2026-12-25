// Package assertion makes the signed statements that agents and MCP servers
// use to prove their identity to an authorization server: private_key_jwt
// client assertions (RFC 7523, as updated by RFC 10070).
package assertion

import (
	"crypto/rand"
	"net/url"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	// Type is the value of the client_assertion_type parameter.
	Type = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	// JWTType is the value of the "typ" header.
	JWTType = "client-authentication+jwt"

	lifetime = time.Minute
)

// AddTo signs a new assertion and adds it to a form. It works once, and only
// at the given issuer.
func AddTo(form url.Values, id string, key jose.JSONWebKey, issuer string, now time.Time) error {
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, (&jose.SignerOptions{}).WithType(JWTType))
	if err != nil {
		return err
	}
	raw, err := jwt.Signed(s).Claims(jwt.Claims{Issuer: id, Subject: id, Audience: jwt.Audience{issuer}, ID: rand.Text(),
		IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(lifetime))}).Serialize()
	if err != nil {
		return err
	}
	form.Set("client_assertion_type", Type)
	form.Set("client_assertion", raw)
	return nil
}
