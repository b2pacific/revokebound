package token

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// ClockSkew is the tolerated clock difference between the issuer and whoever
// checks a token. It extends the usable life of every token, so it is small.
const ClockSkew = 5 * time.Second

var (
	// ErrInvalid wraps every reason a token is refused. Other errors mean the
	// token could not be checked, which is also a refusal.
	ErrInvalid = errors.New("invalid token")
	// ErrUnknownKey is returned by a KeyFunc that has no key with the given ID.
	ErrUnknownKey = errors.New("unknown signing key")
)

// KeyFunc returns the issuer's public key with the given ID.
type KeyFunc func(ctx context.Context, kid string) (*jose.JSONWebKey, error)

// Expected is what a token must match.
type Expected struct {
	Issuer   string // compared exactly
	Audience string // the only accepted audience
	Now      time.Time
}

// Verify checks a raw access token: signature, type, issuer, audience, lifetime
// and actor chain. It cannot see revocation, and it does not check who is
// presenting the token.
func Verify(ctx context.Context, raw string, keys KeyFunc, want Expected) (*Claims, error) {
	// Naming the algorithm here, not reading it from the token, is what stops
	// "none" and HMAC-with-the-public-key forgeries.
	parsed, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return nil, invalid("malformed token or algorithm not allowed")
	}
	header := parsed.Headers[0]
	if typ, _ := header.ExtraHeaders[jose.HeaderType].(string); typ != Type {
		return nil, invalid("not an access token")
	}
	key, err := keys(ctx, header.KeyID)
	if errors.Is(err, ErrUnknownKey) {
		return nil, invalid("unknown signing key")
	}
	if err != nil {
		return nil, err
	}
	var c Claims
	if err := parsed.Claims(key, &c); err != nil {
		return nil, invalid("bad signature or claims")
	}
	switch {
	case c.Issuer != want.Issuer:
		return nil, invalid("wrong issuer")
	case c.Audience != want.Audience:
		return nil, invalid("wrong audience")
	case c.Expiry == 0 || !want.Now.Before(time.Unix(c.Expiry, 0).Add(ClockSkew)):
		return nil, invalid("expired")
	case c.IssuedAt == 0 || time.Unix(c.IssuedAt, 0).After(want.Now.Add(ClockSkew)):
		return nil, invalid("issued in the future")
	case c.Subject == "" || c.ClientID == "" || c.ID == "":
		return nil, invalid("missing claims")
	// A confirmation we do not understand must not turn into a bearer token.
	case c.Confirmation != nil && c.Confirmation.JKT == "":
		return nil, invalid("unsupported key confirmation")
	}
	if err := c.Actor.Validate(); err != nil {
		return nil, invalid(err.Error())
	}
	return &c, nil
}

func invalid(reason string) error { return fmt.Errorf("%w: %s", ErrInvalid, reason) }
