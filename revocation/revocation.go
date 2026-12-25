// Package revocation defines the message that tells an MCP server that a grant
// has been revoked.
//
// The message is a Security Event Token (RFC 8417). Its event type and subject
// format are borrowed from draft-nandakumar-oauth-delegation-revocation-01, an
// individual draft that is not a standard. What the answer means is our own
// convention: a server replies 202 only once no call under the grant can still
// commit a change.
package revocation

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/b2pacific/revokebound/token"
)

const (
	// Path is where an MCP server receives events, on its own origin.
	Path = "/revocations"
	// ContentType is the media type of the message (RFC 8935, section 2.1).
	ContentType = "application/secevent+jwt"
	// Type is the JWT "typ" header (RFC 8417, section 2.3).
	Type = "secevent+jwt"

	// CallLimit is the longest a call may act on one authorization decision. It
	// bounds how long a call can go on if the event never arrives.
	CallLimit = 10 * time.Second

	eventType     = "urn:ietf:params:oauth:event-type:delegation-revoked"
	subjectFormat = "delegation"
)

// ErrInvalid wraps every reason a message is refused.
var ErrInvalid = errors.New("invalid revocation event")

// Event says that a grant, and everything delegated from it, was revoked.
type Event struct {
	Grant     string
	RevokedAt time.Time
}

type claims struct {
	Issuer   string             `json:"iss"`
	Audience string             `json:"aud"`
	IssuedAt int64              `json:"iat"`
	ID       string             `json:"jti"`
	Subject  subject            `json:"sub_id"`
	Events   map[string]details `json:"events"`
}

type subject struct {
	Format string `json:"format"`
	Issuer string `json:"iss"`
	Grant  string `json:"dlg_id"`
}

type details struct {
	RevokedAt int64 `json:"revoked_at"`
}

// Sign makes the message for one MCP server. The key must carry its key ID.
func Sign(key jose.JSONWebKey, issuer, audience string, e Event, now time.Time) (string, error) {
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, (&jose.SignerOptions{}).WithType(Type))
	if err != nil {
		return "", err
	}
	return jwt.Signed(s).Claims(claims{Issuer: issuer, Audience: audience, IssuedAt: now.Unix(), ID: rand.Text(),
		Subject: subject{Format: subjectFormat, Issuer: issuer, Grant: e.Grant},
		Events:  map[string]details{eventType: {RevokedAt: e.RevokedAt.Unix()}}}).Serialize()
}

// Verify checks a message. It does not check for replay or age, because
// receiving a revocation twice, or late, changes nothing.
func Verify(ctx context.Context, raw string, keys token.KeyFunc, issuer, audience string) (Event, error) {
	parsed, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return Event{}, invalid("malformed or algorithm not allowed")
	}
	header := parsed.Headers[0]
	if typ, _ := header.ExtraHeaders[jose.HeaderType].(string); typ != Type {
		return Event{}, invalid("wrong type")
	}
	key, err := keys(ctx, header.KeyID)
	if errors.Is(err, token.ErrUnknownKey) {
		return Event{}, invalid("unknown signing key")
	}
	if err != nil {
		return Event{}, err
	}
	var c claims
	if err := parsed.Claims(key, &c); err != nil {
		return Event{}, invalid("bad signature or claims")
	}
	d, ok := c.Events[eventType]
	switch {
	case c.Issuer != issuer || c.Subject.Issuer != issuer:
		return Event{}, invalid("wrong issuer")
	case c.Audience != audience:
		return Event{}, invalid("wrong audience")
	case !ok || c.Subject.Format != subjectFormat || c.Subject.Grant == "":
		return Event{}, invalid("not a revoked delegation")
	}
	return Event{Grant: c.Subject.Grant, RevokedAt: time.Unix(d.RevokedAt, 0)}, nil
}

func invalid(reason string) error { return fmt.Errorf("%w: %s", ErrInvalid, reason) }
