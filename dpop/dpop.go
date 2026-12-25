// Package dpop creates and checks DPoP proofs (RFC 9449): signed statements
// that the sender of a request holds a private key.
package dpop

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	// Header carries the proof.
	Header = "DPoP"
	// Algorithm is the only signature algorithm accepted.
	Algorithm = string(jose.ES256)

	proofType = "dpop+jwt"
	// MaxAge is how old a proof may be. RFC 9449 suggests seconds or minutes.
	MaxAge = time.Minute
	// maxAhead tolerates a sender whose clock runs fast.
	maxAhead     = 5 * time.Second
	maxProofSize = 4 << 10
	maxJTISize   = 256
)

// ErrInvalid wraps every reason a proof is refused. Other errors mean the proof
// could not be checked, which is also a refusal.
var ErrInvalid = errors.New("invalid DPoP proof")

type proofClaims struct {
	ID       string `json:"jti"`
	Method   string `json:"htm"`
	URL      string `json:"htu"`
	IssuedAt int64  `json:"iat"`
	// TokenHash ties the proof to one access token.
	TokenHash string `json:"ath,omitempty"`
}

// ReplayStore remembers used proofs. Use must be atomic: of several concurrent
// calls with the same key, exactly one may report true.
type ReplayStore interface {
	// Use records the key until it expires and reports whether it was new.
	Use(ctx context.Context, key []byte, expires time.Time) (bool, error)
}

// Verifier checks proofs.
type Verifier struct {
	Replay ReplayStore
	Now    func() time.Time
}

// Expected is what a proof must have been made for.
type Expected struct {
	Method string
	URL    string // from configuration, not from the Host header
	// AccessToken is the token sent with the proof, or empty at the token
	// endpoint.
	AccessToken string
	// Thumbprint is the key the token is bound to, or empty to accept any.
	Thumbprint string
}

// Verify checks the proof in a request (RFC 9449, section 4.3) and returns the
// thumbprint of the key that made it. A proof is accepted once.
func (v *Verifier) Verify(ctx context.Context, h http.Header, want Expected) (thumbprint string, err error) {
	proofs := h.Values(Header)
	if len(proofs) != 1 {
		return "", invalid("send exactly one proof")
	}
	if len(proofs[0]) > maxProofSize {
		return "", invalid("too large")
	}
	parsed, err := jwt.ParseSigned(proofs[0], []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return "", invalid("malformed, or algorithm not allowed")
	}
	header := parsed.Headers[0]
	if typ, _ := header.ExtraHeaders[jose.HeaderType].(string); typ != proofType {
		return "", invalid("wrong type")
	}
	key := header.JSONWebKey
	if key == nil || !key.Valid() || !key.IsPublic() {
		return "", invalid("no public key")
	}
	var c proofClaims
	if err := parsed.Claims(key, &c); err != nil {
		return "", invalid("bad signature or claims")
	}
	if thumbprint, err = Thumbprint(*key); err != nil {
		return "", invalid("unusable key")
	}
	now, issued := v.Now(), time.Unix(c.IssuedAt, 0)
	switch {
	case want.Thumbprint != "" && !equal(thumbprint, want.Thumbprint):
		return "", invalid("made with another key")
	case c.Method != want.Method:
		return "", invalid("made for another method")
	case !sameURL(c.URL, want.URL):
		return "", invalid("made for another URL")
	case issued.After(now.Add(maxAhead)) || !issued.Add(MaxAge).After(now):
		return "", invalid("not fresh")
	case c.ID == "" || len(c.ID) > maxJTISize:
		return "", invalid("missing or oversized jti")
	case want.AccessToken != "" && !equal(c.TokenHash, hash(want.AccessToken)):
		return "", invalid("made for another token")
	}
	// The key is part of the record, so nobody can use up another sender's IDs.
	// This comes last, so that only acceptable proofs take up space.
	record := sha256.Sum256([]byte(thumbprint + " " + c.ID))
	fresh, err := v.Replay.Use(ctx, record[:], issued.Add(MaxAge))
	if err != nil {
		return "", fmt.Errorf("check DPoP replay: %w", err)
	}
	if !fresh {
		return "", invalid("already used")
	}
	return thumbprint, nil
}

// NewProof makes a proof for one request. Pass an empty accessToken at the
// token endpoint.
func NewProof(key jose.JSONWebKey, method, target, accessToken string, now time.Time) (string, error) {
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key.Key},
		(&jose.SignerOptions{EmbedJWK: true}).WithType(proofType))
	if err != nil {
		return "", err
	}
	c := proofClaims{ID: rand.Text(), Method: method, URL: target, IssuedAt: now.Unix()}
	if accessToken != "" {
		c.TokenHash = hash(accessToken)
	}
	return jwt.Signed(s).Claims(c).Serialize()
}

// Thumbprint returns the value that binds a token to a key.
func Thumbprint(key jose.JSONWebKey) (string, error) {
	t, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(t), nil
}

func hash(s string) string {
	h := sha256.Sum256([]byte(s))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func equal(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// sameURL compares two URLs without their query and fragment. Scheme and host
// ignore case, and default ports are dropped.
func sameURL(a, b string) bool {
	na, okA := normalize(a)
	nb, okB := normalize(b)
	return okA && okB && na == nb
}

func normalize(s string) (string, bool) {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil {
		return "", false
	}
	scheme, host := strings.ToLower(u.Scheme), strings.ToLower(u.Host)
	switch scheme {
	case "https":
		host = strings.TrimSuffix(host, ":443")
	case "http":
		host = strings.TrimSuffix(host, ":80")
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return scheme + "://" + host + path, true
}

func invalid(reason string) error { return fmt.Errorf("%w: %s", ErrInvalid, reason) }
