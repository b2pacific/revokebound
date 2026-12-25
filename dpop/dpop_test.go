package dpop

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const target = "https://notes.example/mcp"

var now = time.Unix(1_800_000_000, 0)

type memory struct {
	mu   sync.Mutex
	used map[string]bool
	err  error
}

func (m *memory) Use(_ context.Context, key []byte, _ time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return false, m.err
	}
	if m.used[string(key)] {
		return false, nil
	}
	m.used[string(key)] = true
	return true, nil
}

func newVerifier() (*Verifier, *memory) {
	m := &memory{used: map[string]bool{}}
	return &Verifier{Replay: m, Now: func() time.Time { return now }}, m
}

func newKey(t *testing.T) jose.JSONWebKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return jose.JSONWebKey{Key: k}
}

func thumb(t *testing.T, k jose.JSONWebKey) string {
	t.Helper()
	s, err := Thumbprint(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func proof(t *testing.T, k jose.JSONWebKey, method, url, tok string, at time.Time) string {
	t.Helper()
	p, err := NewProof(k, method, url, tok, at)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func header(proofs ...string) http.Header {
	h := http.Header{}
	for _, p := range proofs {
		h.Add(Header, p)
	}
	return h
}

func raw(t *testing.T, key any, alg jose.SignatureAlgorithm, embed bool, typ string, claims any) string {
	t.Helper()
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, (&jose.SignerOptions{EmbedJWK: embed}).WithType(jose.ContentType(typ)))
	if err != nil {
		t.Fatal(err)
	}
	out, err := jwt.Signed(s).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestVerify(t *testing.T) {
	key, other := newKey(t), newKey(t)
	want := Expected{Method: "POST", URL: target, AccessToken: "tok", Thumbprint: thumb(t, key)}
	good := func() proofClaims {
		return proofClaims{ID: "1", Method: "POST", URL: target, IssuedAt: now.Unix(), TokenHash: hash("tok")}
	}
	with := func(f func(*proofClaims)) string {
		c := good()
		f(&c)
		return raw(t, key.Key, jose.ES256, true, proofType, c)
	}
	tests := []struct {
		name   string
		header http.Header
		ok     bool
	}{
		{"valid", header(proof(t, key, "POST", target, "tok", now)), true},
		{"equivalent URL", header(proof(t, key, "POST", "HTTPS://Notes.Example:443/mcp?x=1#y", "tok", now)), true},
		{"slightly fast clock", header(proof(t, key, "POST", target, "tok", now.Add(maxAhead))), true},
		{"no proof", http.Header{}, false},
		{"two proofs", header(proof(t, key, "POST", target, "tok", now), proof(t, key, "POST", target, "tok", now)), false},
		{"garbage", header("x"), false},
		{"oversized", header(strings.Repeat("a", maxProofSize+1)), false},
		{"another key", header(proof(t, other, "POST", target, "tok", now)), false},
		{"another method", header(proof(t, key, "GET", target, "tok", now)), false},
		{"another server", header(proof(t, key, "POST", "https://evil.example/mcp", "tok", now)), false},
		{"another path", header(proof(t, key, "POST", target+"/x", "tok", now)), false},
		{"another token", header(proof(t, key, "POST", target, "stolen", now)), false},
		{"no token hash", header(proof(t, key, "POST", target, "", now)), false},
		{"too old", header(proof(t, key, "POST", target, "tok", now.Add(-MaxAge))), false},
		{"from the future", header(proof(t, key, "POST", target, "tok", now.Add(maxAhead+time.Second))), false},
		{"no jti", header(with(func(c *proofClaims) { c.ID = "" })), false},
		{"huge jti", header(with(func(c *proofClaims) { c.ID = strings.Repeat("x", maxJTISize+1) })), false},
		{"no time", header(with(func(c *proofClaims) { c.IssuedAt = 0 })), false},
		{"other JWT type", header(raw(t, key.Key, jose.ES256, true, "at+jwt", good())), false},
		{"key not embedded", header(raw(t, key.Key, jose.ES256, false, proofType, good())), false},
		{"symmetric key", header(raw(t, []byte(strings.Repeat("k", 32)), jose.HS256, false, proofType, good())), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, m := newVerifier()
			got, err := v.Verify(context.Background(), tt.header, want)
			if tt.ok && (err != nil || got != want.Thumbprint) {
				t.Errorf("Verify = %q, %v", got, err)
			}
			if !tt.ok && !errors.Is(err, ErrInvalid) {
				t.Errorf("err = %v, want ErrInvalid", err)
			}
			if !tt.ok && len(m.used) > 0 {
				t.Error("a refused proof took up replay storage")
			}
		})
	}
}

func TestProofWorksOnce(t *testing.T) {
	v, _ := newVerifier()
	h := header(proof(t, newKey(t), "POST", target, "", now))
	want := Expected{Method: "POST", URL: target}
	if _, err := v.Verify(context.Background(), h, want); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(context.Background(), h, want); !errors.Is(err, ErrInvalid) {
		t.Errorf("a replayed proof gave %v", err)
	}
}

func TestSendersCannotUseUpEachOthersIDs(t *testing.T) {
	v, _ := newVerifier()
	c := proofClaims{ID: "same", Method: "POST", URL: target, IssuedAt: now.Unix()}
	for range 2 {
		h := header(raw(t, newKey(t).Key, jose.ES256, true, proofType, c))
		if _, err := v.Verify(context.Background(), h, Expected{Method: "POST", URL: target}); err != nil {
			t.Error(err)
		}
	}
}

func TestReplayStoreFailureRefusesTheProof(t *testing.T) {
	v, m := newVerifier()
	m.err = errors.New("down")
	_, err := v.Verify(context.Background(), header(proof(t, newKey(t), "POST", target, "", now)), Expected{Method: "POST", URL: target})
	if err == nil || errors.Is(err, ErrInvalid) {
		t.Errorf("err = %v, want a failure that is not the sender's fault", err)
	}
}
