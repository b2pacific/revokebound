package authserver

import (
	"encoding/base64"
	"math/big"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/b2pacific/revokebound/internal/assertion"
)

// Tokens may carry a key in their header, which the JWT library parses before
// anything is verified. go-jose up to at least 4.1.3 also checked that the parts
// of a private RSA key fit together, which takes seconds for a huge one. This is
// anonymous input. The key has to be a consistent one: the library refuses random
// bytes early in any version, so they would test nothing.
func TestHugeKeyInAHeaderCostsNothing(t *testing.T) {
	h := newHarness(t)
	one := big.NewInt(1)
	mersenne := func(n uint) *big.Int { return new(big.Int).Sub(new(big.Int).Lsh(one, n), one) }
	p, q := mersenne(23209), mersenne(21701) // both are prime
	phi := new(big.Int).Mul(new(big.Int).Sub(p, one), new(big.Int).Sub(q, one))
	d := new(big.Int).ModInverse(big.NewInt(65537), phi)
	b64 := base64.RawURLEncoding.EncodeToString
	header := `{"alg":"ES256","typ":"JWT","jwk":{"kty":"RSA","e":"AQAB","n":"` + b64(new(big.Int).Mul(p, q).Bytes()) +
		`","d":"` + b64(d.Bytes()) + `","p":"` + b64(p.Bytes()) + `","q":"` + b64(q.Bytes()) + `"}}`
	raw := b64([]byte(header)) + "." + b64([]byte(`{"sub":"assistant","iss":"assistant"}`)) + "." + b64(make([]byte, 64))
	form := url.Values{"client_assertion_type": {assertion.Type}, "client_assertion": {raw}, "grant_type": {"authorization_code"}}
	for _, path := range []string{"/token", "/introspect", "/revoke"} {
		begin := time.Now()
		resp, body := h.browser().post(path, form)
		if took := time.Since(begin); took > time.Second {
			t.Errorf("%s took %v", path, took)
		}
		if resp.StatusCode != http.StatusUnauthorized { // in particular not "too large", which would skip the parser
			t.Errorf("%s: status %d %s", path, resp.StatusCode, body)
		}
	}
}
