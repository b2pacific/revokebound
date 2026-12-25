package resource

import (
	"context"
	"testing"

	"github.com/go-jose/go-jose/v4"

	"github.com/b2pacific/revokebound/token"
)

// BenchmarkVerify is the part of validation that needs no network: the token's
// signature and claims, with the issuer's keys cached.
func BenchmarkVerify(b *testing.B) {
	is := newIssuer(b)
	v := is.verifier(b, fixed)
	raw := sign(b, jose.ES256, is.key, "k1", token.Type, validClaims())
	for b.Loop() {
		if _, err := v.Verify(context.Background(), raw); err != nil {
			b.Fatal(err)
		}
	}
}
