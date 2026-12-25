package authserver

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/b2pacific/revokebound/internal/assertion"
)

// Tokens may carry a key in their header, which the JWT library parses before
// anything is verified. Older versions of it spent half a minute of CPU on a huge
// RSA key (CVE-2026-116587 in another server). Everything here is anonymous input.
func TestHugeKeyInAHeaderCostsNothing(t *testing.T) {
	h := newHarness(t)
	big := base64.RawURLEncoding.EncodeToString([]byte("\xff" + strings.Repeat("\xab", 5500) + "\xff"))
	header := `{"alg":"ES256","typ":"JWT","jwk":{"kty":"RSA","e":"AQAB","n":"` + big + `","d":"` + big + `","p":"` + big + `","q":"` + big + `"}}`
	b64 := base64.RawURLEncoding.EncodeToString
	raw := b64([]byte(header)) + "." + b64([]byte(`{"sub":"assistant","iss":"assistant"}`)) + "." + b64(make([]byte, 64))
	form := url.Values{"client_assertion_type": {assertion.Type}, "client_assertion": {raw}, "grant_type": {"authorization_code"},
		"token": {raw}, "subject_token": {raw}}
	for _, path := range []string{"/token", "/introspect", "/revoke"} {
		begin := time.Now()
		resp, body := h.browser().post(path, form)
		if took := time.Since(begin); took > time.Second {
			t.Errorf("%s took %v", path, took)
		}
		if resp.StatusCode < 400 || resp.StatusCode >= 500 {
			t.Errorf("%s: status %d %s", path, resp.StatusCode, body)
		}
	}
}
