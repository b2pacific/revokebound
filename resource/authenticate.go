package resource

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/auth"

	"github.com/b2pacific/revokebound/dpop"
	"github.com/b2pacific/revokebound/token"
)

type claimsContextKey struct{}

// refusal is a reason to turn a request away with a challenge.
type refusal struct {
	code   string // OAuth error code, or empty if there were no credentials
	reason string
}

func (r *refusal) Error() string { return r.reason }

// authenticate admits a request only with a token that is valid, still active
// at the authorization server, and presented by the holder of its key.
func (g *Guard) authenticate(metadataURL string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, raw, err := g.check(r)
		var no *refusal
		if errors.As(err, &no) {
			g.challenge(w, metadataURL, no.code, "")
			http.Error(w, no.reason, http.StatusUnauthorized)
			return
		}
		if err != nil {
			// The token may be fine, but nobody can say so. Refuse.
			g.Log.ErrorContext(r.Context(), "cannot check a token", "error", err)
			http.Error(w, "authorization cannot be checked right now", http.StatusServiceUnavailable)
			return
		}
		// The SDK hands tools their token info only through its own bearer
		// middleware, which does not know the DPoP scheme. Translate for it.
		r = r.Clone(context.WithValue(r.Context(), claimsContextKey{}, c))
		r.Header.Set("Authorization", "Bearer "+raw)
		r.Header.Del(dpop.Header)
		next.ServeHTTP(w, r)
	})
}

// check runs the cheap local checks first, so that junk never causes a database
// write or a call to the authorization server.
func (g *Guard) check(r *http.Request) (*token.Claims, string, error) {
	values := r.Header.Values("Authorization")
	if len(values) == 0 {
		return nil, "", &refusal{reason: "an access token is required"}
	}
	fields := strings.Fields(values[0])
	if len(values) != 1 || len(fields) != 2 {
		return nil, "", &refusal{"invalid_request", "malformed Authorization header"}
	}
	scheme, raw := strings.ToLower(fields[0]), fields[1]

	c, err := g.Verifier.Verify(r.Context(), raw)
	if errors.Is(err, token.ErrInvalid) {
		return nil, "", &refusal{"invalid_token", err.Error()}
	}
	if err != nil {
		return nil, "", err
	}

	switch {
	case c.Confirmation != nil && scheme == "dpop":
		_, err := g.Proofs.Verify(r.Context(), r.Header, dpop.Expected{Method: r.Method, URL: g.Verifier.resource,
			AccessToken: raw, Thumbprint: c.Confirmation.JKT})
		if errors.Is(err, dpop.ErrInvalid) {
			return nil, "", &refusal{"invalid_dpop_proof", err.Error()}
		}
		if err != nil {
			return nil, "", err
		}
	// Accepting a bound token as a bearer token would make the binding useless.
	case c.Confirmation != nil:
		return nil, "", &refusal{"invalid_token", "this token needs the DPoP scheme and a proof"}
	case scheme != "bearer" || !g.AllowBearer:
		return nil, "", &refusal{"invalid_token", "this server requires tokens bound to a DPoP key"}
	}

	active, err := g.Introspector.Active(r.Context(), raw)
	if err != nil {
		return nil, "", err
	}
	if !active {
		return nil, "", &refusal{"invalid_token", "the token is no longer active"}
	}
	return c, raw, nil
}

// challenge tells the client how to authenticate (RFC 9449, section 7.1, and
// RFC 9728, section 5.1).
func (g *Guard) challenge(w http.ResponseWriter, metadataURL, code, scope string) {
	var params string
	if code != "" {
		params += fmt.Sprintf("error=%q, ", code)
	}
	if scope != "" {
		params += fmt.Sprintf("scope=%q, ", scope)
	}
	params += fmt.Sprintf("resource_metadata=%q", metadataURL)
	w.Header().Add("WWW-Authenticate", fmt.Sprintf("DPoP algs=%q, %s", dpop.Algorithm, params))
	if g.AllowBearer {
		w.Header().Add("WWW-Authenticate", "Bearer "+params)
	}
}

// tokenInfo passes the claims that authenticate checked on to the SDK.
func tokenInfo(ctx context.Context, _ string, _ *http.Request) (*auth.TokenInfo, error) {
	c, _ := ctx.Value(claimsContextKey{}).(*token.Claims)
	if c == nil {
		return nil, auth.ErrInvalidToken
	}
	return &auth.TokenInfo{UserID: c.Subject, Scopes: c.Scopes(), Expiration: c.ExpiresAt(),
		Extra: map[string]any{claimsKey: c}}, nil
}
