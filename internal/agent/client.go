// Package agent is the OAuth and MCP client side of the demo agent.
package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"

	"github.com/b2pacific/revokebound/dpop"
	"github.com/b2pacific/revokebound/internal/assertion"
	"github.com/b2pacific/revokebound/token"
)

// refreshBefore is how early a token is replaced, so that it does not expire on
// the way to the server.
const refreshBefore = 30 * time.Second

// Client is an agent with its own identity: a client ID and a private key.
type Client struct {
	ID          string
	Key         jose.JSONWebKey // private, ES256; proves who the agent is
	ProofKey    jose.JSONWebKey // private, ES256; its tokens are bound to this key
	RedirectURI string
	HTTP        *http.Client
}

// NewProofKey makes a key for DPoP. It can live and die with the process.
func NewProofKey() (jose.JSONWebKey, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return jose.JSONWebKey{Key: k}, err
}

// Server is what discovery found out about an MCP server.
type Server struct {
	Resource string
	Auth     *oauthex.AuthServerMeta
}

// Discover calls the MCP server without a token and follows its answer to the
// authorization server (RFC 9728, RFC 8414).
func (c *Client) Discover(ctx context.Context, resource string) (*Server, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, resource, strings.NewReader("{}"))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		return nil, fmt.Errorf("expected a 401 challenge, got status %d", resp.StatusCode)
	}
	challenges, err := oauthex.ParseWWWAuthenticate(resp.Header.Values("WWW-Authenticate"))
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(challenges, func(ch oauthex.Challenge) bool { return ch.Params["resource_metadata"] != "" })
	if i < 0 {
		return nil, errors.New("the challenge names no resource metadata")
	}
	prm, err := oauthex.GetProtectedResourceMetadata(ctx, challenges[i].Params["resource_metadata"], resource, c.HTTP)
	if err != nil {
		return nil, fmt.Errorf("resource metadata: %w", err)
	}
	if len(prm.AuthorizationServers) == 0 {
		return nil, errors.New("the resource names no authorization server")
	}
	issuer := prm.AuthorizationServers[0]
	meta, err := oauthex.GetAuthServerMeta(ctx, issuer+"/.well-known/oauth-authorization-server", issuer, c.HTTP)
	if err != nil {
		return nil, fmt.Errorf("authorization server metadata: %w", err)
	}
	if meta == nil {
		return nil, errors.New("the authorization server has no metadata")
	}
	if !slices.Contains(meta.CodeChallengeMethodsSupported, "S256") {
		return nil, errors.New("the authorization server does not support PKCE with S256")
	}
	return &Server{Resource: prm.Resource, Auth: meta}, nil
}

// Authorization is one attempt to obtain the user's approval.
type Authorization struct {
	URL      string // where to send the user
	server   *Server
	state    string
	verifier string
}

// Begin prepares an authorization request for the given permissions.
func (c *Client) Begin(server *Server, scopes ...string) (*Authorization, error) {
	jkt, err := dpop.Thumbprint(c.ProofKey)
	if err != nil {
		return nil, err
	}
	a := &Authorization{server: server, state: rand.Text(), verifier: rand.Text() + rand.Text()}
	sum := sha256.Sum256([]byte(a.verifier))
	q := url.Values{
		"response_type": {"code"}, "client_id": {c.ID}, "redirect_uri": {c.RedirectURI},
		"resource": {server.Resource}, "scope": {strings.Join(scopes, " ")}, "state": {a.state},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}, "dpop_jkt": {jkt},
	}
	a.URL = server.Auth.AuthorizationEndpoint + "?" + q.Encode()
	return a, nil
}

// ErrDenied means the user refused.
var ErrDenied = errors.New("the user denied the request")

// Token is an access token and the permissions it carries, which can be fewer
// than were requested.
type Token struct {
	AccessToken string `json:"access_token"`
	Type        string `json:"token_type"`
	Scope       string `json:"scope"`
	ExpiresIn   int    `json:"expires_in"`
	// RefreshToken gets the next access token without asking the user again.
	RefreshToken string    `json:"refresh_token"`
	Expires      time.Time `json:"-"`
}

// Finish checks the callback parameters and redeems the code.
func (c *Client) Finish(ctx context.Context, a *Authorization, callback url.Values) (*Token, error) {
	// Check who answered before looking at anything else (RFC 9207). An error
	// from the wrong server must not be acted on either.
	if a.server.Auth.AuthorizationResponseIssParameterSupported || callback.Has("iss") {
		if callback.Get("iss") != a.server.Auth.Issuer {
			return nil, errors.New("the response came from another authorization server")
		}
	}
	if callback.Get("state") != a.state {
		return nil, errors.New("the response does not belong to this request")
	}
	if code := callback.Get("error"); code == "access_denied" {
		return nil, ErrDenied
	} else if code != "" {
		return nil, fmt.Errorf("authorization failed: %q", code)
	}
	return c.token(ctx, a.server, url.Values{"grant_type": {"authorization_code"}, "code": {callback.Get("code")},
		"code_verifier": {a.verifier}, "resource": {a.server.Resource}})
}

func (c *Client) token(ctx context.Context, server *Server, form url.Values) (*Token, error) {
	if err := assertion.AddTo(form, c.ID, c.Key, server.Auth.Issuer, time.Now()); err != nil {
		return nil, err
	}
	proof, err := dpop.NewProof(c.ProofKey, http.MethodPost, server.Auth.TokenEndpoint, "", time.Now())
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.Auth.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set(dpop.Header, proof)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	var out struct {
		Token
		Error string `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return nil, fmt.Errorf("token response: %w", err)
	}
	if resp.StatusCode != http.StatusOK || out.AccessToken == "" {
		return nil, fmt.Errorf("token request refused: status %d, error %q", resp.StatusCode, out.Error)
	}
	// An unbound token would work for anyone who steals it. Do not settle for one.
	if !strings.EqualFold(out.Type, "DPoP") {
		return nil, fmt.Errorf("expected a DPoP token, got %q", out.Type)
	}
	out.Expires = time.Now().Add(time.Duration(out.ExpiresIn) * time.Second)
	return &out.Token, nil
}

const exchangeGrant = "urn:ietf:params:oauth:grant-type:token-exchange"

// Delegate hands part of the agent's authority to another agent. The result is
// useless to anyone but that agent, which must redeem it with Accept within a
// minute.
func (c *Client) Delegate(ctx context.Context, server *Server, t *Token, to string, scopes ...string) (handOff string, err error) {
	out, err := c.token(ctx, server, url.Values{"grant_type": {exchangeGrant}, "subject_token": {t.AccessToken},
		"subject_token_type": {token.TypeURI}, "resource": {server.Resource}, "scope": {strings.Join(scopes, " ")},
		"delegate_to": {to}}) // our own extension to RFC 8693
	if err != nil {
		return "", err
	}
	return out.AccessToken, nil
}

// Accept redeems what another agent handed over, using this agent's own
// identity and key.
func (c *Client) Accept(ctx context.Context, server *Server, handOff string) (*Token, error) {
	return c.token(ctx, server, url.Values{"grant_type": {exchangeGrant}, "subject_token": {handOff},
		"subject_token_type": {token.TypeURI}, "resource": {server.Resource}})
}

// Refresh gets a new access token under the same grant.
func (c *Client) Refresh(ctx context.Context, server *Server, t *Token) (*Token, error) {
	next, err := c.token(ctx, server, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {t.RefreshToken},
		"scope": {t.Scope}, "resource": {server.Resource}})
	if err != nil {
		return nil, err
	}
	if next.RefreshToken == "" {
		next.RefreshToken = t.RefreshToken // the server kept the old one valid
	}
	return next, nil
}

// Revoke gives up the grant behind a token (RFC 7009), with everything delegated
// from it. An agent should do this when it has finished.
func (c *Client) Revoke(ctx context.Context, server *Server, t *Token) error {
	raw := t.RefreshToken // still valid when the access token has expired
	if raw == "" {
		raw = t.AccessToken
	}
	form := url.Values{"token": {raw}}
	if err := assertion.AddTo(form, c.ID, c.Key, server.Auth.Issuer, time.Now()); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.Auth.RevocationEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("revocation refused: status %d", resp.StatusCode)
	}
	return nil
}

// Connect opens an MCP session that presents the token on every request and
// refreshes it when it is about to expire.
func (c *Client) Connect(ctx context.Context, server *Server, t *Token) (*mcp.ClientSession, error) {
	base := c.HTTP.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	client := mcp.NewClient(&mcp.Implementation{Name: c.ID, Version: "0.1.0"}, nil)
	return client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: server.Resource, DisableStandaloneSSE: true, MaxRetries: -1,
		HTTPClient: &http.Client{Transport: &tokenTransport{base: base, client: c, server: server, token: t}, Timeout: 30 * time.Second},
	}, nil)
}

// tokenTransport adds the token and a fresh proof to requests for its own resource only, so a
// redirect cannot carry it elsewhere.
type tokenTransport struct {
	base   http.RoundTripper
	client *Client
	server *Server

	mu    sync.Mutex // held during a refresh, so concurrent calls share one
	token *Token
}

func (t *tokenTransport) accessToken(ctx context.Context) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.token.RefreshToken != "" && time.Until(t.token.Expires) < refreshBefore {
		next, err := t.client.Refresh(ctx, t.server, t.token)
		if err != nil {
			return "", err
		}
		t.token = next
	}
	return t.token.AccessToken, nil
}

func (t *tokenTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.String() != t.server.Resource {
		return nil, errors.New("refusing to send the token to another address")
	}
	raw, err := t.accessToken(req.Context())
	if err != nil {
		return nil, err
	}
	proof, err := dpop.NewProof(t.client.ProofKey, req.Method, t.server.Resource, raw, time.Now())
	if err != nil {
		return nil, err
	}
	req = req.Clone(req.Context())
	req.Header.Set("Authorization", "DPoP "+raw)
	req.Header.Set(dpop.Header, proof)
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if missing := missingScope(resp); missing != nil {
		_ = resp.Body.Close()
		return nil, missing
	}
	return resp, nil
}

// MissingScopeError means that the grant does not cover a tool call. Without
// it, the MCP client would report no more than "Forbidden".
type MissingScopeError struct{ Scope string }

func (e *MissingScopeError) Error() string {
	return fmt.Sprintf("the user has not granted the permission %q, which this tool needs", e.Scope)
}

func missingScope(resp *http.Response) *MissingScopeError {
	if resp.StatusCode != http.StatusForbidden {
		return nil
	}
	challenges, err := oauthex.ParseWWWAuthenticate(resp.Header.Values("WWW-Authenticate"))
	if err != nil {
		return nil // leave the 403 to the MCP client
	}
	for _, ch := range challenges {
		if ch.Params["error"] == "insufficient_scope" && ch.Params["scope"] != "" {
			return &MissingScopeError{Scope: ch.Params["scope"]}
		}
	}
	return nil
}
