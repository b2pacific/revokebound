// Package agent is the OAuth and MCP client side of the demo agent.
package agent

import (
	"context"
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
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
)

const assertionTTL = time.Minute

// Client is an agent with its own identity: a client ID and a private key.
type Client struct {
	ID          string
	Key         jose.JSONWebKey // private, ES256
	RedirectURI string
	HTTP        *http.Client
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
func (c *Client) Begin(server *Server, scopes ...string) *Authorization {
	a := &Authorization{server: server, state: rand.Text(), verifier: rand.Text() + rand.Text()}
	sum := sha256.Sum256([]byte(a.verifier))
	q := url.Values{
		"response_type": {"code"}, "client_id": {c.ID}, "redirect_uri": {c.RedirectURI},
		"resource": {server.Resource}, "scope": {strings.Join(scopes, " ")}, "state": {a.state},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
	}
	a.URL = server.Auth.AuthorizationEndpoint + "?" + q.Encode()
	return a
}

// ErrDenied means the user refused.
var ErrDenied = errors.New("the user denied the request")

// Token is an access token and the permissions it carries, which can be fewer
// than were requested.
type Token struct {
	AccessToken string `json:"access_token"`
	Scope       string `json:"scope"`
	ExpiresIn   int    `json:"expires_in"`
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
	assertion, err := c.assertion(server.Auth.Issuer)
	if err != nil {
		return nil, err
	}
	form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
	form.Set("client_assertion", assertion)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.Auth.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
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
	return &out.Token, nil
}

// assertion proves the agent's identity to one authorization server, once.
func (c *Client) assertion(issuer string) (string, error) {
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: c.Key},
		(&jose.SignerOptions{}).WithType("client-authentication+jwt"))
	if err != nil {
		return "", err
	}
	now := time.Now()
	return jwt.Signed(s).Claims(jwt.Claims{Issuer: c.ID, Subject: c.ID, Audience: jwt.Audience{issuer}, ID: rand.Text(),
		IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(assertionTTL))}).Serialize()
}

// Connect opens an MCP session that presents the token on every request.
func (c *Client) Connect(ctx context.Context, server *Server, t *Token) (*mcp.ClientSession, error) {
	base := c.HTTP.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	client := mcp.NewClient(&mcp.Implementation{Name: c.ID, Version: "0.1.0"}, nil)
	return client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: server.Resource, DisableStandaloneSSE: true, MaxRetries: -1,
		HTTPClient: &http.Client{Transport: &bearerTransport{base, server.Resource, t.AccessToken}, Timeout: 30 * time.Second},
	}, nil)
}

// bearerTransport adds the token to requests for its own resource only, so a
// redirect cannot carry it elsewhere.
type bearerTransport struct {
	base     http.RoundTripper
	resource string
	token    string
}

func (t *bearerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.String() != t.resource {
		return nil, errors.New("refusing to send the token to another address")
	}
	req = req.Clone(req.Context())
	req.Header.Set("Authorization", "Bearer "+t.token)
	return t.base.RoundTrip(req)
}
