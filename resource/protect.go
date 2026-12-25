package resource

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"

	"github.com/b2pacific/revokebound/dpop"
	"github.com/b2pacific/revokebound/token"
)

const (
	maxBody    = 1 << 20
	claimsKey  = "revokebound.claims"
	callMethod = "tools/call"
	// codeForbidden is an implementation-defined JSON-RPC server error.
	codeForbidden = -32003
)

// ToolScopes maps each tool to the scope it needs. A tool that is not listed
// cannot be called, so forgetting to classify a new tool fails closed.
type ToolScopes map[string]string

// Guard protects one MCP server.
type Guard struct {
	Verifier     *Verifier
	Introspector *Introspector
	Proofs       *dpop.Verifier
	// AllowBearer also accepts tokens that are not bound to a key. Whoever
	// steals such a token can use it until it expires or is revoked.
	AllowBearer bool
	Tools       ToolScopes
	Name        string // shown to users as the resource name
	Log         *slog.Logger
}

// MetadataPath returns the path of the Protected Resource Metadata document
// for a resource identifier (RFC 9728, section 3.1).
func MetadataPath(resource string) (string, error) {
	u, err := url.Parse(resource)
	if err != nil {
		return "", err
	}
	return "/.well-known/oauth-protected-resource" + strings.TrimSuffix(u.EscapedPath(), "/"), nil
}

// Handler serves the MCP server at its resource path, with its metadata.
func (g *Guard) Handler(server *mcp.Server) (http.Handler, error) {
	if g.Verifier == nil || g.Introspector == nil || g.Proofs == nil || g.Log == nil {
		return nil, errors.New("verifier, introspector, proofs and log are required")
	}
	res, err := url.Parse(g.Verifier.resource)
	if err != nil {
		return nil, err
	}
	path, err := MetadataPath(g.Verifier.resource)
	if err != nil {
		return nil, err
	}
	metadataURL := res.Scheme + "://" + res.Host + path

	server.AddReceivingMiddleware(g.authorizeCall)
	inner := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true, MaxRequestBodyBytes: maxBody,
			PropagateRequestCancellation: true})
	toSDK := auth.RequireBearerToken(tokenInfo, &auth.RequireBearerTokenOptions{ClockSkew: token.ClockSkew})
	protected := g.authenticate(metadataURL, toSDK(g.challengeScope(metadataURL, inner)))

	mux := http.NewServeMux()
	mux.Handle(res.Path, http.NewCrossOriginProtection().Handler(protected))
	mux.Handle(path, auth.ProtectedResourceMetadataHandler(&oauthex.ProtectedResourceMetadata{
		Resource:               g.Verifier.resource,
		ResourceName:           g.Name,
		AuthorizationServers:   []string{g.Verifier.issuer},
		ScopesSupported:        g.Tools.scopes(),
		BearerMethodsSupported: []string{"header"},

		DPOPSigningAlgValuesSupported: []string{dpop.Algorithm},
		DPOPBoundAccessTokensRequired: !g.AllowBearer,
	}))
	return mux, nil
}

func (t ToolScopes) scopes() []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range t {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out
}

// challengeScope answers a tool call that lacks its scope with the HTTP 403
// that MCP clients need to start step-up authorization. It is a courtesy: it
// reads the body with its own JSON parser, so it must not be the only check.
// authorizeCall decides, on the request the SDK will actually run.
func (g *Guard) challengeScope(metadataURL string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			next.ServeHTTP(w, r)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
		if err != nil {
			http.Error(w, "request body too large or unreadable", http.StatusRequestEntityTooLarge)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		var msg struct {
			Method string `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		if json.Unmarshal(body, &msg) == nil && msg.Method == callMethod {
			scope, known := g.Tools[msg.Params.Name]
			c := claims(auth.TokenInfoFromContext(r.Context()))
			if known && (c == nil || !c.HasScope(scope)) {
				g.challenge(w, metadataURL, "insufficient_scope", scope)
				http.Error(w, "insufficient scope", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// authorizeCall is the authoritative check. It runs for every message, after
// the SDK has parsed it.
func (g *Guard) authorizeCall(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		if method != callMethod {
			return next(ctx, method, req)
		}
		call, ok := req.(*mcp.CallToolRequest)
		if !ok || call.Params == nil {
			return nil, forbidden("malformed tool call")
		}
		scope, known := g.Tools[call.Params.Name]
		if !known {
			return nil, forbidden("tool is not available")
		}
		c := ClaimsFrom(call)
		if c == nil || !c.HasScope(scope) {
			return nil, forbidden("insufficient scope")
		}
		return next(ctx, method, req)
	}
}

func forbidden(message string) error {
	return &jsonrpc.Error{Code: codeForbidden, Message: message}
}

// ClaimsFrom returns the verified claims behind a tool call, or nil. Tools must
// take the user from here and never from their arguments.
func ClaimsFrom(req *mcp.CallToolRequest) *token.Claims {
	if req == nil || req.Extra == nil {
		return nil
	}
	return claims(req.Extra.TokenInfo)
}

func claims(info *auth.TokenInfo) *token.Claims {
	if info == nil {
		return nil
	}
	c, _ := info.Extra[claimsKey].(*token.Claims)
	return c
}
