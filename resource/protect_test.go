package resource

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/b2pacific/revokebound/token"
)

type guarded struct {
	*httptest.Server
	is                    *issuer
	reads, writes, hidden atomic.Int32
}

func newGuarded(t *testing.T) *guarded {
	t.Helper()
	g := &guarded{is: newIssuer(t)}
	server := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	add := func(name string, n *atomic.Int32) {
		mcp.AddTool(server, &mcp.Tool{Name: name}, func(_ context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
			n.Add(1)
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "for " + ClaimsFrom(req).Subject}}}, nil, nil
		})
	}
	add("read", &g.reads)
	add("write", &g.writes)
	add("unlisted", &g.hidden)
	guard := &Guard{Verifier: g.is.verifier(t, time.Now), Name: "Test",
		Tools: ToolScopes{"read": "notes:read", "write": "notes:write"}}
	h, err := guard.Handler(server)
	if err != nil {
		t.Fatal(err)
	}
	g.Server = httptest.NewServer(h)
	t.Cleanup(g.Close)
	return g
}

func (g *guarded) post(t *testing.T, bearer, body string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, g.URL+"/mcp", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", "2025-06-18")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(b)
}

func (g *guarded) token(t *testing.T, scope string) string {
	t.Helper()
	c := liveClaims()
	c.Scope = scope
	return sign(t, jose.ES256, g.is.key, "k1", token.Type, c)
}

// liveClaims uses the wall clock because the SDK also checks expiry itself.
func liveClaims() token.Claims {
	c := validClaims()
	c.IssuedAt, c.Expiry = time.Now().Unix(), time.Now().Add(time.Minute).Unix()
	return c
}

func call(tool string) string {
	return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `","arguments":{}}}`
}

func TestAllowedCallReachesTheTool(t *testing.T) {
	g := newGuarded(t)
	resp, body := g.post(t, g.token(t, "notes:read"), call("read"))
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "for user-1") {
		t.Fatalf("status %d, body %s", resp.StatusCode, body)
	}
}

func TestMissingTokenIsChallenged(t *testing.T) {
	g := newGuarded(t)
	resp, _ := g.post(t, "", call("read"))
	want := `resource_metadata="https://notes.example/.well-known/oauth-protected-resource/mcp"`
	if h := resp.Header.Get("WWW-Authenticate"); resp.StatusCode != http.StatusUnauthorized || !strings.Contains(h, want) {
		t.Errorf("status %d, WWW-Authenticate %q", resp.StatusCode, h)
	}
}

func TestMissingScopeIsRefusedWithAChallenge(t *testing.T) {
	g := newGuarded(t)
	resp, _ := g.post(t, g.token(t, "notes:read"), call("write"))
	h := resp.Header.Get("WWW-Authenticate")
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(h, `error="insufficient_scope"`) || !strings.Contains(h, `scope="notes:write"`) {
		t.Errorf("status %d, WWW-Authenticate %q", resp.StatusCode, h)
	}
	if g.writes.Load() != 0 {
		t.Error("the write tool ran")
	}
}

// Each body tries to make the HTTP check and the SDK see different requests.
func TestParserDifferencesCannotBypassTheScopeCheck(t *testing.T) {
	g := newGuarded(t)
	readOnly := g.token(t, "notes:read")
	bodies := map[string]string{
		"duplicate name, write last":  `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read","name":"write","arguments":{}}}`,
		"duplicate name, write first": `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"write","name":"read","arguments":{}}}`,
		"case variant of name":        `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"write","NAME":"read","arguments":{}}}`,
		"case variant of params":      `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"write","arguments":{}},"PARAMS":{"name":"read"}}`,
		"case variant of method":      `{"jsonrpc":"2.0","id":1,"method":"tools/call","METHOD":"ping","params":{"name":"write","arguments":{}}}`,
		"batch":                       `[` + call("write") + `]`,
		"byte order mark":             "\ufeff" + call("write"),
	}
	for name, body := range bodies {
		t.Run(name, func(t *testing.T) {
			resp, out := g.post(t, readOnly, body)
			if g.writes.Load() != 0 {
				t.Fatalf("the write tool ran: status %d, body %s", resp.StatusCode, out)
			}
		})
	}
}

func TestUnclassifiedToolIsRefused(t *testing.T) {
	g := newGuarded(t)
	_, body := g.post(t, g.token(t, "notes:read notes:write"), call("unlisted"))
	if g.hidden.Load() != 0 || !strings.Contains(body, "not available") {
		t.Errorf("runs = %d, body %s", g.hidden.Load(), body)
	}
}

// With the HTTP check removed, the check inside the SDK must hold by itself.
func TestInnerCheckHoldsAlone(t *testing.T) {
	ran := false
	g := &Guard{Tools: ToolScopes{"write": "notes:write"}}
	h := g.authorizeCall(func(context.Context, string, mcp.Request) (mcp.Result, error) { ran = true; return nil, nil })
	req := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: "write"}}
	if _, err := h(context.Background(), callMethod, req); err == nil || ran {
		t.Errorf("err = %v, ran = %v", err, ran)
	}
}
