package resource

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/b2pacific/revokebound/audit"
	"github.com/b2pacific/revokebound/dpop"
	"github.com/b2pacific/revokebound/revocation"
	"github.com/b2pacific/revokebound/token"
)

// authServer answers introspection requests.
type authServer struct {
	*httptest.Server
	calls    atomic.Int32
	inactive atomic.Bool
	status   atomic.Int32
}

func newAuthServer(t *testing.T) *authServer {
	t.Helper()
	as := &authServer{}
	as.status.Store(http.StatusOK)
	as.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		as.calls.Add(1)
		if r.FormValue("client_assertion") == "" || r.FormValue("token") == "" {
			t.Error("incomplete introspection request")
		}
		if s := int(as.status.Load()); s != http.StatusOK {
			http.Redirect(w, r, "/elsewhere", s)
			return
		}
		_, _ = fmt.Fprintf(w, `{"active":%t,"revokebound_lineage":["g1"]}`, !as.inactive.Load())
	}))
	t.Cleanup(as.Close)
	return as
}

type memoryReplay struct{ seen sync.Map }

func (m *memoryReplay) Use(_ context.Context, key []byte, _ time.Time) (bool, error) {
	_, used := m.seen.LoadOrStore(string(key), true)
	return !used, nil
}

type guarded struct {
	*httptest.Server
	as                    *authServer
	key                   jose.JSONWebKey // the agent's proof key
	is                    *issuer
	revoked               []string
	mu                    sync.Mutex
	events                []string
	auditDown             bool
	reads, writes, hidden atomic.Int32
}

func newGuarded(t *testing.T, bearer bool) *guarded {
	t.Helper()
	g := &guarded{is: newIssuer(t), as: newAuthServer(t), key: jose.JSONWebKey{Key: newKey(t)}}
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
	guard := &Guard{Verifier: g.is.verifier(t, time.Now), Name: "Test", AllowBearer: bearer,
		Introspector: &Introspector{Issuer: testIssuer, Resource: testResource, URL: g.as.URL, Key: jose.JSONWebKey{Key: newKey(t)}},
		Proofs:       &dpop.Verifier{Replay: &memoryReplay{}, Now: time.Now}, Log: slog.New(slog.DiscardHandler),
		Audit:     g.audit,
		OnRevoked: func(_ context.Context, e revocation.Event) error { g.revoked = append(g.revoked, e.Grant); return nil },
		Tools:     ToolScopes{"read": "notes:read", "write": "notes:write"}}
	h, err := guard.Handler(server)
	if err != nil {
		t.Fatal(err)
	}
	g.Server = httptest.NewServer(h)
	t.Cleanup(g.Close)
	return g
}

func (g *guarded) audit(_ context.Context, e audit.Event) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.auditDown {
		return errors.New("audit is down")
	}
	g.events = append(g.events, e.Kind+" "+e.Tool)
	return nil
}

// post sends a request as the agent would, with a fresh proof.
func (g *guarded) post(t *testing.T, raw, body string) (*http.Response, string) {
	t.Helper()
	if raw == "" {
		return g.send(t, body)
	}
	return g.send(t, body, "Authorization", "DPoP "+raw, dpop.Header, g.proof(t, g.key, raw))
}

func (g *guarded) proof(t *testing.T, key jose.JSONWebKey, raw string) string {
	t.Helper()
	p, err := dpop.NewProof(key, http.MethodPost, testResource, raw, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (g *guarded) send(t *testing.T, body string, headers ...string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, g.URL+"/mcp", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", "2025-06-18")
	for i := 0; i < len(headers); i += 2 {
		req.Header.Add(headers[i], headers[i+1])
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
	jkt, err := dpop.Thumbprint(g.key)
	if err != nil {
		t.Fatal(err)
	}
	c := liveClaims()
	c.Scope, c.Confirmation = scope, &token.Confirmation{JKT: jkt}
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
	g := newGuarded(t, false)
	resp, body := g.post(t, g.token(t, "notes:read"), call("read"))
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "for user-1") {
		t.Fatalf("status %d, body %s", resp.StatusCode, body)
	}
}

func TestMissingTokenIsChallenged(t *testing.T) {
	g := newGuarded(t, false)
	resp, _ := g.post(t, "", call("read"))
	want := `resource_metadata="https://notes.example/.well-known/oauth-protected-resource/mcp"`
	if h := resp.Header.Get("WWW-Authenticate"); resp.StatusCode != http.StatusUnauthorized || !strings.Contains(h, want) {
		t.Errorf("status %d, WWW-Authenticate %q", resp.StatusCode, h)
	}
}

func TestMissingScopeIsRefusedWithAChallenge(t *testing.T) {
	g := newGuarded(t, false)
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
	g := newGuarded(t, false)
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
	g := newGuarded(t, false)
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

func TestCallsAndRefusalsAreRecorded(t *testing.T) {
	g := newGuarded(t, false)
	raw := g.token(t, "notes:read")
	g.post(t, raw, call("read"))
	g.post(t, raw, call("write"))
	g.post(t, raw, call(`x\u0000`+strings.Repeat("y", 500)))
	want := []string{"tool.called read", "tool.refused write", `tool.refused "x\x00` + strings.Repeat("y", 54)}
	if !slices.Equal(g.events, want) {
		t.Errorf("events = %q, want %q", g.events, want)
	}
	g.auditDown = true
	if g.post(t, raw, call("read")); g.reads.Load() != 1 {
		t.Error("a call ran without a record")
	}
}

func TestServerAtTheRootOfItsHost(t *testing.T) {
	for _, id := range []string{"https://notes.example", "https://notes.example/"} {
		v, err := NewVerifier(Config{Issuer: testIssuer, Resource: id, JWKSURL: testIssuer + "/jwks.json"})
		if err != nil {
			t.Fatal(err)
		}
		guard := &Guard{Verifier: v, Introspector: &Introspector{}, Proofs: &dpop.Verifier{}, Log: slog.New(slog.DiscardHandler),
			Audit:     func(context.Context, audit.Event) error { return nil },
			OnRevoked: func(context.Context, revocation.Event) error { return nil }}
		h, err := guard.Handler(mcp.NewServer(&mcp.Implementation{Name: "test", Version: "1"}, nil))
		if err != nil {
			t.Fatal(err)
		}
		for path, want := range map[string]int{"/": http.StatusUnauthorized, "/other": http.StatusNotFound,
			"/.well-known/oauth-protected-resource": http.StatusOK} {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
			if rec.Code != want {
				t.Errorf("%s: %s: status %d, want %d", id, path, rec.Code, want)
			}
		}
	}
}
