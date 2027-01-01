package authserver

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

func TestOnlyPublicAddressesMayBeFetched(t *testing.T) {
	for addr, want := range map[string]bool{
		"93.184.216.34": true, "2606:2800:21f:cb07:6820:80da:af6b:8b2c": true,
		"127.0.0.1": false, "::1": false, "10.1.2.3": false, "172.16.0.1": false, "192.168.1.1": false,
		"169.254.169.254": false, "fe80::1": false, "fd00::1": false, "100.64.0.1": false, "0.0.0.0": false, "::": false,
		"224.0.0.1": false, "255.255.255.255": false, "240.0.0.1": false, "64:ff9b::a9fe:a9fe": false, "2002:7f00:1::": false,
		"::ffff:100.64.0.1": false, "::ffff:127.0.0.1": false, "::ffff:93.184.216.34": true,
	} {
		if got := publicAddr(netip.MustParseAddr(addr)); got != want {
			t.Errorf("publicAddr(%s) = %t", addr, got)
		}
	}
	// The same through a real connection attempt, including IPv4 inside IPv6.
	d := newClientDocuments(time.Now, publicAddr)
	for _, host := range []string{"127.0.0.1", "localhost", "[::ffff:127.0.0.1]", "169.254.169.254", "0x7f000001"} {
		if _, err := d.get(context.Background(), "https://"+host+"/agent"); !errors.Is(err, errClientUnavailable) {
			t.Errorf("%s: %v", host, err)
		} else if host[0] != '0' && !strings.Contains(err.Error(), "not allowed") {
			t.Errorf("%s was refused only by chance: %v", host, err)
		}
	}
}

func TestDocumentURLForm(t *testing.T) {
	for id, want := range map[string]bool{
		"https://example.com/agent": true, "https://example.com/a/b.json": true, "https://example.com:443/agent": true,
		"http://example.com/agent": false, "https://example.com": false, "https://example.com/": false,
		"https://example.com/a/../b": false, "https://example.com/./b": false, "https://u@example.com/agent": false,
		"https://example.com/agent?x=1": false, "https://example.com/agent#x": false, "https://example.com:22/agent": false,
		"assistant": false, "": false, "https:///agent": false,
	} {
		if got := isDocumentURL(id); got != want {
			t.Errorf("isDocumentURL(%q) = %t", id, got)
		}
	}
}

const (
	documentID       = "https://example.com/agent.json"
	documentRedirect = "https://example.com/callback"
)

type documentSite struct {
	*httptest.Server
	doc    map[string]any
	status atomic.Int32
	hits   atomic.Int32
}

// newDocumentSite serves example.com to the harness, with an agent's document.
func (h *harness) newDocumentSite() *documentSite {
	h.t.Helper()
	h.cfg.UnregisteredScopes = map[string][]string{notes: {"notes:read"}}
	key := newECKey(h.t)
	h.clientKeys[documentID] = key
	site := &documentSite{doc: map[string]any{"client_id": documentID, "client_name": "Travel Agent",
		"redirect_uris": []string{documentRedirect, redirectURI}, "token_endpoint_auth_methods_supported": []string{"none", "private_key_jwt"},
		"jwks": jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: documentID, Algorithm: "ES256", Use: "sig"}}}}}
	site.status.Store(http.StatusOK)
	site.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		site.hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if site.status.Load() == http.StatusFound {
			w.Header().Set("Location", "https://example.com/elsewhere")
		}
		w.WriteHeader(int(site.status.Load()))
		_ = json.NewEncoder(w).Encode(site.doc)
	}))
	h.t.Cleanup(site.Close)
	roots := x509.NewCertPool()
	roots.AddCert(site.Certificate())
	h.documents.http.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, site.Listener.Addr().String())
		}}
	return site
}

func TestUnregisteredAgentFlow(t *testing.T) {
	h := newHarness(t)
	site := h.newDocumentSite()
	params := authParams()
	params.Set("client_id", documentID)
	params.Set("scope", "notes:read")

	b := h.browser()
	if resp, _ := b.get("/authorize?" + params.Encode()); !strings.HasPrefix(resp.Header.Get("Location"), "/login") || site.hits.Load() != 0 {
		t.Errorf("a stranger caused %d fetches (status %d)", site.hits.Load(), resp.StatusCode)
	}
	h.requestToken(h.codeForm(documentID, "x"))
	if site.hits.Load() != 0 {
		t.Error("an unapproved client at the token endpoint caused a fetch")
	}
	b.login("alice")
	_, page := b.get("/authorize?" + params.Encode())
	if !strings.Contains(page, "not registered here") || !strings.Contains(page, "<strong>example.com</strong>") {
		t.Errorf("the consent page does not warn: %s", page)
	}
	code := b.answer(b.openConsent(params), "approve", "notes:read").Get("code")
	tok := h.requestToken(h.codeForm(documentID, code))
	if c, err := h.verify(tok.AccessToken, notes); err != nil || c.Actor.Subject != documentID {
		t.Fatalf("token = %+v, claims %+v, err %v", tok, c, err)
	}
	if n := site.hits.Load(); n != 1 {
		t.Errorf("%d fetches, want 1 and then the cache", n)
	}
	params.Set("scope", "notes:write")
	resp, _ := b.get("/authorize?" + params.Encode())
	if !strings.Contains(resp.Header.Get("Location"), "error=invalid_scope") {
		t.Errorf("more than unregistered agents may have: %s", resp.Header.Get("Location"))
	}

	// The site goes down, and later serves a document that is no longer valid.
	site.status.Store(http.StatusServiceUnavailable)
	h.now = h.now.Add(documentCache)
	if got := h.requestToken(h.refreshForm(documentID, tok.RefreshToken)); got.AccessToken == "" {
		t.Errorf("a short outage broke the agent: %+v", got)
	}
	site.status.Store(http.StatusOK)
	site.doc["client_id"] = "https://example.com/other"
	if got := h.requestToken(h.refreshForm(documentID, tok.RefreshToken)); got.Code != "invalid_client" {
		t.Errorf("after the document changed owner: %+v", got)
	}
}

func TestClientDocumentRefusals(t *testing.T) {
	h := newHarness(t)
	site := h.newDocumentSite()
	good := site.doc
	private := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: h.clientKeys[documentID], KeyID: "k", Algorithm: "ES256"}}}
	for name, change := range map[string]func(map[string]any){
		"another client_id":        func(d map[string]any) { d["client_id"] = documentID + "x" },
		"public client":            func(d map[string]any) { d["token_endpoint_auth_methods_supported"] = []string{"none"} },
		"no method":                func(d map[string]any) { delete(d, "token_endpoint_auth_methods_supported") },
		"shared secret":            func(d map[string]any) { d["client_secret"] = "s" },
		"no keys":                  func(d map[string]any) { delete(d, "jwks") },
		"private key":              func(d map[string]any) { d["jwks"] = private },
		"remote keys":              func(d map[string]any) { d["jwks_uri"] = "https://example.com/jwks" },
		"redirect to another site": func(d map[string]any) { d["redirect_uris"] = []string{"https://bank.example/callback"} },
		"no redirect":              func(d map[string]any) { delete(d, "redirect_uris") },
		"script redirect":          func(d map[string]any) { d["redirect_uris"] = []string{"javascript:alert(1)"} },
		"name that hides text":     func(d map[string]any) { d["client_name"] = "Bank\u202egnp.exe" },
		"long name":                func(d map[string]any) { d["client_name"] = strings.Repeat("x", maxClientName+1) },
		"too large":                func(d map[string]any) { d["padding"] = strings.Repeat("x", documentMaxBytes) },
	} {
		t.Run(name, func(t *testing.T) {
			site.doc = map[string]any{}
			for k, v := range good {
				site.doc[k] = v
			}
			change(site.doc)
			clear(h.documents.cache)
			if _, err := h.client(context.Background(), documentID); !errors.Is(err, errNoClient) {
				t.Errorf("err = %v", err)
			}
		})
	}
	site.doc = good
	clear(h.documents.cache)
	site.status.Store(http.StatusFound)
	site.hits.Store(0)
	if _, err := h.documents.get(context.Background(), documentID); !errors.Is(err, errNoClient) || site.hits.Load() != 1 {
		t.Errorf("redirect: %v after %d requests", err, site.hits.Load())
	}
	h.cfg.UnregisteredScopes = nil
	if _, err := h.client(context.Background(), documentID); !errors.Is(err, errNoClient) {
		t.Errorf("switched off: %v", err)
	}
}
