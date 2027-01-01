package authserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/go-jose/go-jose/v4"
)

// An agent that is not registered can use an HTTPS URL as its client ID and
// publish its metadata there (draft-ietf-oauth-client-id-metadata-document-03).
// Agents authenticate with a key from an inline "jwks". Those that have none are
// accepted only with Config.UnregisteredPublic.

const (
	documentTimeout  = 5 * time.Second
	documentMaxBytes = 5 << 10 // as section 10.11 recommends
	documentCache    = 5 * time.Minute
	// documentStale is how long an old copy serves when the site is down.
	documentStale     = time.Hour
	documentMaxCached = 1000
	maxFetches        = 8
	maxClientName     = 60
)

var (
	errNoClient          = errors.New("unknown client")
	errClientUnavailable = errors.New("client metadata cannot be fetched right now")
)

type documentCacheEntry struct {
	client  *Client
	fetched time.Time
}

// clientDocuments fetches and caches client metadata documents.
type clientDocuments struct {
	http  *http.Client
	now   func() time.Time
	slots chan struct{} // limits concurrent fetches

	mu    sync.Mutex
	cache map[string]documentCacheEntry
}

func newClientDocuments(now func() time.Time, allowed func(netip.Addr) bool) *clientDocuments {
	dialer := &net.Dialer{Timeout: documentTimeout, Control: func(_, address string, _ syscall.RawConn) error {
		// This sees the address actually being connected to, after DNS, so a
		// name that changes between a check and the connection gains nothing.
		ap, err := netip.ParseAddrPort(address)
		if err != nil || !allowed(ap.Addr()) {
			return errors.New("address not allowed")
		}
		return nil
	}}
	return &clientDocuments{now: now, slots: make(chan struct{}, maxFetches), cache: map[string]documentCacheEntry{},
		http: &http.Client{
			Timeout:       documentTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			// No proxy: it would make the connection for us, past the check above.
			Transport: &http.Transport{DialContext: dialer.DialContext, TLSHandshakeTimeout: documentTimeout,
				DisableKeepAlives: true, MaxResponseHeaderBytes: 16 << 10},
		}}
}

// specialUse lists special-use ranges (RFC 6890 and its registry) that the
// netip predicates do not cover.
var specialUse = func() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
		"64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "5f00::/16"} {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

// publicAddr reports whether an address is on the public internet.
func publicAddr(a netip.Addr) bool {
	a = a.Unmap() // IPv4 written as IPv6
	return a.IsGlobalUnicast() && !a.IsPrivate() &&
		!slices.ContainsFunc(specialUse, func(p netip.Prefix) bool { return p.Contains(a) })
}

// isDocumentURL reports whether a client ID has the form of a client identifier
// URL (section 3). We also refuse queries and unusual ports.
func isDocumentURL(id string) bool {
	u, err := url.Parse(id)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && !strings.ContainsAny(id, "?#") &&
		(u.Port() == "" || u.Port() == "443") && len(u.Path) > 1 && path.Clean(u.Path) == strings.TrimSuffix(u.Path, "/")
}

// client finds a registered or self-published client. Fetching contacts an
// address the caller chose, so establish first that this caller may cause that.
func (s *Server) client(ctx context.Context, id string) (*Client, error) {
	if c := s.cfg.client(id); c != nil {
		return c, nil
	}
	if len(s.cfg.UnregisteredScopes) == 0 || !isDocumentURL(id) || id == s.cfg.Issuer || s.cfg.resource(id) != nil {
		return nil, errNoClient
	}
	c, err := s.documents.get(ctx, id)
	if err != nil {
		return nil, err
	}
	if c.Public && !s.cfg.UnregisteredPublic {
		return nil, fmt.Errorf("%w: agents without a key are not accepted", errNoClient)
	}
	found := *c
	found.Allowed = s.cfg.UnregisteredScopes
	return &found, nil
}

func (d *clientDocuments) get(ctx context.Context, id string) (*Client, error) {
	d.mu.Lock()
	old, cached := d.cache[id]
	d.mu.Unlock()
	age := d.now().Sub(old.fetched)
	if cached && age < documentCache {
		return old.client, nil
	}
	c, err := d.fetch(ctx, id)
	if errors.Is(err, errClientUnavailable) && cached && age < documentStale {
		return old.client, nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err != nil {
		if !errors.Is(err, errClientUnavailable) {
			delete(d.cache, id) // the site itself says the old copy is wrong
		}
		return nil, err
	}
	if len(d.cache) >= documentMaxCached {
		clear(d.cache)
	}
	d.cache[id] = documentCacheEntry{client: c, fetched: d.now()}
	return c, nil
}

func (d *clientDocuments) fetch(ctx context.Context, id string) (*Client, error) {
	select {
	case d.slots <- struct{}{}:
		defer func() { <-d.slots }()
	default:
		return nil, errClientUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, id, nil) //nolint:gosec // the dialer refuses internal addresses
	if err != nil {
		return nil, errNoClient
	}
	req.Header.Set("Accept", "application/json")
	resp, err := d.http.Do(req) //nolint:gosec // as above
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errClientUnavailable, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 500 {
		return nil, fmt.Errorf("%w: status %d", errClientUnavailable, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, documentMaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errClientUnavailable, err)
	}
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode != http.StatusOK || len(body) > documentMaxBytes || ct != "application/json" && !strings.HasSuffix(ct, "+json") {
		return nil, fmt.Errorf("%w: status %d, type %q, %d bytes or more", errNoClient, resp.StatusCode, ct, len(body))
	}
	return parseClientDocument(id, body)
}

func parseClientDocument(id string, body []byte) (*Client, error) {
	var doc struct {
		ID           string              `json:"client_id"`
		Name         string              `json:"client_name"`
		RedirectURIs []string            `json:"redirect_uris"`
		Keys         *jose.JSONWebKeySet `json:"jwks"`
		KeysURI      string              `json:"jwks_uri"`
		Secret       string              `json:"client_secret"`
		AuthMethod   string              `json:"token_endpoint_auth_method"`
		AuthMethods  []string            `json:"token_endpoint_auth_methods_supported"`
		GrantTypes   []string            `json:"grant_types"`
	}
	refuse := func(reason string) (*Client, error) { return nil, fmt.Errorf("%w: %s", errNoClient, reason) }
	if err := json.Unmarshal(body, &doc); err != nil {
		return refuse("malformed document")
	}
	if doc.AuthMethods == nil {
		doc.AuthMethods = []string{doc.AuthMethod}
	}
	// An agent that can use a key must. Otherwise anyone could pose as it by
	// leaving the key out.
	withKey := slices.Contains(doc.AuthMethods, "private_key_jwt")
	switch {
	case doc.ID != id:
		return refuse("client_id does not match its URL")
	case doc.Secret != "" || !withKey && !slices.Contains(doc.AuthMethods, "none"):
		return refuse("the client must authenticate with private_key_jwt, or not at all")
	case !withKey:
		doc.Keys = &jose.JSONWebKeySet{}
	case doc.Keys == nil || len(doc.Keys.Keys) == 0 || doc.KeysURI != "" || !publicKeys(*doc.Keys):
		return refuse("the client must publish its public keys inline, in jwks")
	}
	switch {
	case doc.GrantTypes != nil && !slices.Contains(doc.GrantTypes, "authorization_code"):
		return refuse("the client does not use the authorization code grant")
	// Characters that print nothing include those that reverse text direction.
	case strings.TrimSpace(doc.Name) == "" || len(doc.Name) > maxClientName ||
		strings.ContainsFunc(doc.Name, func(r rune) bool { return !unicode.IsPrint(r) }):
		return refuse("client_name is missing, too long or not printable")
	}
	// Some clients also list an address of a partner. That one will not work, but
	// it is no reason to refuse the others.
	redirects := slices.DeleteFunc(doc.RedirectURIs, func(uri string) bool { return !ownRedirect(id, uri) })
	if len(redirects) == 0 {
		return refuse("no redirect URI is on the client's own site or a loopback address")
	}
	return &Client{ID: id, Name: doc.Name, RedirectURIs: redirects, Keys: *doc.Keys,
		Unregistered: true, Public: !withKey}, nil
}

// ownRedirect stops a client from sending a user, and a code, to a site that
// belongs to somebody else. A subdomain of the client's host is its own, because
// only the owner of a domain can create one.
func ownRedirect(id, uri string) bool {
	if checkURL(uri) != nil {
		return false
	}
	c, err1 := url.Parse(id)
	r, err2 := url.Parse(uri)
	return err1 == nil && err2 == nil && (r.Scheme == "http" && isLoopback(r.Hostname()) ||
		r.Scheme == c.Scheme && r.Port() == c.Port() && (r.Hostname() == c.Hostname() || strings.HasSuffix(r.Hostname(), "."+c.Hostname())))
}

// mayRedirect reports whether a redirect URI is one the client registered. A
// public client runs on the user's computer and listens on any free port, so for
// it the port of a loopback address may differ (RFC 8252, section 7.3).
func (c *Client) mayRedirect(uri string) bool {
	if slices.Contains(c.RedirectURIs, uri) {
		return true
	}
	u, err := url.Parse(uri)
	if err != nil || !c.Public {
		return false
	}
	if port, err := strconv.ParseUint(u.Port(), 10, 16); err != nil || port == 0 {
		return false
	}
	return slices.ContainsFunc(c.RedirectURIs, func(registered string) bool {
		r, err := url.Parse(registered)
		if err != nil || r.Scheme != "http" || !isLoopback(r.Hostname()) {
			return false
		}
		r.Host = net.JoinHostPort(r.Hostname(), u.Port())
		return r.String() == uri // so everything but the port is the same
	})
}

// Host returns where an unregistered client's identity comes from.
func (c *Client) Host() string {
	u, err := url.Parse(c.ID)
	if err != nil {
		return ""
	}
	return u.Host
}
