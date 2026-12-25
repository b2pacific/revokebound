package resource

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/b2pacific/revokebound/internal/assertion"
)

const introspectionTimeout = 2 * time.Second

// Introspector asks the authorization server whether a token is still usable
// (RFC 7662). This is how a revocation reaches the MCP server.
type Introspector struct {
	Issuer   string
	Resource string // the MCP server's identifier, which is also its client ID
	URL      string
	Key      jose.JSONWebKey // the MCP server's private key, ES256
	Client   *http.Client    // defaults to http.DefaultClient
}

// Lineage returns the grants a token depends on, or nil if the token is no
// longer usable. Answers are never cached, because a cached answer would delay
// revocation. Callers must refuse the token when there is an error.
func (i *Introspector) Lineage(ctx context.Context, raw string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, introspectionTimeout)
	defer cancel()
	form := url.Values{"token": {raw}, "token_type_hint": {"access_token"}}
	if err := assertion.AddTo(form, i.Resource, i.Key, i.Issuer, time.Now()); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, i.URL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := http.Client{}
	if i.Client != nil {
		client = *i.Client
	}
	// A redirect would send the user's token to another address.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return errors.New("unexpected redirect") }
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("introspection: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("introspection: status %d", resp.StatusCode)
	}
	var out struct {
		Active  bool     `json:"active"`
		Lineage []string `json:"revokebound_lineage"` // our own extension
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out); err != nil {
		return nil, fmt.Errorf("introspection: %w", err)
	}
	if !out.Active {
		return nil, nil
	}
	if len(out.Lineage) == 0 {
		return nil, errors.New("introspection: the authorization server does not report grant lineage")
	}
	return out.Lineage, nil
}
