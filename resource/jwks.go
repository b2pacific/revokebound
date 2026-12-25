package resource

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/b2pacific/revokebound/token"
)

const (
	// keySetMaxAge bounds how long a key removed by the issuer stays trusted.
	keySetMaxAge = 5 * time.Minute
	// keySetMinInterval stops tokens with made-up key IDs from turning this
	// server into a request generator aimed at the issuer.
	keySetMinInterval = 5 * time.Second
	keySetTimeout     = 5 * time.Second
	keySetMaxBytes    = 64 << 10
)

// keySet caches the issuer's public keys.
type keySet struct {
	url    string
	client *http.Client
	now    func() time.Time

	mu        sync.Mutex
	keys      jose.JSONWebKeySet
	fetched   time.Time // last success
	attempted time.Time // last attempt
}

// key returns the public key with the given ID. It refetches the set when the
// cache is stale or the ID is unknown, and fails closed if a stale set cannot
// be refreshed. Holding the lock while fetching makes concurrent requests share
// one fetch.
func (s *keySet) key(ctx context.Context, kid string) (*jose.JSONWebKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fresh := s.now().Sub(s.fetched) < keySetMaxAge
	if k := s.lookup(kid); k != nil && fresh {
		return k, nil
	}
	if s.now().Sub(s.attempted) < keySetMinInterval {
		if fresh {
			return nil, token.ErrUnknownKey
		}
		return nil, errors.New("signing keys are unavailable")
	}
	s.attempted = s.now()
	if err := s.fetch(ctx); err != nil {
		return nil, fmt.Errorf("fetch signing keys: %w", err)
	}
	s.fetched = s.now()
	if k := s.lookup(kid); k != nil {
		return k, nil
	}
	return nil, token.ErrUnknownKey
}

func (s *keySet) lookup(kid string) *jose.JSONWebKey {
	for i := range s.keys.Keys {
		if k := &s.keys.Keys[i]; k.KeyID == kid && k.IsPublic() && k.Use == "sig" {
			return k
		}
	}
	return nil
}

func (s *keySet) fetch(ctx context.Context) error {
	// The fetch is shared, so one caller going away must not cancel it.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), keySetTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	var keys jose.JSONWebKeySet
	if err := json.NewDecoder(io.LimitReader(resp.Body, keySetMaxBytes)).Decode(&keys); err != nil {
		return err
	}
	s.keys = keys
	return nil
}
