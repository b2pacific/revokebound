package authserver

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/b2pacific/revokebound/internal/db"
	"github.com/b2pacific/revokebound/internal/pgtest"
)

func TestSigningKeyIsSharedAndEncrypted(t *testing.T) {
	ctx := context.Background()
	pool, err := db.Open(ctx, pgtest.NewDatabase(t), Migrations())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	kek := bytes.Repeat([]byte{1}, KeyEncryptionKeySize)

	var mu sync.Mutex
	kids := map[string]bool{}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			k, err := newKeyring(ctx, pool, kek, time.Now)
			if err != nil {
				t.Errorf("newKeyring: %v", err)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			for _, key := range k.public().Keys {
				kids[key.KeyID] = true
			}
		})
	}
	wg.Wait()
	if len(kids) != 1 {
		t.Errorf("instances created %d keys, want 1", len(kids))
	}
	if _, err := newKeyring(ctx, pool, bytes.Repeat([]byte{2}, KeyEncryptionKeySize), time.Now); err == nil {
		t.Error("the key was opened with the wrong key-encryption key")
	}
}

// published returns the key IDs a client sees, newest first.
func (h *harness) published() []string {
	h.t.Helper()
	_, body := h.browser().get("/jwks.json")
	if strings.Contains(body, `"d":`) {
		h.t.Error("the published set holds a private key")
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal([]byte(body), &set); err != nil {
		h.t.Fatal(err)
	}
	var ids []string
	for _, k := range set.Keys {
		ids = append(ids, k.KeyID)
	}
	return ids
}

func (h *harness) step(d time.Duration) {
	h.t.Helper()
	h.now = h.now.Add(d)
	if err := h.MaintainKeys(context.Background()); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) currentKey() string {
	h.t.Helper()
	k, err := h.keys.current()
	if err != nil {
		h.t.Fatal(err)
	}
	return k.KeyID
}

func TestRotationNeverBreaksALiveToken(t *testing.T) {
	h := newHarness(t)
	old := h.currentKey()
	h.step(keyLifetime - time.Second)
	if n := len(h.published()); n != 1 {
		t.Fatalf("%d keys before rotation is due", n)
	}
	h.step(time.Second)
	if ids := h.published(); len(ids) != 2 || h.currentKey() != old {
		t.Fatalf("the new key must be published, but not used yet: %v", ids)
	}
	h.step(keyLead - time.Second)
	last := h.requestToken(h.codeForm("assistant", h.approve("notes:read"))).AccessToken // signed with the old key
	h.step(time.Second)
	if h.currentKey() == old {
		t.Fatal("the new key does not sign yet")
	}
	h.step(accessTokenTTL - 2*time.Second)
	if got, _, _ := h.introspectAs(notes, last); !got.Active {
		t.Error("a live token died with the rotation")
	}
	h.step(keyRetention)
	if ids := h.published(); len(ids) != 1 || ids[0] == old {
		t.Errorf("the old key is still published: %v", ids)
	}
}

func TestReplacingKeysKillsEveryToken(t *testing.T) {
	h := newHarness(t)
	tok := h.requestToken(h.codeForm("assistant", h.approve("notes:read")))
	old := h.currentKey()
	if err := h.ReplaceKeys(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ids := h.published(); len(ids) != 1 || ids[0] == old {
		t.Errorf("published = %v", ids)
	}
	if got, _, _ := h.introspectAs(notes, tok.AccessToken); got.Active {
		t.Error("a token signed with the discarded key still works")
	}
	if got := h.requestToken(h.refreshForm("assistant", tok.RefreshToken)); got.AccessToken == "" {
		t.Errorf("the agent cannot recover with its refresh token: %+v", got)
	}
}
