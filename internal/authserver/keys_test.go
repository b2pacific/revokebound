package authserver

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"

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
			s, err := loadSigner(ctx, pool, kek, time.Now())
			if err != nil {
				t.Errorf("loadSigner: %v", err)
				return
			}
			if !s.public.Keys[0].IsPublic() {
				t.Error("the published set holds a private key")
			}
			mu.Lock()
			defer mu.Unlock()
			kids[s.public.Keys[0].KeyID] = true
		})
	}
	wg.Wait()
	if len(kids) != 1 {
		t.Errorf("instances created %d keys, want 1", len(kids))
	}
	if _, err := loadSigner(ctx, pool, bytes.Repeat([]byte{2}, KeyEncryptionKeySize), time.Now()); err == nil {
		t.Error("the key was opened with the wrong key-encryption key")
	}
}
