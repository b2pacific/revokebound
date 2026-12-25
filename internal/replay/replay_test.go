package replay_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/b2pacific/revokebound/internal/db"
	"github.com/b2pacific/revokebound/internal/notes"
	"github.com/b2pacific/revokebound/internal/pgtest"
	"github.com/b2pacific/revokebound/internal/replay"
)

func TestConcurrentUsesOfOneProof(t *testing.T) {
	ctx := context.Background()
	pool, err := db.Open(ctx, pgtest.NewDatabase(t), notes.Migrations())
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	s := replay.Store{Pool: pool}
	now := time.Now()
	var accepted atomic.Int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			fresh, err := s.Use(ctx, []byte("proof"), now)
			if err != nil {
				t.Error(err)
			}
			if fresh {
				accepted.Add(1)
			}
		})
	}
	wg.Wait()
	if n := accepted.Load(); n != 1 {
		t.Errorf("accepted %d times, want 1", n)
	}
	if err := s.Purge(ctx, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM dpop_proofs").Scan(&n); err != nil || n != 0 {
		t.Errorf("%d rows left after purge, err %v", n, err)
	}
}
