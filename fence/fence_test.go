package fence_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/b2pacific/revokebound/fence"
	"github.com/b2pacific/revokebound/internal/db"
	"github.com/b2pacific/revokebound/internal/pgtest"
	"github.com/b2pacific/revokebound/resource"
	"github.com/b2pacific/revokebound/revocation"
)

func newFence(t *testing.T, extra string) *fence.Fence {
	t.Helper()
	t.Parallel()
	pool, err := db.Open(context.Background(), pgtest.NewDatabase(t), fstest.MapFS{
		"001_fence.sql": {Data: []byte(fence.Schema + "CREATE TABLE items (v text);" + extra)}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return &fence.Fence{Pool: pool}
}

func authority(limit time.Duration, lineage ...string) *resource.Authority {
	return &resource.Authority{Lineage: lineage, Deadline: time.Now().Add(limit)}
}

func insert(ctx context.Context) func(pgx.Tx) error {
	return func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO items VALUES ('x')")
		return err
	}
}

func count(t *testing.T, f *fence.Fence) (n int) {
	t.Helper()
	if err := f.Pool.QueryRow(context.Background(), "SELECT count(*) FROM items").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestWriteDependsOnEveryGrantInItsLineage(t *testing.T) {
	f, ctx := newFence(t, ""), t.Context()
	if err := f.Close(ctx, revocation.Event{Grant: "unrelated", RevokedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := f.Write(ctx, authority(time.Minute, "root", "child"), insert(ctx)); err != nil {
		t.Fatalf("live authority: %v", err)
	}
	for range 2 { // repeating a revocation is harmless
		if err := f.Close(ctx, revocation.Event{Grant: "root", RevokedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Write(ctx, authority(time.Minute, "root", "child"), insert(ctx)); !errors.Is(err, fence.ErrRevoked) {
		t.Errorf("after the root was revoked: %v", err)
	}
	for _, a := range []*resource.Authority{nil, authority(time.Minute)} {
		if err := f.Write(ctx, a, insert(ctx)); !errors.Is(err, fence.ErrRevoked) {
			t.Errorf("without authority: %v", err)
		}
	}
	if n := count(t, f); n != 1 {
		t.Errorf("%d rows, want 1", n)
	}
}

// A revocation must stop slow work, not wait for it.
func TestRevocationAbortsARunningWrite(t *testing.T) {
	f, ctx := newFence(t, ""), t.Context()
	started, resume, result := make(chan struct{}), make(chan struct{}), make(chan error)
	go func() {
		result <- f.Write(ctx, authority(time.Minute, "g"), func(tx pgx.Tx) error {
			err := insert(ctx)(tx)
			close(started)
			<-resume
			return err
		})
	}()
	<-started
	begin := time.Now()
	if err := f.Close(ctx, revocation.Event{Grant: "g", RevokedAt: begin}); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(begin); d > time.Second {
		t.Errorf("Close waited %v for unfinished work", d)
	}
	close(resume)
	if err := <-result; !errors.Is(err, fence.ErrRevoked) {
		t.Errorf("err = %v, want ErrRevoked", err)
	}
	if n := count(t, f); n != 0 {
		t.Errorf("%d rows were saved", n)
	}
}

// The writes that a revocation must stop can hold every connection of the pool.
func TestRevocationDoesNotWaitForAFreeConnection(t *testing.T) {
	f, ctx := newFence(t, ""), t.Context()
	n := int(f.Pool.Config().MaxConns)
	started, resume, results := make(chan struct{}, n), make(chan struct{}), make(chan error, n)
	for range n {
		go func() {
			results <- f.Write(ctx, authority(time.Minute, "g"), func(tx pgx.Tx) error {
				err := insert(ctx)(tx)
				started <- struct{}{}
				<-resume
				return err
			})
		}()
	}
	for range n {
		<-started
	}
	limited, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	err := f.Close(limited, revocation.Event{Grant: "g", RevokedAt: time.Now()})
	close(resume)
	if err != nil {
		t.Errorf("Close waited for the writes it must stop: %v", err)
	}
	for range n {
		if err := <-results; !errors.Is(err, fence.ErrRevoked) {
			t.Errorf("err = %v, want ErrRevoked", err)
		}
	}
	if n := count(t, f); n != 0 {
		t.Errorf("%d rows were saved", n)
	}
}

// slowCommit makes PostgreSQL pause inside COMMIT, after our check. That
// stretches the only gap in which a write could still slip past a revocation.
const slowCommit = `
	CREATE FUNCTION pause() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(0.5); RETURN NULL; END $$;
	CREATE CONSTRAINT TRIGGER slow AFTER INSERT ON items DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION pause();`

func TestCloseWaitsForAWriteThatIsCommitting(t *testing.T) {
	f, ctx := newFence(t, slowCommit), t.Context()
	inserted, result := make(chan struct{}), make(chan error, 1)
	go func() {
		result <- f.Write(ctx, authority(time.Minute, "g"), func(tx pgx.Tx) error {
			defer close(inserted)
			return insert(ctx)(tx)
		})
	}()
	<-inserted
	time.Sleep(200 * time.Millisecond) // now it is inside COMMIT
	if err := f.Close(ctx, revocation.Event{Grant: "g", RevokedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	after := count(t, f)
	if err := <-result; err != nil {
		t.Fatalf("the write had passed its check, so it should succeed: %v", err)
	}
	if final := count(t, f); after != 1 || final != 1 {
		t.Errorf("%d rows when Close returned, %d later: a write appeared after the revocation was confirmed", after, final)
	}
}

func TestNothingCommitsAfterCloseReturns(t *testing.T) {
	f, ctx := newFence(t, ""), t.Context()
	for round := range 40 {
		grant := string(rune('A' + round))
		var closed atomic.Bool
		var wg sync.WaitGroup
		for range 6 {
			wg.Go(func() {
				for {
					knew := closed.Load()
					err := f.Write(ctx, authority(time.Minute, "root", grant), insert(ctx))
					switch {
					case err == nil && knew:
						t.Error("a write that began after the revocation succeeded")
						return
					case errors.Is(err, fence.ErrRevoked):
						return
					case err != nil:
						t.Error(err)
						return
					}
				}
			})
		}
		time.Sleep(time.Duration(round%5) * time.Millisecond)
		if err := f.Close(ctx, revocation.Event{Grant: grant, RevokedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		n := count(t, f)
		closed.Store(true)
		wg.Wait()
		if final := count(t, f); final != n {
			t.Fatalf("round %d: %d rows when Close returned, %d in the end", round, n, final)
		}
	}
}

// If the revocation never arrives, the deadline must hold on its own, even if
// this process stalls and ignores its context.
func TestLostRevocationIsBoundedByTheDeadline(t *testing.T) {
	f, ctx := newFence(t, ""), t.Context()
	var pid int
	err := f.Write(ctx, authority(400*time.Millisecond, "g"), func(tx pgx.Tx) error {
		if err := insert(ctx)(tx); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
			return err
		}
		time.Sleep(800 * time.Millisecond)
		// Ask over another connection: the server must have ended the
		// transaction by itself, without help from this process.
		var open bool
		if err := f.Pool.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid = $1)", pid).Scan(&open); err != nil {
			return err
		}
		if open {
			t.Error("PostgreSQL still holds the transaction open after the deadline")
		}
		return nil
	})
	if !errors.Is(err, fence.ErrTooLate) {
		t.Errorf("err = %v, want ErrTooLate", err)
	}
	if err := f.Write(ctx, authority(-time.Second, "g"), insert(ctx)); !errors.Is(err, fence.ErrTooLate) {
		t.Errorf("past the deadline: %v", err)
	}
	if n := count(t, f); n != 0 {
		t.Errorf("%d rows were saved", n)
	}
}
