// Package fence makes a revocation reach writes that are already running.
//
// Checking a token when a call starts is not enough: the call may commit its
// change seconds later, after the user has revoked it. This package checks
// again as the last step before the commit, in the same transaction.
package fence

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/b2pacific/revokebound/resource"
	"github.com/b2pacific/revokebound/revocation"
)

// Schema creates the table this package needs. Add it to your migrations. It
// needs PostgreSQL 17 or newer.
//
//go:embed schema.sql
var Schema string

var (
	// ErrRevoked means the authority was revoked before the change was saved.
	ErrRevoked = errors.New("access was revoked, so nothing was saved")
	// ErrTooLate means the call ran past its deadline.
	ErrTooLate = errors.New("the call took too long, so nothing was saved")
	// ErrUnknown means the connection broke during the commit. The change may
	// have been saved. Even so, it was not saved after the deadline.
	ErrUnknown = errors.New("the connection was lost while saving; the change may or may not have been saved")
)

// commitGrace is how long to wait for the answer to a commit. It does not extend
// the deadline, which PostgreSQL enforces.
const commitGrace = 5 * time.Second

// lockSpace separates these advisory locks from others in the database.
const lockSpace = 0x7265766f

// Fence guards the writes to one database.
type Fence struct {
	Pool *pgxpool.Pool

	once       sync.Once
	reserved   *pgxpool.Pool
	reserveErr error
}

// reserve returns connections that only Close uses. The writes that Close must
// stop can hold every connection in Pool, and waiting there would let them finish
// first. One connection stays open, so that a revocation need not wait for a new
// one. They last as long as the process, so use one Fence per database.
func (f *Fence) reserve() (*pgxpool.Pool, error) {
	f.once.Do(func() {
		cfg := f.Pool.Config()
		cfg.MinConns, cfg.MinIdleConns, cfg.MaxConns = 1, 0, 2
		f.reserved, f.reserveErr = pgxpool.NewWithConfig(context.Background(), cfg)
	})
	return f.reserved, f.reserveErr
}

// Write runs fn in a transaction and commits only if the authority still
// holds at that moment. All changes a call makes must go through one Write.
//
// Two things bound a revoked write:
//
//   - If the revocation has reached Close, no Write under that grant commits
//     after Close returns.
//   - If it was lost, the authority's deadline applies. PostgreSQL enforces it,
//     so it holds even if this process stalls just before the commit.
func (f *Fence) Write(ctx context.Context, a *resource.Authority, fn func(pgx.Tx) error) error {
	if a == nil || len(a.Lineage) == 0 {
		return ErrRevoked
	}
	if _, err := f.reserve(); err != nil { // open it before it is needed
		return err
	}
	work, cancel := context.WithDeadline(ctx, a.Deadline)
	defer cancel()
	// The check relies on each statement seeing the latest commits.
	tx, err := f.Pool.BeginTx(work, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return tooLate(err)
	}
	// Cleaning up and committing must not be cut off by the caller going away.
	last, cancelLast := context.WithDeadline(context.WithoutCancel(ctx), a.Deadline.Add(commitGrace))
	defer cancelLast()
	defer func() { _ = tx.Rollback(last) }() // does nothing after a commit

	if err := prepare(work, tx, a, fn); err != nil {
		return tooLate(err)
	}
	err = tx.Commit(last)
	var pg *pgconn.PgError
	if err == nil || errors.As(err, &pg) || errors.Is(err, pgx.ErrTxCommitRollback) {
		return tooLate(err) // PostgreSQL answered, so the outcome is known
	}
	return fmt.Errorf("%w: %w", ErrUnknown, err)
}

func prepare(ctx context.Context, tx pgx.Tx, a *resource.Authority, fn func(pgx.Tx) error) error {
	left := time.Until(a.Deadline).Milliseconds()
	if left <= 0 {
		return ErrTooLate // 0 would mean "no limit" to PostgreSQL
	}
	// Set it once: PostgreSQL does not shorten a timer that is running.
	if _, err := tx.Exec(ctx, "SELECT set_config('transaction_timeout', $1, true)", fmt.Sprintf("%dms", left)); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return check(ctx, tx, a.Lineage)
}

// tooLate gives the two ways a deadline shows up one name.
func tooLate(err error) error {
	const transactionTimeout = "25P04"
	var pg *pgconn.PgError
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &pg) && pg.Code == transactionTimeout {
		return ErrTooLate
	}
	return err
}

// check takes a shared lock per grant and holds it until the commit. Close
// takes the same lock exclusively, so for each pair one comes first: either
// Close, and check sees the grant is closed, or the commit, and Close waits.
func check(ctx context.Context, tx pgx.Tx, lineage []string) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared($2, hashtext(g)) FROM unnest($1::text[]) AS g`,
		lineage, lockSpace); err != nil {
		return err
	}
	// This must be a separate statement, so that it sees what committed while
	// the one above was waiting.
	var closed bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM revoked_grants WHERE grant_id = ANY($1))", lineage).Scan(&closed); err != nil {
		return err
	}
	if closed {
		return ErrRevoked
	}
	return nil
}

// Close records a revocation. When it returns nil, every change under the
// grant has either committed already or never will. It is safe to repeat.
func (f *Fence) Close(ctx context.Context, e revocation.Event) error {
	pool, err := f.reserve()
	if err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($2, hashtext($1))", e.Grant, lockSpace); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "INSERT INTO revoked_grants (grant_id, revoked_at) VALUES ($1, $2) ON CONFLICT DO NOTHING", e.Grant, e.RevokedAt)
		return err
	})
}

// Purge forgets revocations that no running call can depend on any more.
func (f *Fence) Purge(ctx context.Context) error {
	_, err := f.Pool.Exec(ctx, "DELETE FROM revoked_grants WHERE received_at < now() - interval '1 day'")
	return err
}
