// Package replay remembers used DPoP proofs in PostgreSQL, so that every
// instance of a server sees the same set. The server's migrations must create
// the dpop_proofs table.
package replay

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Store implements dpop.ReplayStore.
type Store struct{ Pool *pgxpool.Pool }

// Use records a proof and reports whether it was new. The primary key makes
// concurrent uses of one proof race for a single insert.
func (s Store) Use(ctx context.Context, key []byte, expires time.Time) (bool, error) {
	tag, err := s.Pool.Exec(ctx, "INSERT INTO dpop_proofs (proof_hash, expires_at) VALUES ($1, $2) ON CONFLICT DO NOTHING", key, expires)
	return err == nil && tag.RowsAffected() == 1, err
}

// Purge deletes proofs that are too old to be accepted anyway.
func (s Store) Purge(ctx context.Context, now time.Time) error {
	_, err := s.Pool.Exec(ctx, "DELETE FROM dpop_proofs WHERE expires_at < $1", now)
	return err
}
