package authserver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	auditChainLock = 7_305_120_643
	sealBatch      = 500
	sealWindow     = 10_000
)

// Checkpoint identifies the whole audit log up to one event. Kept somewhere the
// database's owner cannot change, it proves later whether that part of the log
// was altered.
type Checkpoint struct {
	Seq  int64  `json:"seq"`
	Hash string `json:"hash"`
}

// chainedEvent is exactly what a hash covers. Changing it breaks verification
// of existing logs.
type chainedEvent struct {
	Seq      int64     `json:"seq"`
	At       time.Time `json:"at"`
	Event    string    `json:"event"`
	User     string    `json:"user"`
	Client   string    `json:"client"`
	Grant    string    `json:"grant"`
	Source   string    `json:"source"`
	SourceID string    `json:"source_id"`
	Detail   string    `json:"detail"`
}

const chainedColumns = `e.at, e.event, COALESCE(e.user_id, ''), COALESCE(e.client_id, ''), COALESCE(e.grant_id::text, ''),
	e.source, COALESCE(e.source_id, ''), e.detail::text`

func (c *chainedEvent) fields() []any {
	return []any{&c.At, &c.Event, &c.User, &c.Client, &c.Grant, &c.Source, &c.SourceID, &c.Detail}
}

func (c *chainedEvent) hash(previous []byte) ([]byte, error) {
	c.At = c.At.UTC()
	raw, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write(previous) // always 32 bytes, or empty for the first event
	h.Write(raw)
	return h.Sum(nil), nil
}

// SealAudit adds new events to the hash chain. Doing this after the fact, and
// not in each transaction, keeps token requests from queueing for one lock. An
// event is unprotected until it is sealed, so run this every second or so.
//
// It skips events that are more than sealWindow IDs older than the newest sealed
// one, because reading the whole log each time gets slow.
func (s *Server) SealAudit(ctx context.Context) error { return s.seal(ctx, sealWindow) }

// SealLateAudit also seals older events, which a very slow transaction can leave
// behind. It reads the whole log, so run it rarely.
func (s *Server) SealLateAudit(ctx context.Context) error { return s.seal(ctx, math.MaxInt64) }

func (s *Server) seal(ctx context.Context, window int64) error {
	for {
		n, err := s.sealBatch(ctx, window)
		if err != nil || n < sealBatch {
			return err
		}
	}
}

func (s *Server) sealBatch(ctx context.Context, window int64) (n int, err error) {
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", int64(auditChainLock)); err != nil {
			return err
		}
		var seq, newest int64
		var previous []byte
		err := tx.QueryRow(ctx, "SELECT seq, hash, (SELECT max(event_id) FROM audit_chain) FROM audit_chain ORDER BY seq DESC LIMIT 1").
			Scan(&seq, &previous, &newest)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT e.id, `+chainedColumns+` FROM audit_events e
			WHERE e.id > $2 AND NOT EXISTS (SELECT 1 FROM audit_chain c WHERE c.event_id = e.id AND c.event_id > $2)
			ORDER BY e.id LIMIT $1`, sealBatch, newest-window)
		if err != nil {
			return err
		}
		var links [][]any
		var id int64
		var e chainedEvent
		if _, err := pgx.ForEachRow(rows, append([]any{&id}, e.fields()...), func() error {
			seq++
			e.Seq = seq
			previous, err = e.hash(previous)
			links = append(links, []any{seq, id, previous})
			return err
		}); err != nil {
			return err
		}
		n = len(links)
		_, err = tx.CopyFrom(ctx, pgx.Identifier{"audit_chain"}, []string{"seq", "event_id", "hash"}, pgx.CopyFromRows(links))
		return err
	})
	return n, err
}

// LogCheckpoint writes the current checkpoint to the server's log, which
// usually lives outside the database.
func (s *Server) LogCheckpoint(ctx context.Context) error {
	var c Checkpoint
	err := s.pool.QueryRow(ctx, "SELECT seq, encode(hash, 'hex') FROM audit_chain ORDER BY seq DESC LIMIT 1").Scan(&c.Seq, &c.Hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err == nil {
		s.log.InfoContext(ctx, "audit checkpoint", "seq", c.Seq, "hash", c.Hash)
	}
	return err
}

// VerifyAudit recomputes the chain and returns its checkpoint. If known is not
// nil, the log must also still match that earlier checkpoint. Without one, a
// person who can rewrite the database can rewrite the whole chain unnoticed.
func (s *Server) VerifyAudit(ctx context.Context, known *Checkpoint) (Checkpoint, error) {
	var last Checkpoint
	rows, err := s.pool.Query(ctx, `SELECT c.seq, c.hash, `+chainedColumns+`
		FROM audit_chain c JOIN audit_events e ON e.id = c.event_id ORDER BY c.seq`)
	if err != nil {
		return last, err
	}
	var seq int64
	var stored, previous []byte
	var e chainedEvent
	matched := known == nil
	_, err = pgx.ForEachRow(rows, append([]any{&seq, &stored}, e.fields()...), func() error {
		if seq != last.Seq+1 {
			return fmt.Errorf("audit event %d is missing", last.Seq+1)
		}
		e.Seq = seq
		if previous, err = e.hash(previous); err != nil {
			return err
		}
		if string(previous) != string(stored) {
			return fmt.Errorf("audit event %d, or one before it, was changed", seq)
		}
		last = Checkpoint{Seq: seq, Hash: hex.EncodeToString(stored)}
		if known != nil && known.Seq == seq {
			if known.Hash != last.Hash {
				return fmt.Errorf("the log up to event %d was rewritten", seq)
			}
			matched = true
		}
		return nil
	})
	if err != nil {
		return Checkpoint{}, err
	}
	if !matched {
		return Checkpoint{}, fmt.Errorf("the log ends at event %d, before the known checkpoint %d", last.Seq, known.Seq)
	}
	return last, nil
}
