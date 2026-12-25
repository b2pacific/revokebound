// Package audit carries what happened at an MCP server to the authorization
// server's audit log.
package audit

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/b2pacific/revokebound/internal/assertion"
)

// Kinds of events.
const (
	Called  = "tool.called"  // the call was allowed to start
	Refused = "tool.refused" // the caller lacked the permission
	Saved   = "tool.saved"   // a change was committed
	Stopped = "tool.stopped" // a running call lost its authority before saving
)

// MaxBatch is how many events are sent at once.
const MaxBatch = 30

const forwardTimeout = 5 * time.Second

// Event is one thing that happened. It never holds tool arguments or results,
// because those can contain the user's data.
type Event struct {
	ID     string    `json:"id"`
	At     time.Time `json:"at"`
	Kind   string    `json:"kind"`
	Grant  string    `json:"grant"`
	Token  string    `json:"token"` // its ID, not the token
	Tool   string    `json:"tool"`
	Reason string    `json:"reason,omitempty"`
}

// Schema creates the table an Outbox needs. Add it to your migrations.
//
//go:embed schema.sql
var Schema string

// Outbox stores events next to the data they describe, and forwards them.
type Outbox struct {
	Pool     *pgxpool.Pool
	Issuer   string
	Resource string // the MCP server's identifier, which is also its client ID
	URL      string
	Key      jose.JSONWebKey // the MCP server's private key
	Client   *http.Client    // defaults to http.DefaultClient
}

// Execer is satisfied by both a pool and a transaction.
type Execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// Add stores an event. Pass the transaction that makes a change, so that the
// change and its record are saved together or not at all.
func Add(ctx context.Context, q Execer, e Event) error {
	e.ID, e.At = rand.Text(), time.Now().UTC()
	_, err := q.Exec(ctx, "INSERT INTO audit_outbox (event) VALUES ($1)", e)
	return err
}

// Record stores an event on its own.
func (o *Outbox) Record(ctx context.Context, e Event) error { return Add(ctx, o.Pool, e) }

// Forward sends waiting events, oldest first, and removes what was accepted. An
// event may arrive twice, and the receiver drops duplicates. Run it regularly.
func (o *Outbox) Forward(ctx context.Context) error {
	for {
		n, err := o.forwardBatch(ctx)
		if err != nil || n < MaxBatch {
			return err
		}
	}
}

func (o *Outbox) forwardBatch(ctx context.Context) (n int, err error) {
	ctx, cancel := context.WithTimeout(ctx, forwardTimeout)
	defer cancel()
	err = pgx.BeginFunc(ctx, o.Pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT id, event FROM audit_outbox ORDER BY id LIMIT $1 FOR UPDATE SKIP LOCKED", MaxBatch)
		if err != nil {
			return err
		}
		var ids []int64
		var events []json.RawMessage
		var id int64
		var event json.RawMessage
		if _, err := pgx.ForEachRow(rows, []any{&id, &event}, func() error {
			ids, events = append(ids, id), append(events, event)
			event = nil
			return nil
		}); err != nil {
			return err
		}
		if n = len(ids); n == 0 {
			return nil
		}
		if err := o.post(ctx, events); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "DELETE FROM audit_outbox WHERE id = ANY($1)", ids)
		return err
	})
	return n, err
}

func (o *Outbox) post(ctx context.Context, events []json.RawMessage) error {
	raw, err := json.Marshal(events)
	if err != nil {
		return err
	}
	form := url.Values{"events": {string(raw)}}
	if err := assertion.AddTo(form, o.Resource, o.Key, o.Issuer, time.Now()); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.URL, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := http.Client{}
	if o.Client != nil {
		client = *o.Client
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return errors.New("unexpected redirect") }
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("audit events refused: status %d", resp.StatusCode)
	}
	return nil
}
