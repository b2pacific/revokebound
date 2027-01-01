package authserver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/b2pacific/revokebound/revocation"
	"github.com/b2pacific/revokebound/token"
)

const (
	deliveryTimeout = 3 * time.Second
	// deliveryLease keeps other instances away from an event while one tries.
	deliveryLease = 5 * time.Second
	// deliverFor is how long to retry. By then every call that could still
	// have made a change is long over.
	deliverFor   = 15 * time.Minute
	maxBackoff   = 30 * time.Second
	deliverBatch = 16
)

// revoke ends a grant and everything delegated from it. The change to one row
// is enough, because every check looks at the whole lineage. It also queues the
// event for the MCP server; call deliverNow after the commit to send it at once.
func (s *Server) revoke(ctx context.Context, tx pgx.Tx, g *grant, reason string) error {
	now := s.now()
	tag, err := tx.Exec(ctx, "UPDATE grants SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL", g.id, now)
	if err != nil || tag.RowsAffected() == 0 {
		return err // already revoked: nothing to add
	}
	if _, err := tx.Exec(ctx, "INSERT INTO revocation_events (grant_id, resource, revoked_at, next_attempt) VALUES ($1, $2, $3, $3)",
		g.id, g.resource, now); err != nil {
		return err
	}
	return s.audit(ctx, tx, auditEvent{event: "grant.revoked", userID: g.userID, clientID: g.clientID, grantID: g.id,
		detail: map[string]any{"reason": reason}})
}

// lockGrantsOf makes approvals by a user and revokeAll take turns. Otherwise an
// approval that is not committed yet would escape unseen.
func lockGrantsOf(ctx context.Context, tx pgx.Tx, userID string) error {
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('revokebound grants of ' || $1, 0))", userID)
	return err
}

// revokeAll ends everything that agents may do for a user, in one step. It
// returns the grants for deliverNow. Those received from another agent end with
// the grant they came from.
func (s *Server) revokeAll(ctx context.Context, userID string) (ids []string, err error) {
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockGrantsOf(ctx, tx, userID); err != nil {
			return err
		}
		ids, err = s.revokeWhere(ctx, tx, "revoked by the user, with all other agents", "g.user_id = $2", userID)
		return err
	})
	return ids, err
}

// activeFor selects what a user already lets an agent do at a resource.
const activeFor = "g.user_id = $2 AND g.client_id = $3 AND g.resource = $4"

// revokeWhere ends the active grants that came from a user and match a condition.
// Its parameters start at $2.
func (s *Server) revokeWhere(ctx context.Context, tx pgx.Tx, reason, condition string, args ...any) (ids []string, err error) {
	rows, err := tx.Query(ctx, "SELECT "+grantColumns+` FROM grants g
		WHERE cardinality(g.lineage) = 1 AND g.revoked_at IS NULL AND g.expires_at > $1 AND `+condition+" ORDER BY g.id",
		append([]any{s.now()}, args...)...)
	if err != nil {
		return nil, err
	}
	grants, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (g grant, err error) { return g, row.Scan(g.fields()...) })
	if err != nil {
		return nil, err
	}
	for _, g := range grants {
		if err := s.revoke(ctx, tx, &g, reason); err != nil {
			return nil, err
		}
		ids = append(ids, g.id)
	}
	return ids, nil
}

// endUnused ends grants whose agent never picked up its code, for example because
// the login was broken off. No token exists for them, but users would see them as
// active. The extra time allows for servers whose clocks differ.
func (s *Server) endUnused(ctx context.Context) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		_, err := s.revokeWhere(ctx, tx, "the agent never used it", `EXISTS (SELECT 1 FROM authorization_codes c
			WHERE c.grant_id = g.id AND c.consumed_at IS NULL AND c.expires_at < $2)`, s.now().Add(-codeTTL))
		return err
	})
}

// Deliver sends queued revocation events that are due, and reports how many
// were not acknowledged. Run it regularly for retries.
func (s *Server) Deliver(ctx context.Context) error { return s.deliver(ctx, nil) }

// deliver sends the due events of some grants, or a batch of all that are due if
// grantIDs is nil.
func (s *Server) deliver(ctx context.Context, grantIDs []string) error {
	now, limit := s.now(), deliverBatch
	if grantIDs != nil {
		limit = len(grantIDs)
	}
	rows, err := s.pool.Query(ctx, `UPDATE revocation_events SET attempts = attempts + 1, next_attempt = $2
		WHERE grant_id IN (SELECT grant_id FROM revocation_events
			WHERE acknowledged_at IS NULL AND next_attempt <= $1 AND revoked_at > $3
				AND ($5::uuid[] IS NULL OR grant_id = ANY($5))
			ORDER BY next_attempt LIMIT $4 FOR UPDATE SKIP LOCKED)
		RETURNING grant_id::text, resource, revoked_at, attempts`,
		now, now.Add(deliveryLease), now.Add(-deliverFor), limit, grantIDs)
	if err != nil {
		return err
	}
	type delivery struct {
		Grant, Resource string
		RevokedAt       time.Time
		Attempts        int
	}
	due, err := pgx.CollectRows(rows, pgx.RowToStructByPos[delivery])
	if err != nil {
		return err
	}
	errs := make([]error, len(due))
	var wg sync.WaitGroup
	for i, d := range due {
		wg.Go(func() {
			sendErr := s.send(ctx, s.cfg.resource(d.Resource), revocation.Event{Grant: d.Grant, RevokedAt: d.RevokedAt})
			if sendErr == nil {
				_, errs[i] = s.pool.Exec(ctx, "UPDATE revocation_events SET acknowledged_at = $2 WHERE grant_id = $1", d.Grant, s.now())
				return
			}
			backoff := min(250*time.Millisecond<<min(d.Attempts, 10), maxBackoff)
			_, err := s.pool.Exec(ctx, "UPDATE revocation_events SET next_attempt = $2 WHERE grant_id = $1", d.Grant, s.now().Add(backoff))
			errs[i] = errors.Join(fmt.Errorf("revocation of grant %s, attempt %d: %w", d.Grant, d.Attempts, sendErr), err)
		})
	}
	wg.Wait()
	return errors.Join(errs...)
}

// send delivers one event and waits until the MCP server has applied it.
func (s *Server) send(ctx context.Context, res *Resource, e revocation.Event) error {
	if res == nil || res.EventsURL == "" {
		return errors.New("the resource has no events URL")
	}
	key, err := s.keys.current()
	if err != nil {
		return err
	}
	raw, err := revocation.Sign(key, s.cfg.Issuer, res.ID, e, s.now())
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, deliveryTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, res.EventsURL, strings.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", revocation.ContentType)
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<10))
	if resp.StatusCode != http.StatusAccepted {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

// deliverNow sends the events of grants that were just revoked without waiting for
// the next regular run. It leaves other events alone, because one MCP server that
// does not answer would delay them all. Failures are retried in the regular run,
// so they are only logged.
func (s *Server) deliverNow(ctx context.Context, grantIDs ...string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*deliveryTimeout)
	defer cancel()
	if err := s.deliver(ctx, grantIDs); err != nil {
		s.log.WarnContext(ctx, "revocation not confirmed yet", "error", err)
	}
}

// revokeEndpoint lets an agent give up its authority (RFC 7009). Either of its
// tokens revokes the whole grant, with everything the agent delegated from it.
func (s *Server) revokeEndpoint(w http.ResponseWriter, r *http.Request) {
	var grantID string
	client, err := s.authenticateClient(r.Context(), r.PostForm)
	if err == nil {
		grantID, err = s.revokeToken(r.Context(), client, r.PostForm)
	}
	if err != nil {
		s.oauthFailure(w, r, "revocation failed", err)
		return
	}
	if grantID != "" {
		s.deliverNow(r.Context(), grantID)
	}
	w.WriteHeader(http.StatusOK)
}

// revokeToken returns the grant that it ended, or "" if the token has none.
func (s *Server) revokeToken(ctx context.Context, client *Client, form url.Values) (string, error) {
	raw := form.Get("token")
	if raw == "" {
		return "", badRequest("invalid_request", "token is missing")
	}
	jti := "" // set if this is an access token
	for resource := range client.Allowed {
		c, err := token.Verify(ctx, raw, s.keys.verificationKey, token.Expected{Issuer: s.cfg.Issuer, Audience: resource, Now: s.now()})
		if err == nil {
			jti = c.ID
		} else if !errors.Is(err, token.ErrInvalid) {
			return "", err
		}
	}
	var g grant
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, "SELECT "+grantColumns+` FROM grants g WHERE g.client_id = $1 AND g.id IN (
			SELECT grant_id FROM refresh_tokens WHERE token_hash = $2 UNION SELECT grant_id FROM access_tokens WHERE jti = $3)`,
			client.ID, hashSecret(raw), jti).Scan(g.fields()...)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // unknown, or another client's: the answer must not tell
		}
		if err != nil {
			return err
		}
		return s.revoke(ctx, tx, &g, "given up by the agent")
	})
	return g.id, err
}
