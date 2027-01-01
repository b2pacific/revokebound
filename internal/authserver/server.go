package authserver

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/b2pacific/revokebound/dpop"
	"github.com/b2pacific/revokebound/internal/db"
	"github.com/b2pacific/revokebound/internal/replay"
)

const (
	accessTokenTTL = 5 * time.Minute
	grantTTL       = time.Hour // unless the user chooses another, see duration.go
	codeTTL        = time.Minute
	handOffTTL     = time.Minute
	requestTTL     = 10 * time.Minute // time to log in and decide
	sessionTTL     = 8 * time.Hour
	maxFormBytes   = 32 << 10

	maxLoginAttempts = 10 // per window, for each username and each known browser
	// maxAddressFailures is per window and address. People behind one address, such
	// as an office, share it, so it is higher.
	maxAddressFailures = 50
	loginWindow        = 15 * time.Minute
	knownBrowserTTL    = 90 * 24 * time.Hour
)

// Server is the authorization server.
type Server struct {
	cfg       *Config
	pool      *pgxpool.Pool
	keys      *keyring
	proofs    *dpop.Verifier
	documents *clientDocuments
	external  *externalLogin // nil unless configured
	log       *slog.Logger
	now       func() time.Time
}

// Options configures New.
type Options struct {
	Config           *Config
	DatabaseURL      string
	KeyEncryptionKey []byte
	Log              *slog.Logger
	Now              func() time.Time // defaults to time.Now
	// KeepUsers leaves the local accounts as they are. Commands set it, so that
	// only a server that starts can end the access of removed users.
	KeepUsers bool
}

// New connects to the database, prepares it, and returns a ready server.
func New(ctx context.Context, opts Options) (*Server, error) {
	if err := opts.Config.validate(); err != nil {
		return nil, err
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	pool, err := db.Open(ctx, opts.DatabaseURL, Migrations())
	if err != nil {
		return nil, err
	}
	s := &Server{documents: newClientDocuments(opts.Now, publicAddr), cfg: opts.Config, pool: pool, log: opts.Log, now: opts.Now,
		proofs: &dpop.Verifier{Replay: replay.Store{Pool: pool}, Now: opts.Now}}
	if e := opts.Config.ExternalLogin; e != nil {
		s.external = &externalLogin{cfg: *e, redirect: opts.Config.Issuer + externalCallbackPath, client: &http.Client{Timeout: externalTimeout}}
	}
	if s.keys, err = newKeyring(ctx, pool, opts.KeyEncryptionKey, s.now); err == nil && !opts.KeepUsers {
		err = s.seedUsers(ctx)
	}
	if err != nil {
		pool.Close()
		return nil, err
	}
	return s, nil
}

// MaintainKeys rotates signing keys and picks up changes by other instances.
// Run it every few seconds.
func (s *Server) MaintainKeys(ctx context.Context) error { return s.keys.maintain(ctx) }

// ReplaceKeys discards all signing keys at once, because one may have leaked.
// Every token issued so far stops working.
func (s *Server) ReplaceKeys(ctx context.Context) error {
	if err := s.keys.replace(ctx); err != nil {
		return err
	}
	return s.audit(ctx, s.pool, auditEvent{event: "keys.replaced"})
}

// Close releases the database connections.
func (s *Server) Close() { s.pool.Close() }

// Handler returns the server's HTTP routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /authorize", s.authorize)
	mux.HandleFunc("POST /consent", s.form(s.consent))
	mux.HandleFunc("POST /token", s.form(s.tokenEndpoint))
	mux.HandleFunc("POST /introspect", s.form(s.introspect))
	mux.HandleFunc("POST /revoke", s.form(s.revokeEndpoint))
	mux.HandleFunc("POST /audit", s.form(s.receiveEvents))
	mux.HandleFunc("GET /activity", s.activityPage)
	mux.HandleFunc("GET /grants", s.grantsPage)
	mux.HandleFunc("POST /grants", s.form(s.revokeFromPage))
	mux.HandleFunc("POST /grants/all", s.revokeAllFromPage)
	mux.HandleFunc("GET /jwks.json", s.jwks)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", s.metadata)
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.form(s.login))
	mux.HandleFunc("POST /logout", s.logout)
	mux.HandleFunc("POST /logout/everywhere", s.logoutEverywhere)
	if s.external != nil {
		mux.HandleFunc("GET "+externalLoginPath, s.externalStart)
		mux.HandleFunc("GET "+externalCallbackPath, s.externalCallback)
	}
	mux.Handle("GET /style.css", http.FileServerFS(pagesDir()))
	// Browsers may not post to these forms from another site.
	return s.logRequests(securityHeaders(http.NewCrossOriginProtection().Handler(mux)))
}

// form parses a bounded form body before calling next.
func (s *Server) form(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "malformed form", http.StatusBadRequest)
			return
		}
		if !storable(r.PostForm) {
			http.Error(w, "malformed form", http.StatusBadRequest)
			return
		}
		next(w, r)
	}
}

// storable reports whether PostgreSQL can store every value as text. Otherwise a
// caller's mistake would surface as a database error.
func storable(form url.Values) bool {
	for _, values := range form {
		for _, v := range values {
			if !utf8.ValidString(v) || strings.Contains(v, "\x00") {
				return false
			}
		}
	}
	return true
}

// logRequests logs the path only. Query strings here carry codes and state.
func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		s.log.InfoContext(r.Context(), "request", "method", r.Method, "path", r.URL.Path,
			"status", rec.status, "duration", time.Since(start))
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

// Purge deletes rows that no longer affect any decision, and ends grants that were
// never used.
func (s *Server) Purge(ctx context.Context) error {
	if err := s.endUnused(ctx); err != nil {
		return err
	}
	batch := &pgx.Batch{}
	for _, sql := range []string{
		"DELETE FROM client_assertions WHERE expires_at < $1",
		"DELETE FROM authorization_requests WHERE expires_at < $1",
		"DELETE FROM access_tokens WHERE expires_at < $1",
		"DELETE FROM dpop_proofs WHERE expires_at < $1",
		"DELETE FROM external_logins WHERE expires_at < $1",
		"DELETE FROM login_attempts WHERE window_ends < $1",
		"DELETE FROM sessions WHERE expires_at < $1",
		"DELETE FROM known_browsers WHERE expires_at < $1",
		"DELETE FROM refresh_tokens r USING grants g WHERE g.id = r.grant_id AND g.expires_at < $1",
		`DELETE FROM revocation_events WHERE revoked_at < $1::timestamptz - interval '1 day'`,
		// Used codes are kept while their grant lives, so that reuse is detected.
		`DELETE FROM authorization_codes c USING grants g
			WHERE g.id = c.grant_id AND c.expires_at < $1 AND g.expires_at < $1`,
	} {
		batch.Queue(sql, s.now())
	}
	return s.pool.SendBatch(ctx, batch).Close()
}

// execer is satisfied by both a pool and a transaction.
type execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

type auditEvent struct {
	event, userID, clientID, grantID string
	detail                           map[string]any
}

// audit records an event. Pass the transaction that makes the change, so the
// change and its record are committed together or not at all.
func (s *Server) audit(ctx context.Context, q execer, e auditEvent) error {
	if e.detail == nil {
		e.detail = map[string]any{}
	}
	_, err := q.Exec(ctx, `INSERT INTO audit_events (at, event, user_id, client_id, grant_id, detail)
		VALUES ($1, $2, NULLIF($3, ''), NULLIF($4, ''), NULLIF($5, '')::uuid, $6)`,
		s.now(), e.event, e.userID, e.clientID, e.grantID, e.detail)
	return err
}

// newSecret returns a random value with at least 128 bits of entropy, and the
// hash to store in its place.
func newSecret() (secret string, hash []byte) {
	secret = rand.Text()
	return secret, hashSecret(secret)
}

// hashSecret hashes a high-entropy secret. Passwords need bcrypt instead.
func hashSecret(secret string) []byte {
	h := sha256.Sum256([]byte(secret))
	return h[:]
}

// oauthError is an error response defined by OAuth.
type oauthError struct {
	Status      int    `json:"-"`
	Code        string `json:"error"`
	Description string `json:"error_description,omitempty"`
}

func (e *oauthError) Error() string { return e.Code + ": " + e.Description }

func badRequest(code, description string) *oauthError {
	return &oauthError{Status: http.StatusBadRequest, Code: code, Description: description}
}

// oauthFailure answers with an OAuth error. Any other error is our own fault, so
// it is logged and the client learns no details.
func (s *Server) oauthFailure(w http.ResponseWriter, r *http.Request, msg string, err error) {
	var oerr *oauthError
	if !errors.As(err, &oerr) {
		s.log.ErrorContext(r.Context(), msg, "error", err)
		oerr = &oauthError{Status: http.StatusInternalServerError, Code: "server_error"}
	}
	writeJSON(w, oerr.Status, oerr)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v) // the client went away; nothing to do
}
