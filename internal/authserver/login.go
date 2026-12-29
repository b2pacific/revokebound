package authserver

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"
)

// Local login is deliberately simple: a username and password from the
// configuration, for demos. Every login method ends in startSession, and
// nothing after it knows which one was used. See external_login.go for OIDC.

// absentUserHash is compared against when the username is unknown, so that
// response time does not reveal which usernames exist.
var absentUserHash = func() []byte {
	h, err := bcrypt.GenerateFromPassword([]byte("unused"), bcrypt.DefaultCost)
	if err != nil {
		panic(err)
	}
	return h
}()

// seedUsers makes the local accounts match the configuration. An account that is
// no longer there loses its password, its sessions and every agent acting for it.
func (s *Server) seedUsers(ctx context.Context) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('revokebound users', 0))"); err != nil {
			return err // servers that start together take turns
		}
		// Free every local username first, so that one can go to another account.
		if _, err := tx.Exec(ctx, "UPDATE users SET username = 'local:' || id WHERE password_hash <> ''"); err != nil {
			return err
		}
		ids := []string{} // not nil: "<> ALL (NULL)" would match no account
		for _, u := range s.cfg.Users {
			if _, err := tx.Exec(ctx, `INSERT INTO users (id, username, password_hash) VALUES ($1, $2, $3)
				ON CONFLICT (id) DO UPDATE SET username = EXCLUDED.username, password_hash = EXCLUDED.password_hash`,
				u.ID, u.Username, u.PasswordHash); err != nil {
				return err
			}
			ids = append(ids, u.ID)
		}
		// Users who log in elsewhere have no password, so they are left alone.
		rows, err := tx.Query(ctx, "UPDATE users SET password_hash = '' WHERE password_hash <> '' AND id <> ALL ($1) RETURNING id", ids)
		if err != nil {
			return err
		}
		removed, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil || len(removed) == 0 {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM sessions WHERE user_id = ANY ($1)", removed); err != nil {
			return err
		}
		// Ending the grants that came from the user ends all below them.
		rows, err = tx.Query(ctx, "SELECT "+grantColumns+` FROM grants g
			WHERE g.user_id = ANY ($1) AND g.expires_at > $2 AND cardinality(g.lineage) = 1`, removed, s.now())
		if err != nil {
			return err
		}
		grants, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*grant, error) {
			var g grant
			err := row.Scan(g.fields()...)
			return &g, err
		})
		if err != nil {
			return err
		}
		for _, g := range grants {
			if err := s.revoke(ctx, tx, g, "the user was removed"); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("next")
	if !safeNext(next) {
		s.errorPage(w, r, http.StatusBadRequest, "Start from the agent that sent you here.")
		return
	}
	s.render(w, r, http.StatusOK, "login", s.loginView(next, false))
}

func (s *Server) loginView(next string, failed bool) loginView {
	v := loginView{Next: next, Failed: failed, Local: len(s.cfg.Users) > 0}
	if s.external != nil {
		v.External = s.external.cfg.Name
	}
	return v
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	next := r.PostForm.Get("next")
	if !safeNext(next) {
		s.errorPage(w, r, http.StatusBadRequest, "Start from the agent that sent you here.")
		return
	}
	username := r.PostForm.Get("username")
	allowed, err := s.countLoginAttempt(r.Context(), username)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if !allowed {
		s.errorPage(w, r, http.StatusTooManyRequests, "Too many attempts for this username. Try again in 15 minutes.")
		return
	}
	userID, err := s.checkPassword(r.Context(), username, r.PostForm.Get("password"))
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if userID == "" {
		// The username is not recorded: people type passwords into that field.
		if err := s.audit(r.Context(), s.pool, auditEvent{event: "login.failed"}); err != nil {
			s.serverError(w, r, err)
			return
		}
		s.render(w, r, http.StatusUnauthorized, "login", s.loginView(next, true))
		return
	}
	if _, err := s.pool.Exec(r.Context(), "DELETE FROM login_attempts WHERE username_hash = $1", hashSecret(username)); err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := s.startSession(w, r, userID); err != nil {
		s.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, next, http.StatusSeeOther) //nolint:gosec // safeNext allows /authorize only
}

// countLoginAttempt reports whether a username may be tried again. It counts
// before the password is checked, so parallel guesses cannot slip past.
//
// The price is that a stranger can lock a user out for a while. Limiting by
// address instead would need to trust proxy headers and is easy to spread out.
func (s *Server) countLoginAttempt(ctx context.Context, username string) (bool, error) {
	var attempts int
	err := s.pool.QueryRow(ctx, `INSERT INTO login_attempts AS a (username_hash, attempts, window_ends) VALUES ($1, 1, $3)
		ON CONFLICT (username_hash) DO UPDATE SET
			attempts = CASE WHEN a.window_ends <= $2 THEN 1 ELSE a.attempts + 1 END,
			window_ends = CASE WHEN a.window_ends <= $2 THEN $3 ELSE a.window_ends END
		RETURNING attempts`, hashSecret(username), s.now(), s.now().Add(loginWindow)).Scan(&attempts)
	return attempts <= maxLoginAttempts, err
}

// safeNext allows a return to our own pages only, so that login cannot
// be used as an open redirect.
func safeNext(next string) bool {
	return next == grantsPath || next == activityPath || strings.HasPrefix(next, "/authorize?")
}

// checkPassword returns the user's ID, or "" if the credentials are wrong.
func (s *Server) checkPassword(ctx context.Context, username, password string) (string, error) {
	var id string
	var hash []byte
	err := s.pool.QueryRow(ctx, "SELECT id, password_hash FROM users WHERE username = $1", username).Scan(&id, &hash)
	if errors.Is(err, pgx.ErrNoRows) {
		id, hash = "", absentUserHash
	} else if err != nil {
		return "", err
	}
	if len(hash) == 0 { // no local login: take as long as for an unknown username
		id, hash = "", absentUserHash
	}
	if bcrypt.CompareHashAndPassword(hash, []byte(password)) != nil {
		return "", nil
	}
	return id, nil
}

// startSession logs a user in. The browser gets a random value and the database
// only its hash.
func (s *Server) startSession(w http.ResponseWriter, r *http.Request, userID string) error {
	secret, hash := newSecret()
	expires := s.now().Add(sessionTTL)
	if _, err := s.pool.Exec(r.Context(), "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ($1, $2, $3)",
		hash, userID, expires); err != nil {
		return err
	}
	if err := s.audit(r.Context(), s.pool, auditEvent{event: "login.succeeded", userID: userID}); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure is off only for a loopback issuer
		Name: s.cookieName(), Value: secret, Path: "/", MaxAge: int(sessionTTL.Seconds()),
		HttpOnly: true, Secure: s.https(), SameSite: http.SameSiteLaxMode,
	})
	return nil
}

// logout ends the browser's session, and with it every request that still waits
// for an answer there. Agents that were approved keep their access.
func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(s.cookieName()); err == nil {
		err := pgx.BeginFunc(r.Context(), s.pool, func(tx pgx.Tx) error {
			var userID string
			err := tx.QueryRow(r.Context(), "DELETE FROM sessions WHERE token_hash = $1 RETURNING user_id", hashSecret(cookie.Value)).Scan(&userID)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil // already logged out
			}
			if err != nil {
				return err
			}
			return s.audit(r.Context(), tx, auditEvent{event: "logout", userID: userID})
		})
		if err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	http.Redirect(w, r, "/login?"+url.Values{"next": {grantsPath}}.Encode(), http.StatusSeeOther)
}

func (s *Server) https() bool {
	u, err := url.Parse(s.cfg.Issuer)
	return err == nil && u.Scheme == "https"
}

// cookieName uses the __Host- prefix where browsers allow it, which stops
// sibling subdomains from planting a session.
func (s *Server) cookieName() string {
	if s.https() {
		return "__Host-session"
	}
	return "session"
}

type session struct {
	hash     []byte
	userID   string
	username string
}

// currentSession returns the browser's session, or nil.
func (s *Server) currentSession(r *http.Request) (*session, error) {
	cookie, err := r.Cookie(s.cookieName())
	if err != nil {
		return nil, nil // no cookie means no session
	}
	ses := &session{hash: hashSecret(cookie.Value)}
	err = s.pool.QueryRow(r.Context(), `SELECT u.id, COALESCE(u.display_name, u.username) FROM sessions s JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = $1 AND s.expires_at > $2`, ses.hash, s.now()).Scan(&ses.userID, &ses.username)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil // an unknown or expired session is no session
	}
	return ses, err
}
