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
// One with a new password loses its sessions only.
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
			// Whoever knew the old password may still be logged in with it.
			if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1
				AND EXISTS (SELECT 1 FROM users WHERE id = $1 AND password_hash <> $2)`, u.ID, u.PasswordHash); err != nil {
				return err
			}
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
	counter, known, err := s.loginCounter(r, username)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	// One password tried on many usernames stays below the limit for each of them.
	// Known browsers are left out, so that a neighbour cannot lock them out.
	var address []byte
	if !known {
		if addr, ok := s.clientAddr(r); ok {
			address = addressCounter(addr)
		} else {
			s.log.WarnContext(r.Context(), "cannot limit failed logins by address; set trusted_proxies")
		}
	}
	if address != nil {
		allowed, err := s.countLoginAttempt(r.Context(), address, maxAddressFailures)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		if !allowed {
			s.errorPage(w, r, http.StatusTooManyRequests, "Too many failed logins from your network. Try again in 15 minutes.")
			return
		}
	}
	allowed, err := s.countLoginAttempt(r.Context(), counter, maxLoginAttempts)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if !allowed {
		s.errorPage(w, r, http.StatusTooManyRequests, "Too many attempts for this username. Try again in 15 minutes.")
		return
	}
	userID, hash, err := s.checkPassword(r.Context(), username, r.PostForm.Get("password"))
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if userID != "" {
		err = s.startSession(w, r, userID, hash)
		if errors.Is(err, errAccountChanged) {
			userID = ""
		} else if err != nil {
			s.serverError(w, r, err)
			return
		}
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
	if _, err := s.pool.Exec(r.Context(), "DELETE FROM login_attempts WHERE username_hash = $1", counter); err != nil {
		s.serverError(w, r, err)
		return
	}
	// Only failures count against an address. Taking back just this one keeps
	// somebody with an account from clearing the others.
	if _, err := s.pool.Exec(r.Context(), "UPDATE login_attempts SET attempts = attempts - 1 WHERE username_hash = $1 AND attempts > 0", address); err != nil {
		s.serverError(w, r, err)
		return
	}
	if !known {
		if err := s.rememberBrowser(w, r, userID); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	http.Redirect(w, r, next, http.StatusSeeOther) //nolint:gosec // safeNext allows /authorize only
}

// loginCounter says what a login attempt counts against: the browser if this user
// has logged in with it before, and otherwise the username.
//
// So a stranger can lock a user out for a while, but not of a browser the user
// knows. The limit by address comes on top, because guesses are easy to spread
// over many addresses.
func (s *Server) loginCounter(r *http.Request, username string) (counter []byte, known bool, err error) {
	cookie, err := r.Cookie(s.cookie(knownBrowserCookie, "", 0).Name)
	if err != nil {
		return hashSecret(username), false, nil // no cookie
	}
	browser := hashSecret(cookie.Value)
	err = s.pool.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM known_browsers b JOIN users u ON u.id = b.user_id
		WHERE b.token_hash = $1 AND u.username = $2 AND b.expires_at > $3)`, browser, username, s.now()).Scan(&known)
	if !known {
		return hashSecret(username), false, err
	}
	return browser, true, nil
}

// rememberBrowser marks a browser as known for a user.
//
// shortcut: one user per browser, so users who share one take each other's place;
// keep several cookies if that matters.
func (s *Server) rememberBrowser(w http.ResponseWriter, r *http.Request, userID string) error {
	secret, hash := newSecret()
	if _, err := s.pool.Exec(r.Context(), "INSERT INTO known_browsers (token_hash, user_id, expires_at) VALUES ($1, $2, $3)",
		hash, userID, s.now().Add(knownBrowserTTL)); err != nil {
		return err
	}
	http.SetCookie(w, s.cookie(knownBrowserCookie, secret, int(knownBrowserTTL.Seconds())))
	return nil
}

// countLoginAttempt reports whether another attempt is allowed. It counts before
// the password is checked, so parallel guesses cannot slip past.
func (s *Server) countLoginAttempt(ctx context.Context, counter []byte, limit int) (bool, error) {
	var attempts int
	err := s.pool.QueryRow(ctx, `INSERT INTO login_attempts AS a (username_hash, attempts, window_ends) VALUES ($1, 1, $3)
		ON CONFLICT (username_hash) DO UPDATE SET
			attempts = CASE WHEN a.window_ends <= $2 THEN 1 ELSE a.attempts + 1 END,
			window_ends = CASE WHEN a.window_ends <= $2 THEN $3 ELSE a.window_ends END
		RETURNING attempts`, counter, s.now(), s.now().Add(loginWindow)).Scan(&attempts)
	return attempts <= limit, err
}

// safeNext allows a return to our own pages only, so that login cannot
// be used as an open redirect.
func safeNext(next string) bool {
	return next == grantsPath || next == activityPath || strings.HasPrefix(next, "/authorize?")
}

// checkPassword returns the user's ID, or "" if the credentials are wrong, and
// the password hash that it checked. It takes as long for every username, so that
// the time does not tell which exist.
func (s *Server) checkPassword(ctx context.Context, username, password string) (id string, hash []byte, err error) {
	err = s.pool.QueryRow(ctx, "SELECT id, password_hash FROM users WHERE username = $1", username).Scan(&id, &hash)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", nil, err
	}
	cost, err := bcrypt.Cost(hash)
	if err != nil { // unknown, or no local login
		id, hash, cost = "", absentUserHash, bcrypt.DefaultCost
	}
	strongest := bcrypt.DefaultCost
	for _, u := range s.cfg.Users {
		c, _ := bcrypt.Cost([]byte(u.PasswordHash)) // 0 for an invalid hash
		strongest = max(strongest, c)
	}
	// Each cost takes twice as long as the one below it. So one more hash at each
	// cost, from this one up to the strongest, adds exactly the missing time.
	for ; cost < strongest; cost++ {
		if _, err := bcrypt.GenerateFromPassword([]byte("unused"), cost); err != nil {
			return "", nil, err
		}
	}
	if bcrypt.CompareHashAndPassword(hash, []byte(password)) != nil {
		return "", nil, nil
	}
	return id, hash, nil
}

var errAccountChanged = errors.New("the password was changed, or the user removed, during the login")

// startSession logs a user in. The browser gets a random value and the database
// only its hash.
//
// passwordHash is what the login was checked against, or empty for a user who
// logs in elsewhere. Another server may have changed it since. Locking the row
// makes seedUsers wait and then end this session, or makes this wait and refuse.
func (s *Server) startSession(w http.ResponseWriter, r *http.Request, userID string, passwordHash []byte) error {
	secret, hash := newSecret()
	expires := s.now().Add(sessionTTL)
	tag, err := s.pool.Exec(r.Context(), `INSERT INTO sessions (token_hash, user_id, expires_at)
		SELECT $1, id, $3 FROM users WHERE id = $2 AND password_hash = $4 FOR SHARE`, hash, userID, expires, string(passwordHash))
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errAccountChanged
	}
	if err := s.audit(r.Context(), s.pool, auditEvent{event: "login.succeeded", userID: userID}); err != nil {
		return err
	}
	http.SetCookie(w, s.cookie(sessionCookie, secret, int(sessionTTL.Seconds())))
	return nil
}

// loggedOutPath is where a browser goes after logging out.
var loggedOutPath = "/login?" + url.Values{"next": {grantsPath}}.Encode()

// logout ends the browser's session, and with it every request that still waits
// for an answer there. Agents that were approved keep their access.
func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(s.cookie(sessionCookie, "", 0).Name); err == nil {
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
	http.Redirect(w, r, loggedOutPath, http.StatusSeeOther)
}

// logoutEverywhere ends all sessions of the user, for example one left open on a
// device that is out of reach. Agents that were approved keep their access.
func (s *Server) logoutEverywhere(w http.ResponseWriter, r *http.Request) {
	ses, err := s.currentSession(r)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if ses != nil {
		err := pgx.BeginFunc(r.Context(), s.pool, func(tx pgx.Tx) error {
			tag, err := tx.Exec(r.Context(), "DELETE FROM sessions WHERE user_id = $1", ses.userID)
			if err != nil || tag.RowsAffected() == 0 {
				return err
			}
			return s.audit(r.Context(), tx, auditEvent{event: "logout.everywhere", userID: ses.userID,
				detail: map[string]any{"sessions": tag.RowsAffected()}})
		})
		if err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	http.Redirect(w, r, loggedOutPath, http.StatusSeeOther)
}

func (s *Server) https() bool {
	u, err := url.Parse(s.cfg.Issuer)
	return err == nil && u.Scheme == "https"
}

const (
	sessionCookie      = "session"
	knownBrowserCookie = "known_browser"
)

// cookie uses the __Host- prefix where browsers allow it, which stops sibling
// subdomains from planting a cookie.
func (s *Server) cookie(name, value string, maxAge int) *http.Cookie {
	if s.https() {
		name = "__Host-" + name
	}
	return &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge, //nolint:gosec // Secure is off only for a loopback issuer
		HttpOnly: true, Secure: s.https(), SameSite: http.SameSiteLaxMode}
}

type session struct {
	hash     []byte
	userID   string
	username string
}

// currentSession returns the browser's session, or nil.
func (s *Server) currentSession(r *http.Request) (*session, error) {
	cookie, err := r.Cookie(s.cookie(sessionCookie, "", 0).Name)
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
