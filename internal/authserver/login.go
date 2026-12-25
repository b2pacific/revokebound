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

// Login is deliberately simple: a username and password from the
// configuration. Everything after it depends only on startSession, which is
// where another login method, such as external OIDC, plugs in.

// absentUserHash is compared against when the username is unknown, so that
// response time does not reveal which usernames exist.
var absentUserHash = func() []byte {
	h, err := bcrypt.GenerateFromPassword([]byte("unused"), bcrypt.DefaultCost)
	if err != nil {
		panic(err)
	}
	return h
}()

func (s *Server) seedUsers(ctx context.Context) error {
	for _, u := range s.cfg.Users {
		if _, err := s.pool.Exec(ctx, `INSERT INTO users (id, username, password_hash) VALUES ($1, $2, $3)
			ON CONFLICT (id) DO UPDATE SET username = EXCLUDED.username, password_hash = EXCLUDED.password_hash`,
			u.ID, u.Username, u.PasswordHash); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("next")
	if !safeNext(next) {
		s.errorPage(w, r, http.StatusBadRequest, "Start from the agent that sent you here.")
		return
	}
	s.render(w, r, http.StatusOK, "login", loginView{Next: next})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	next := r.PostForm.Get("next")
	if !safeNext(next) {
		s.errorPage(w, r, http.StatusBadRequest, "Start from the agent that sent you here.")
		return
	}
	username := r.PostForm.Get("username")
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
		s.render(w, r, http.StatusUnauthorized, "login", loginView{Next: next, Failed: true})
		return
	}
	if err := s.startSession(w, r, userID); err != nil {
		s.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, next, http.StatusSeeOther) //nolint:gosec // safeNext allows /authorize only
}

// safeNext allows a return to the authorization endpoint only, so that login
// cannot be used as an open redirect.
func safeNext(next string) bool { return strings.HasPrefix(next, "/authorize?") }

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
	err = s.pool.QueryRow(r.Context(), `SELECT u.id, u.username FROM sessions s JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = $1 AND s.expires_at > $2`, ses.hash, s.now()).Scan(&ses.userID, &ses.username)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil // an unknown or expired session is no session
	}
	return ses, err
}
