package authserver

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jackc/pgx/v5"
	"golang.org/x/oauth2"
)

// Login through an external OpenID Connect provider. This server is an ordinary
// client there: authorization code flow with PKCE, state and nonce.

const (
	externalLoginPath    = "/login/external"
	externalCallbackPath = "/login/external/callback"
	externalTimeout      = 10 * time.Second
	maxDisplayName       = 100
)

type externalLogin struct {
	cfg      ExternalLogin
	redirect string
	client   *http.Client

	mu       sync.Mutex
	provider *oidc.Provider // discovered on first use, so we can start without it
}

func (e *externalLogin) discover(ctx context.Context) (*oidc.Provider, *oauth2.Config, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.provider == nil {
		// The provider keeps this context to refresh its keys later.
		p, err := oidc.NewProvider(context.WithoutCancel(ctx), e.cfg.Issuer)
		if err != nil {
			return nil, nil, err
		}
		e.provider = p
	}
	return e.provider, &oauth2.Config{ClientID: e.cfg.ClientID, ClientSecret: e.cfg.ClientSecret,
		Endpoint: e.provider.Endpoint(), RedirectURL: e.redirect, Scopes: []string{oidc.ScopeOpenID, "profile"}}, nil
}

func (s *Server) flowCookie(value string, maxAge int) *http.Cookie {
	name := "external_login"
	if s.https() {
		name = "__Host-external_login"
	}
	return &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge, //nolint:gosec // Secure is off only for a loopback issuer
		HttpOnly: true, Secure: s.https(), SameSite: http.SameSiteLaxMode}
}

// externalStart sends the browser to the provider.
func (s *Server) externalStart(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("next")
	if !safeNext(next) {
		s.errorPage(w, r, http.StatusBadRequest, "Start from the agent that sent you here.")
		return
	}
	_, conf, err := s.external.discover(oidc.ClientContext(r.Context(), s.external.client))
	if err != nil {
		s.log.ErrorContext(r.Context(), "external login is unavailable", "error", err)
		s.errorPage(w, r, http.StatusBadGateway, "The login service cannot be reached. Try again later.")
		return
	}
	state, stateHash := newSecret()
	browser, browserHash := newSecret()
	nonce, _ := newSecret()
	verifier := oauth2.GenerateVerifier()
	if _, err := s.pool.Exec(r.Context(), `INSERT INTO external_logins (state_hash, browser_hash, nonce, verifier, next, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6)`, stateHash, browserHash, nonce, verifier, next, s.now().Add(requestTTL)); err != nil {
		s.serverError(w, r, err)
		return
	}
	http.SetCookie(w, s.flowCookie(browser, int(requestTTL.Seconds())))
	http.Redirect(w, r, conf.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), http.StatusSeeOther)
}

var errExternalLogin = errors.New("external login refused")

// externalCallback receives the browser back from the provider.
func (s *Server) externalCallback(w http.ResponseWriter, r *http.Request) {
	userID, next, err := s.finishExternal(r)
	http.SetCookie(w, s.flowCookie("", -1))
	if errors.Is(err, errExternalLogin) {
		s.log.WarnContext(r.Context(), "external login failed", "error", err)
		if err := s.audit(r.Context(), s.pool, auditEvent{event: "login.failed", detail: map[string]any{"method": "external"}}); err != nil {
			s.serverError(w, r, err)
			return
		}
		s.errorPage(w, r, http.StatusUnauthorized, "The login did not succeed. Start again.")
		return
	}
	if err == nil {
		err = s.startSession(w, r, userID)
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Server) finishExternal(r *http.Request) (userID, next string, err error) {
	refuse := func(reason any) (string, string, error) {
		return "", "", fmt.Errorf("%w: %v", errExternalLogin, reason)
	}
	q := r.URL.Query()
	cookie, err := r.Cookie(s.flowCookie("", 0).Name)
	if err != nil {
		return refuse("no login was started in this browser")
	}
	var nonce, verifier string
	// Deleting the row makes the state work once. Matching the cookie stops an
	// attacker from logging a victim's browser in to the attacker's account.
	err = s.pool.QueryRow(r.Context(), `DELETE FROM external_logins WHERE state_hash = $1 AND browser_hash = $2 AND expires_at > $3
		RETURNING nonce, verifier, next`, hashSecret(q.Get("state")), hashSecret(cookie.Value), s.now()).Scan(&nonce, &verifier, &next)
	if errors.Is(err, pgx.ErrNoRows) {
		return refuse("unknown or used state")
	}
	if err != nil {
		return "", "", err
	}
	if q.Has("iss") && q.Get("iss") != s.external.cfg.Issuer {
		return refuse("the response came from another issuer") // RFC 9207
	}
	if q.Get("code") == "" {
		return refuse("the provider returned no code")
	}
	ctx, cancel := context.WithTimeout(oidc.ClientContext(r.Context(), s.external.client), externalTimeout)
	defer cancel()
	provider, conf, err := s.external.discover(ctx)
	if err != nil {
		return refuse(err)
	}
	tok, err := conf.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(verifier))
	if err != nil {
		return refuse("the provider refused the code") // its error may quote the response
	}
	raw, _ := tok.Extra("id_token").(string)
	id, err := provider.VerifierContext(ctx, &oidc.Config{ClientID: conf.ClientID, Now: s.now}).Verify(ctx, raw)
	if err != nil {
		return refuse(err)
	}
	if subtle.ConstantTimeCompare([]byte(id.Nonce), []byte(nonce)) != 1 {
		return refuse("the nonce does not match")
	}
	var profile struct {
		Name     string `json:"name"`
		Username string `json:"preferred_username"`
	}
	if err := id.Claims(&profile); err != nil {
		return refuse(err)
	}
	name := profile.Username
	if name == "" {
		name = profile.Name
	}
	if name == "" {
		name = id.Subject
	}
	if r := []rune(name); len(r) > maxDisplayName {
		name = string(r[:maxDisplayName])
	}
	userID, err = s.externalUser(r.Context(), id.Issuer, id.Subject, name)
	return userID, next, err
}

// externalUser finds or creates the user behind an external identity. It never
// links to an existing local user by name or email, which the provider's other
// users could choose for themselves.
func (s *Server) externalUser(ctx context.Context, issuer, subject, name string) (userID string, err error) {
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", issuer+" "+subject); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, "SELECT user_id FROM external_identities WHERE issuer = $1 AND subject = $2", issuer, subject).Scan(&userID)
		if err == nil {
			_, err = tx.Exec(ctx, "UPDATE users SET display_name = $2 WHERE id = $1", userID, name)
			return err
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		secret, _ := newSecret()
		userID = "external-" + secret
		// An empty hash matches no password, so this user has no local login.
		if _, err := tx.Exec(ctx, "INSERT INTO users (id, username, password_hash, display_name) VALUES ($1, $1, '', $2)", userID, name); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "INSERT INTO external_identities (issuer, subject, user_id) VALUES ($1, $2, $3)", issuer, subject, userID)
		return err
	})
	return userID, err
}
