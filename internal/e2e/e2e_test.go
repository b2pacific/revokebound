// Package e2e runs the whole system over real HTTP and PostgreSQL.
package e2e

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/crypto/bcrypt"

	"github.com/b2pacific/revokebound/audit"
	"github.com/b2pacific/revokebound/internal/agent"
	"github.com/b2pacific/revokebound/internal/authserver"
	"github.com/b2pacific/revokebound/internal/db"
	"github.com/b2pacific/revokebound/internal/notes"
	"github.com/b2pacific/revokebound/internal/pgtest"
	"github.com/b2pacific/revokebound/resource"
	"github.com/b2pacific/revokebound/revocation"
)

const callback = "http://127.0.0.1:9402/callback"

type system struct {
	t      testing.TB
	notes  string        // resource identifier
	db     *pgxpool.Pool // the notes database
	auth   *pgxpool.Pool // the authorization server's database
	as     *authserver.Server
	outbox *audit.Outbox
	agent  *agent.Client // the user's assistant
	sub    *agent.Client // a helper the assistant may delegate reading to
}

func newKey(t testing.TB, id string) jose.JSONWebKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return jose.JSONWebKey{Key: key, KeyID: id, Algorithm: "ES256", Use: "sig"}
}

func start(t *testing.T) *system {
	t.Helper()
	t.Parallel()
	return newSystem(t)
}

func newSystem(t testing.TB) *system {
	t.Helper()
	ctx := context.Background()
	log := slog.New(slog.DiscardHandler)

	jwk, subKey, notesKey := newKey(t, "assistant-1"), newKey(t, "researcher-1"), newKey(t, "notes-1")
	hash, err := bcrypt.GenerateFromPassword([]byte("pw"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}

	// The addresses must be known before the servers that use them are built.
	asHTTP, notesHTTP := httptest.NewUnstartedServer(nil), httptest.NewUnstartedServer(nil)
	issuer := "http://" + asHTTP.Listener.Addr().String()
	notesID := "http://" + notesHTTP.Listener.Addr().String() + "/mcp"

	user := func(id, name string) authserver.User {
		return authserver.User{ID: id, Username: name, PasswordHash: string(hash)}
	}
	authDSN := pgtest.NewDatabase(t)
	as, err := authserver.New(ctx, authserver.Options{
		DatabaseURL: authDSN, KeyEncryptionKey: bytes.Repeat([]byte{1}, 32), Log: log,
		Config: &authserver.Config{
			Issuer: issuer,
			Resources: []authserver.Resource{{ID: notesID, Name: "Notes", EventsURL: "http://" + notesHTTP.Listener.Addr().String() + revocation.Path, Keys: jose.JSONWebKeySet{Keys: []jose.JSONWebKey{notesKey.Public()}}, Scopes: []authserver.Scope{
				{Name: notes.ScopeRead, Description: "Read your notes"},
				{Name: notes.ScopeWrite, Description: "Create notes", Writes: true}}}},
			Clients: []authserver.Client{{ID: "assistant", Name: "Assistant", RedirectURIs: []string{callback},
				Keys:        jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk.Public()}},
				Allowed:     map[string][]string{notesID: {notes.ScopeRead, notes.ScopeWrite}},
				DelegatesTo: []string{"researcher"}},
				{ID: "researcher", Name: "Researcher", Keys: jose.JSONWebKeySet{Keys: []jose.JSONWebKey{subKey.Public()}},
					Allowed: map[string][]string{notesID: {notes.ScopeRead}}}},
			Users: []authserver.User{user("user-alice", "alice"), user("user-bob", "bob")},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(as.Close)
	asHTTP.Config.Handler = as.Handler()
	asHTTP.Start()
	t.Cleanup(asHTTP.Close)

	authPool, err := pgxpool.New(ctx, authDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(authPool.Close)
	pool, err := db.Open(ctx, pgtest.NewDatabase(t), notes.Migrations())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := notes.Seed(ctx, pool, "user-alice"); err != nil {
		t.Fatal(err)
	}
	v, err := resource.NewVerifier(resource.Config{Issuer: issuer, Resource: notesID, JWKSURL: issuer + "/jwks.json"})
	if err != nil {
		t.Fatal(err)
	}
	in := &resource.Introspector{Issuer: issuer, Resource: notesID, URL: issuer + "/introspect", Key: notesKey}
	outbox := &audit.Outbox{Pool: pool, Issuer: issuer, Resource: notesID, URL: issuer + "/audit", Key: notesKey}
	if notesHTTP.Config.Handler, err = notes.Handler(pool, v, in, outbox, false, log); err != nil {
		t.Fatal(err)
	}
	notesHTTP.Start()
	t.Cleanup(notesHTTP.Close)

	return &system{t: t, notes: notesID, db: pool, auth: authPool, as: as, outbox: outbox,
		agent: &agent.Client{ID: "assistant", Key: jwk, ProofKey: newKey(t, ""), RedirectURI: callback, HTTP: &http.Client{}},
		sub:   &agent.Client{ID: "researcher", Key: subKey, ProofKey: newKey(t, ""), HTTP: &http.Client{}}}
}

// authorize runs discovery, consent and the code exchange.
func (s *system) authorize(user *agent.ScriptedUser, scopes ...string) (*agent.Server, *agent.Token, error) {
	s.t.Helper()
	ctx := s.t.Context()
	server, err := s.agent.Discover(ctx, s.notes)
	if err != nil {
		s.t.Fatal(err)
	}
	a, err := s.agent.Begin(server, scopes...)
	if err != nil {
		s.t.Fatal(err)
	}
	params, err := user.Decide(ctx, a.URL, callback)
	if err != nil {
		s.t.Fatal(err)
	}
	tok, err := s.agent.Finish(ctx, a, params)
	return server, tok, err
}

func (s *system) connect(username string, keep []string, scopes ...string) *mcp.ClientSession {
	s.t.Helper()
	server, tok, err := s.authorize(&agent.ScriptedUser{Username: username, Password: "pw", Approve: true, Keep: keep}, scopes...)
	if err != nil {
		s.t.Fatal(err)
	}
	session, err := s.agent.Connect(s.t.Context(), server, tok)
	if err != nil {
		s.t.Fatal(err)
	}
	s.t.Cleanup(func() { _ = session.Close() })
	return session
}

func (s *system) list(session *mcp.ClientSession) []notes.Note {
	s.t.Helper()
	res, err := session.CallTool(s.t.Context(), &mcp.CallToolParams{Name: "list_notes", Arguments: map[string]any{}})
	if err != nil || res.IsError {
		s.t.Fatalf("list_notes: %v %+v", err, res)
	}
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		s.t.Fatal(err)
	}
	var out struct{ Notes []notes.Note }
	if err := json.Unmarshal(raw, &out); err != nil {
		s.t.Fatal(err)
	}
	return out.Notes
}

func create(t *testing.T, session *mcp.ClientSession, title string) error {
	t.Helper()
	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "create_note", Arguments: map[string]any{"title": title, "body": "x"}})
	if err == nil && res.IsError {
		t.Fatalf("create_note failed: %+v", res.Content)
	}
	return err
}

func TestAgentActsWithinItsGrant(t *testing.T) {
	s := start(t)
	session := s.connect("alice", nil, notes.ScopeRead, notes.ScopeWrite)
	if err := create(t, session, "From the agent"); err != nil {
		t.Fatal(err)
	}
	got := s.list(session)
	if len(got) != 3 || got[0].Title != "From the agent" || got[0].CreatedBy != "assistant" {
		t.Errorf("notes = %+v", got)
	}
}

func TestPermissionTheUserRemovedIsEnforced(t *testing.T) {
	s := start(t)
	session := s.connect("alice", []string{notes.ScopeRead}, notes.ScopeRead, notes.ScopeWrite)
	var missing *agent.MissingScopeError
	if err := create(t, session, "Not allowed"); !errors.As(err, &missing) || missing.Scope != notes.ScopeWrite {
		t.Errorf("err = %v, want one that names the missing permission", err)
	}
	// The refusal must not break the session.
	if n := len(s.list(session)); n != 2 {
		t.Errorf("%d notes, want the 2 seeded ones", n)
	}
}

func TestUsersCannotSeeEachOthersNotes(t *testing.T) {
	s := start(t)
	if n := len(s.list(s.connect("bob", nil, notes.ScopeRead))); n != 0 {
		t.Errorf("bob sees %d of alice's notes", n)
	}
}

func TestDeniedAgentGetsNoToken(t *testing.T) {
	s := start(t)
	_, tok, err := s.authorize(&agent.ScriptedUser{Username: "alice", Password: "pw"}, notes.ScopeRead)
	if !errors.Is(err, agent.ErrDenied) || tok != nil {
		t.Errorf("token = %v, err = %v", tok, err)
	}
}

func TestClientRejectsAResponseFromAnotherServer(t *testing.T) {
	s := start(t)
	server, err := s.agent.Discover(t.Context(), s.notes)
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.agent.Begin(server, notes.ScopeRead)
	if err != nil {
		t.Fatal(err)
	}
	user := &agent.ScriptedUser{Username: "alice", Password: "pw", Approve: true}
	params, err := user.Decide(t.Context(), a.URL, callback)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string][2]string{"issuer": {"iss", "https://evil.example"}, "state": {"state", "other"}} {
		old := params.Get(change[0])
		params.Set(change[0], change[1])
		if _, err := s.agent.Finish(t.Context(), a, params); err == nil {
			t.Errorf("a response with another %s was accepted", name)
		}
		params.Set(change[0], old)
	}
}

func TestSessionOutlivesItsAccessToken(t *testing.T) {
	s := start(t)
	server, tok, err := s.authorize(&agent.ScriptedUser{Username: "alice", Password: "pw", Approve: true}, notes.ScopeRead)
	if err != nil {
		t.Fatal(err)
	}
	tok.AccessToken, tok.Expires = "expired", time.Now()
	session, err := s.agent.Connect(t.Context(), server, tok)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = session.Close() }()
	if n := len(s.list(session)); n != 2 {
		t.Errorf("%d notes, want 2", n)
	}
}

func TestSubAgentGetsOnlyWhatItWasGiven(t *testing.T) {
	s := start(t)
	ctx := t.Context()
	server, tok, err := s.authorize(&agent.ScriptedUser{Username: "alice", Password: "pw", Approve: true}, notes.ScopeRead, notes.ScopeWrite)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.agent.Delegate(ctx, server, tok, "researcher", notes.ScopeRead, notes.ScopeWrite); err == nil {
		t.Error("write access was delegated to an agent that may never write")
	}
	handOff, err := s.agent.Delegate(ctx, server, tok, "researcher", notes.ScopeRead)
	if err != nil {
		t.Fatal(err)
	}
	subTok, err := s.sub.Accept(ctx, server, handOff)
	if err != nil {
		t.Fatal(err)
	}
	session, err := s.sub.Connect(ctx, server, subTok)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = session.Close() }()
	if n := len(s.list(session)); n != 2 {
		t.Errorf("the sub-agent sees %d notes, want 2", n)
	}
	if err := create(t, session, "Not allowed"); err == nil {
		t.Error("the sub-agent could write")
	}
	// The hand-off token is bound to the assistant, so holding it is not enough.
	stolen, err := s.sub.Connect(ctx, server, &agent.Token{AccessToken: handOff})
	if err == nil {
		_ = stolen.Close()
		t.Error("the hand-off token worked at the MCP server for another agent")
	}
}

func TestAgentGivesUpItsGrant(t *testing.T) {
	for name, forget := range map[string]func(*agent.Token){
		"with its refresh token": func(tok *agent.Token) { tok.AccessToken = "" },
		"with its access token":  func(tok *agent.Token) { tok.RefreshToken = "" },
	} {
		t.Run(name, func(t *testing.T) {
			s := start(t)
			ctx := t.Context()
			server, tok, err := s.authorize(&agent.ScriptedUser{Username: "alice", Password: "pw", Approve: true}, notes.ScopeRead)
			if err != nil {
				t.Fatal(err)
			}
			session, err := s.agent.Connect(ctx, server, tok)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = session.Close() }()
			s.list(session)
			part := *tok
			forget(&part)
			if err := s.agent.Revoke(ctx, server, &part); err != nil {
				t.Fatal(err)
			}
			if _, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "list_notes", Arguments: map[string]any{}}); err == nil {
				t.Error("the token still works")
			}
			if _, err := s.agent.Refresh(ctx, server, tok); err == nil {
				t.Error("the refresh token still works")
			}
		})
	}
}

func TestAgentLearnsThatRevocationFailed(t *testing.T) {
	s := start(t)
	server, tok, err := s.authorize(&agent.ScriptedUser{Username: "alice", Password: "pw", Approve: true}, notes.ScopeRead)
	if err != nil {
		t.Fatal(err)
	}
	impostor := *s.agent
	impostor.Key = newKey(t, "assistant-1")
	if err := impostor.Revoke(t.Context(), server, tok); err == nil {
		t.Error("no error for a refused revocation")
	}
}

// Cutting the text in the middle of a character would make PostgreSQL refuse it.
func TestDigestOfLongTitlesIsSaved(t *testing.T) {
	s := start(t)
	// With this title the limit falls inside a character.
	if _, err := s.db.Exec(t.Context(), "INSERT INTO notes (owner, created_by, title, body) VALUES ('user-bob', 'test', $1, '')",
		"a"+strings.Repeat("日", 4000)); err != nil {
		t.Fatal(err)
	}
	session := s.connect("bob", nil, notes.ScopeRead, notes.ScopeWrite)
	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "write_digest", Arguments: map[string]any{}})
	if err != nil || res.IsError {
		t.Errorf("%v %+v", err, res)
	}
}
