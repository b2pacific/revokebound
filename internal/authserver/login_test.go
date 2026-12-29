package authserver

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLogin(t *testing.T) {
	h := newHarness(t)
	form := func(user, password, next string) url.Values {
		return url.Values{"username": {user}, "password": {password}, "next": {next}}
	}
	tests := []struct {
		name    string
		form    url.Values
		headers []string
		status  int
	}{
		{"correct", form("alice", testPassword, "/authorize?a=b"), nil, http.StatusSeeOther},
		{"wrong password", form("alice", "nope", "/authorize?a=b"), nil, http.StatusUnauthorized},
		{"unknown user", form("mallory", testPassword, "/authorize?a=b"), nil, http.StatusUnauthorized},
		{"open redirect", form("alice", testPassword, "https://evil.example"), nil, http.StatusBadRequest},
		{"scheme-relative redirect", form("alice", testPassword, "//evil.example/authorize?"), nil, http.StatusBadRequest},
		{"posted from another site", form("alice", testPassword, "/authorize?a=b"), []string{"Sec-Fetch-Site", "cross-site"}, http.StatusForbidden},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp, _ := h.browser().post("/login", tt.form, tt.headers...)
			if resp.StatusCode != tt.status {
				t.Errorf("status = %d, want %d", resp.StatusCode, tt.status)
			}
			if got := len(resp.Cookies()) > 0; got != (tt.status == http.StatusSeeOther) {
				t.Errorf("session cookie set = %v", got)
			}
		})
	}
	if strings.Contains(h.logs.String(), testPassword) {
		t.Error("the password was logged")
	}
}

func TestSessionExpires(t *testing.T) {
	h := newHarness(t)
	b := h.browser()
	b.login("alice")
	req, _ := http.NewRequest(http.MethodGet, h.http.URL, nil)
	for _, c := range b.c.Jar.Cookies(req.URL) {
		req.AddCookie(c)
	}
	if ses, err := h.currentSession(req); err != nil || ses == nil || ses.userID != "user-alice" {
		t.Fatalf("session = %+v, err = %v", ses, err)
	}
	h.now = h.now.Add(sessionTTL + time.Second)
	if ses, err := h.currentSession(req); err != nil || ses != nil {
		t.Errorf("expired session = %+v, err = %v", ses, err)
	}
}

func (b *browser) loggedIn() bool {
	b.h.t.Helper()
	resp, _ := b.get(grantsPath)
	return resp.StatusCode == http.StatusOK
}

func TestLogout(t *testing.T) {
	h := newHarness(t)
	here, elsewhere := h.browser(), h.browser()
	here.login("alice")
	elsewhere.login("alice")
	here.openConsent(authParams())
	for _, path := range []string{grantsPath, activityPath, "/authorize?" + authParams().Encode()} {
		if _, body := here.get(path); !strings.Contains(body, `action="/logout"`) {
			t.Errorf("%s offers no way to log out", path)
		}
	}
	if resp, _ := here.post("/logout", nil); resp.Header.Get("Location") != "/login?next=%2Fgrants" {
		t.Errorf("status %d, location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if here.loggedIn() { // the browser still sends its cookie
		t.Error("the session survived")
	}
	if !elsewhere.loggedIn() {
		t.Error("another browser was logged out")
	}
	var pending int
	if err := h.pool.QueryRow(t.Context(), "SELECT count(*) FROM authorization_requests").Scan(&pending); err != nil || pending != 0 {
		t.Errorf("%d requests still wait for an answer, %v", pending, err)
	}
	if resp, _ := here.post("/logout", nil); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("a second time: status %d", resp.StatusCode)
	}
}

func TestRemovedUserLosesAccess(t *testing.T) {
	h := newHarness(t)
	restart := func(users []User) {
		t.Helper()
		cfg, old := *h.cfg, h.Server
		cfg.Users = users
		s, err := New(context.Background(), Options{Config: &cfg, DatabaseURL: old.pool.Config().ConnString(),
			KeyEncryptionKey: bytes.Repeat([]byte{7}, KeyEncryptionKeySize), Log: slog.New(slog.DiscardHandler), Now: old.now})
		if err != nil {
			t.Fatal(err)
		}
		h.Server = s
		old.Close()
	}
	login := func(user string) int {
		resp, _ := h.browser().post("/login", url.Values{"username": {user}, "password": {testPassword}, "next": {grantsPath}})
		return resp.StatusCode
	}
	alice, bob := h.browser(), h.browser()
	alice.login("alice")
	bob.login("bob")
	tok := h.requestToken(h.codeForm("assistant", h.approve("notes:read"))).AccessToken // approved by alice
	// Someone who logs in elsewhere is not in the configuration either.
	if _, err := h.pool.Exec(t.Context(), `WITH u AS (INSERT INTO users VALUES ('external-1', 'external-1', '', 'Eve') RETURNING id)
		INSERT INTO sessions SELECT 'x', id, $1 FROM u`, h.now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	both := h.cfg.Users

	restart(both[1:]) // without alice
	if s := login("alice"); s != http.StatusUnauthorized {
		t.Errorf("a removed user logs in: status %d", s)
	}
	if alice.loggedIn() {
		t.Error("a removed user is still logged in")
	}
	if got, _, _ := h.introspectAs(notes, tok); got.Active {
		t.Error("an agent still acts for a removed user")
	}
	if !bob.loggedIn() {
		t.Error("another user was logged out")
	}
	var external int
	if err := h.pool.QueryRow(t.Context(), "SELECT count(*) FROM sessions WHERE user_id = 'external-1'").Scan(&external); err != nil || external != 1 {
		t.Errorf("a user from the external provider was logged out (%d sessions, %v)", external, err)
	}

	restart(both)
	if s := login("alice"); s != http.StatusSeeOther {
		t.Errorf("a user who was added again cannot log in: status %d", s)
	}
	if got, _, _ := h.introspectAs(notes, tok); got.Active {
		t.Error("adding the user again brought back the agent's access")
	}
}

func TestPasswordGuessingIsLimited(t *testing.T) {
	h := newHarness(t)
	try := func(user, password string) int {
		resp, _ := h.browser().post("/login", url.Values{"username": {user}, "password": {password}, "next": {"/authorize?a=b"}})
		return resp.StatusCode
	}
	for _, user := range []string{"alice", "nobody"} { // the limit must not reveal who exists
		statuses := make([]int, maxLoginAttempts)
		var wg sync.WaitGroup
		for i := range statuses {
			wg.Go(func() { statuses[i] = try(user, "guess") })
		}
		wg.Wait()
		for _, s := range statuses {
			if s != http.StatusUnauthorized {
				t.Errorf("%s: status %d within the limit", user, s)
			}
		}
		if s := try(user, testPassword); s != http.StatusTooManyRequests {
			t.Errorf("%s: status %d over the limit, even with the right password", user, s)
		}
	}
	if s := try("bob", testPassword); s != http.StatusSeeOther {
		t.Errorf("bob was affected: status %d", s)
	}
	h.now = h.now.Add(loginWindow)
	if s := try("alice", testPassword); s != http.StatusSeeOther {
		t.Errorf("status %d after the window", s)
	}
}
