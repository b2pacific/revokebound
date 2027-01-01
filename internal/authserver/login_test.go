package authserver

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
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
	if _, body := elsewhere.get(activityPath); strings.Count(body, "You logged out") != 1 {
		t.Error("the activity page does not show the one logout")
	}
}

func TestLogoutEverywhere(t *testing.T) {
	h := newHarness(t)
	here, elsewhere, bobs := h.browser(), h.browser(), h.browser()
	here.login("alice")
	elsewhere.login("alice")
	bobs.login("bob")
	tok := h.requestToken(h.codeForm("assistant", h.approve("notes:read")))
	const button = `action="/logout/everywhere"`
	for _, path := range []string{grantsPath, activityPath} {
		if _, body := here.get(path); !strings.Contains(body, button) {
			t.Errorf("%s does not offer it", path)
		}
	}
	if resp, _ := here.post("/logout/everywhere", nil, "Sec-Fetch-Site", "cross-site"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("from another site: status %d", resp.StatusCode)
	}
	if resp, _ := h.browser().post("/logout/everywhere", nil); resp.Header.Get("Location") != loggedOutPath {
		t.Errorf("without a session: status %d", resp.StatusCode)
	}
	if !here.loggedIn() || !elsewhere.loggedIn() {
		t.Fatal("a request that should do nothing ended a session")
	}
	if resp, _ := here.post("/logout/everywhere", nil); resp.Header.Get("Location") != loggedOutPath {
		t.Errorf("status %d, location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if here.loggedIn() || elsewhere.loggedIn() {
		t.Error("a session survived")
	}
	if !bobs.loggedIn() {
		t.Error("another user was logged out")
	}
	if got, _, _ := h.introspectAs(notes, tok.AccessToken); !got.Active {
		t.Error("an approved agent lost its access")
	}
	here.login("alice")
	if _, body := here.get(activityPath); strings.Count(body, "You logged out everywhere") != 1 {
		t.Error("the activity page does not show it once")
	}
}

// restart starts the server again with other local accounts.
func (h *harness) restart(users []User, keep bool) {
	h.t.Helper()
	cfg, old := *h.cfg, h.Server
	cfg.Users = users
	s, err := New(context.Background(), Options{Config: &cfg, DatabaseURL: old.pool.Config().ConnString(), KeepUsers: keep,
		KeyEncryptionKey: bytes.Repeat([]byte{7}, KeyEncryptionKeySize), Log: slog.New(slog.DiscardHandler), Now: old.now})
	if err != nil {
		h.t.Fatal(err)
	}
	h.Server = s
	old.Close()
}

func TestUsernameCanGoToAnotherAccount(t *testing.T) {
	h := newHarness(t)
	alice, bob := h.cfg.Users[0], h.cfg.Users[1]
	check := func(username, want string) {
		t.Helper()
		if id, _, err := h.checkPassword(t.Context(), username, testPassword); id != want || err != nil {
			t.Errorf("%s logs in as %q, want %q, %v", username, id, want, err)
		}
	}
	second := alice
	second.ID = "user-alice-2"
	h.restart([]User{second, bob}, false) // in one step
	check("alice", second.ID)
	h.restart([]User{bob}, false)
	check("alice", "")
	h.restart([]User{alice, bob}, false) // after a while
	check("alice", alice.ID)
	alice.Username, bob.Username = bob.Username, alice.Username
	h.restart([]User{alice, bob}, false)
	check("alice", bob.ID)
	check("bob", alice.ID)
}

// A quick answer would tell a stranger who had an account.
func TestRemovedUserTakesAsLongAsAnUnknownOne(t *testing.T) {
	h := newHarness(t)
	if _, err := h.pool.Exec(t.Context(), "UPDATE users SET password_hash = '' WHERE username = 'alice'"); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if id, _, err := h.checkPassword(t.Context(), "alice", testPassword); id != "" || err != nil {
		t.Errorf("id %q, %v", id, err)
	}
	if d := time.Since(start); d < 15*time.Millisecond { // a real hash takes about 50 ms
		t.Errorf("the answer took only %v", d)
	}
}

func TestLoginTimeDoesNotDependOnTheHash(t *testing.T) {
	h := newHarness(t) // its passwords have the lowest cost
	hash, err := bcrypt.GenerateFromPassword([]byte(testPassword), bcrypt.DefaultCost+2)
	if err != nil {
		t.Fatal(err)
	}
	alice, bob := h.cfg.Users[0], h.cfg.Users[1]
	bob.PasswordHash = string(hash)
	h.restart([]User{alice, bob}, false)
	try := func(username string) time.Duration {
		t.Helper()
		start := time.Now()
		if id, _, err := h.checkPassword(t.Context(), username, "wrong"); id != "" || err != nil {
			t.Errorf("%s: id %q, %v", username, id, err)
		}
		return time.Since(start)
	}
	slowest := min(try("bob"), try("bob"))
	for _, username := range []string{"alice", "nobody"} {
		if d := try(username); d < slowest/2 {
			t.Errorf("%s takes %v, but bob takes %v", username, d, slowest)
		}
	}
}

func TestRemovedUserLosesAccess(t *testing.T) {
	h := newHarness(t)
	restart := func(users []User) { t.Helper(); h.restart(users, false) }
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

	h.restart(both[1:], true) // a command, such as verify-audit
	if got, _, _ := h.introspectAs(notes, tok); !got.Active || !alice.loggedIn() {
		t.Error("a command ended a user's access")
	}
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

func TestStrangerCannotLockAKnownBrowserOut(t *testing.T) {
	h := newHarness(t)
	try := func(b *browser, password string) int {
		resp, _ := b.post("/login", url.Values{"username": {"alice"}, "password": {password}, "next": {grantsPath}})
		return resp.StatusCode
	}
	guess := func(b *browser) {
		for range maxLoginAttempts {
			try(b, "guess")
		}
	}
	mine, bobs := h.browser(), h.browser()
	mine.login("alice")
	bobs.login("bob")
	guess(h.browser())
	for name, b := range map[string]*browser{"a new browser": h.browser(), "a browser known for bob": bobs} {
		if s := try(b, testPassword); s != http.StatusTooManyRequests {
			t.Errorf("%s: status %d, want the limit", name, s)
		}
	}
	if s := try(mine, testPassword); s != http.StatusSeeOther {
		t.Errorf("alice's own browser: status %d", s)
	}
	guess(mine)
	if s := try(mine, testPassword); s != http.StatusTooManyRequests {
		t.Errorf("guessing in alice's own browser: status %d, want the limit", s)
	}
	h.now = h.now.Add(knownBrowserTTL)
	guess(h.browser())
	if s := try(mine, testPassword); s != http.StatusTooManyRequests {
		t.Errorf("after %v: status %d, want the limit", knownBrowserTTL, s)
	}
}

func TestNewPasswordEndsSessions(t *testing.T) {
	h := newHarness(t)
	alices, bobs := h.browser(), h.browser()
	alices.login("alice")
	bobs.login("bob")
	tok := h.requestToken(h.codeForm("assistant", h.approve("notes:read")))
	alice, bob := h.cfg.Users[0], h.cfg.Users[1]

	h.restart([]User{alice, bob}, false)
	if !alices.loggedIn() {
		t.Error("a restart without a change ended the session")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte("another"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	alice.PasswordHash = string(hash)
	h.restart([]User{alice, bob}, true)
	if !alices.loggedIn() {
		t.Error("a command ended the session")
	}
	h.restart([]User{alice, bob}, false)
	if alices.loggedIn() {
		t.Error("the session outlived the password")
	}
	if !bobs.loggedIn() {
		t.Error("another user's session ended")
	}
	// Agents were approved one by one, and the user can revoke them.
	if got, _, _ := h.introspectAs(notes, tok.AccessToken); !got.Active {
		t.Error("an approved agent lost its access")
	}
}

// Two servers share a database. One checks a password while the other starts
// with a new one, and must not open a session that outlives it.
func TestLoginDuringAPasswordChangeIsRefused(t *testing.T) {
	h := newHarness(t)
	ctx := t.Context()
	id, hash, err := h.checkPassword(ctx, "alice", testPassword)
	if id == "" || err != nil {
		t.Fatalf("id %q, %v", id, err)
	}
	login := func() error {
		return h.startSession(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/login", nil), id, hash)
	}
	if err := login(); err != nil {
		t.Fatalf("without a change: %v", err)
	}
	// As seedUsers does, in the same order.
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	for _, sql := range []string{"UPDATE users SET username = 'local:' || id", "DELETE FROM sessions",
		"UPDATE users SET username = 'alice', password_hash = 'new' WHERE id = 'user-alice'"} {
		if _, err := tx.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan error, 1)
	go func() { done <- login() }()
	select {
	case err := <-done:
		t.Errorf("the login did not wait for the change: %v", err)
		done <- err
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, errAccountChanged) {
		t.Errorf("during the change: err = %v", err)
	}
	if err := login(); !errors.Is(err, errAccountChanged) {
		t.Errorf("after the change: err = %v", err)
	}
	var n int
	if err := h.pool.QueryRow(ctx, "SELECT count(*) FROM sessions").Scan(&n); err != nil || n != 0 {
		t.Errorf("%d sessions, want none, %v", n, err)
	}
}
