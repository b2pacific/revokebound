package authserver

import (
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
