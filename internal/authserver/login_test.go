package authserver

import (
	"net/http"
	"net/url"
	"strings"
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
