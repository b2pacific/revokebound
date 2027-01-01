package authserver

import (
	"testing"

	"github.com/go-jose/go-jose/v4"
	"golang.org/x/crypto/bcrypt"
)

func TestCheckURL(t *testing.T) {
	tests := map[string]bool{
		"https://as.example":            true,
		"http://localhost:9400":         true,
		"http://127.0.0.1:9402/cb":      true,
		"http://[::1]:9402/cb":          true,
		"http://as.example":             false,
		"http://localhost.evil.example": false,
		"javascript:alert(1)":           false,
		"https://as.example/#x":         false,
		"https://as.example/?a=b":       false,
		"https://user@as.example":       false,
		"/relative":                     false,
		"":                              false,
	}
	for in, ok := range tests {
		if err := checkURL(in); (err == nil) != ok {
			t.Errorf("checkURL(%q) = %v, want ok=%v", in, err, ok)
		}
	}
}

func TestConfigRejectsUnsafeClients(t *testing.T) {
	base := func() *Config {
		return &Config{Issuer: "https://as.example",
			Resources: []Resource{{ID: "https://notes.example/mcp", Scopes: []Scope{{Name: "notes:read", Description: "Read"}}}}}
	}
	if err := base().validate(); err != nil {
		t.Fatal(err)
	}
	c := base()
	c.Clients = []Client{{ID: "a", Name: "A"}}
	if c.validate() == nil {
		t.Error("a client without keys was accepted")
	}
	c = base()
	c.Clients = []Client{{ID: "a", Name: "A", Allowed: map[string][]string{"https://notes.example/mcp": {"notes:admin"}}}}
	if c.validate() == nil {
		t.Error("an unknown scope was accepted")
	}
}

func TestConfigRejectsAmbiguousOrUnusableEntries(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("x"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	alice := User{ID: "user-alice", Username: "alice", PasswordHash: string(hash)}
	key := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &newECKey(t).PublicKey}}}
	agent := Client{ID: "a", Name: "A", Keys: key}
	notes := Resource{ID: "https://notes.example/mcp"}
	change := func(f func(*User)) User { u := alice; f(&u); return u }
	tests := map[string]struct {
		c  Config
		ok bool
	}{
		"valid": {Config{Users: []User{alice, {ID: "user-bob", Username: "bob", PasswordHash: string(hash)}},
			Clients: []Client{agent}, Resources: []Resource{notes}}, true},
		// It would stop new logins but keep the sessions and agents.
		"user without a password hash": {Config{Users: []User{change(func(u *User) { u.PasswordHash = "" })}}, false},
		"user with a plain password":   {Config{Users: []User{change(func(u *User) { u.PasswordHash = "secret" })}}, false},
		"user without an ID":           {Config{Users: []User{change(func(u *User) { u.ID = "" })}}, false},
		"user without a username":      {Config{Users: []User{change(func(u *User) { u.Username = "" })}}, false},
		"two users with one ID":        {Config{Users: []User{alice, change(func(u *User) { u.Username = "bob" })}}, false},
		"two users with one username":  {Config{Users: []User{alice, change(func(u *User) { u.ID = "user-bob" })}}, false},
		"two clients with one ID":      {Config{Clients: []Client{agent, agent}}, false},
		"two resources with one ID":    {Config{Resources: []Resource{notes, notes}}, false},
	}
	for name, tt := range tests {
		tt.c.Issuer = "https://as.example"
		if err := tt.c.validate(); (err == nil) != tt.ok {
			t.Errorf("%s: err = %v, want ok=%v", name, err, tt.ok)
		}
	}
}
