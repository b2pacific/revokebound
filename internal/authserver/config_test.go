package authserver

import "testing"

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
