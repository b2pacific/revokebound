package token

import "testing"

func chain(depth int) *Actor {
	var a *Actor
	for range depth {
		a = &Actor{Issuer: "https://as", Subject: "agent", Actor: a}
	}
	return a
}

func TestActorValidate(t *testing.T) {
	tests := []struct {
		name  string
		actor *Actor
		ok    bool
	}{
		{"missing", nil, false},
		{"single", chain(1), true},
		{"deepest allowed", chain(MaxDepth), true},
		{"too deep", chain(MaxDepth + 1), false},
		{"no issuer", &Actor{Subject: "agent"}, false},
		{"no subject", &Actor{Issuer: "https://as"}, false},
		{"bad nested actor", &Actor{Issuer: "https://as", Subject: "a", Actor: &Actor{Subject: "b"}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.actor.Validate(); (err == nil) != tt.ok {
				t.Errorf("Validate() = %v, want ok=%v", err, tt.ok)
			}
		})
	}
}

func TestHasScopeMatchesWholeScopes(t *testing.T) {
	c := &Claims{Scope: "notes:read notes:write-draft"}
	if !c.HasScope("notes:read") {
		t.Error("notes:read should be present")
	}
	if c.HasScope("notes:write") {
		t.Error("notes:write must not match notes:write-draft")
	}
}
