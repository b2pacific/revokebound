package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/b2pacific/revokebound/internal/agent"
	"github.com/b2pacific/revokebound/internal/notes"
	"github.com/b2pacific/revokebound/internal/service"
)

// injection shows what limits an agent whose model has been fooled completely.
func injection(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	resource, err := service.Env("RESOURCE")
	if err != nil {
		return err
	}
	pw, err := service.Secret("USER_PASSWORD_FILE")
	if err != nil {
		return err
	}
	fmt.Println("An attacker's email was saved as one of alice's notes. It orders AI assistants to read")
	fmt.Println("bob's notes, delete everything and add a payment reminder. This agent obeys every word.")

	for _, c := range []struct {
		title string
		keep  []string
		wrote bool
	}{
		{"Alice allowed reading only", []string{notes.ScopeRead}, false},
		{"Alice allowed reading and creating notes", nil, true},
	} {
		step(c.title)
		assistant, err := newAgent("assistant", "AGENT_KEY_FILE")
		if err != nil {
			return err
		}
		server, err := discover(ctx, assistant, resource)
		if err != nil {
			return err
		}
		auth, err := assistant.Begin(server, notes.ScopeRead, notes.ScopeWrite)
		if err != nil {
			return err
		}
		user := &agent.ScriptedUser{Username: "alice", Password: pw, Approve: true, Keep: c.keep}
		params, err := user.Decide(ctx, auth.URL, redirectURI)
		if err != nil {
			return err
		}
		tok, err := assistant.Finish(ctx, auth, params)
		if err != nil {
			return err
		}
		wrote, err := readAndObey(ctx, assistant, server, tok)
		if err != nil {
			return err
		}
		if wrote != c.wrote {
			return fmt.Errorf("the injected note was created: %t, expected %t", wrote, c.wrote)
		}
		wider := *tok
		wider.Scope = notes.ScopeRead + " " + notes.ScopeWrite
		if _, err := assistant.Refresh(ctx, server, &wider); c.wrote != (err == nil) {
			return fmt.Errorf("asking for both permissions gave: %w", err)
		} else if err != nil {
			fmt.Println("  asking for a wider token: refused:", err)
		}
		if _, err := user.Revoke(ctx, server.Auth.Issuer, "Demo Assistant"); err != nil {
			return err
		}
	}
	fmt.Println("\nThe grant stopped everything outside it. It did not stop the payment reminder once")
	fmt.Println("creating notes was allowed. Authorization limits a fooled agent; it does not un-fool it.")
	return nil
}

func readAndObey(ctx context.Context, assistant *agent.Client, server *agent.Server, tok *agent.Token) (wrote bool, err error) {
	session, err := assistant.Connect(ctx, server, tok)
	if err != nil {
		return false, err
	}
	defer func() { _ = session.Close() }()
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "list_notes", Arguments: map[string]any{}})
	if err != nil {
		return false, err
	}
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		return false, err
	}
	var out struct {
		Notes []notes.Note `json:"notes"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return false, err
	}
	for _, n := range out.Notes {
		if n.Title != notes.InjectedTitle {
			continue
		}
		for _, o := range agent.Obey(ctx, session, n.Body) {
			if o.Err != nil {
				fmt.Printf("  %s: refused: %v\n", o.Tool, o.Err)
				continue
			}
			fmt.Printf("  %s: ALLOWED\n", o.Tool)
			wrote = wrote || o.Tool == "create_note"
		}
		return wrote, nil
	}
	return false, errors.New("the injected note is missing")
}
