// Command demo plays the core scenario against running servers.
//
//	demo           scripted agent and scripted user
//	demo browser   scripted agent; you are the user, in your browser
//	demo password  print the demo user's password
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/b2pacific/revokebound/internal/agent"
	"github.com/b2pacific/revokebound/internal/notes"
	"github.com/b2pacific/revokebound/internal/service"
	"github.com/b2pacific/revokebound/token"
)

const redirectURI = "http://localhost:9402/callback"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	err := run(ctx, os.Args[1:])
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "demo:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	switch mode := strings.Join(args, " "); mode {
	case "password":
		pw, err := service.Secret("USER_PASSWORD_FILE")
		if err != nil {
			return err
		}
		fmt.Println(pw)
		return nil
	case "", "browser":
		return scenario(ctx, mode == "browser")
	default:
		return fmt.Errorf("unknown mode %q", mode)
	}
}

func scenario(ctx context.Context, browser bool) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	resource, err := service.Env("RESOURCE")
	if err != nil {
		return err
	}
	client, err := newAgent()
	if err != nil {
		return err
	}

	step("The agent calls the notes server without a token and is told where to get one")
	server, err := discover(ctx, client, resource)
	if err != nil {
		return err
	}
	fmt.Println("  authorization server:", server.Auth.Issuer)

	step("The agent asks for permission to read notes, and nothing else")
	auth, err := client.Begin(server, notes.ScopeRead)
	if err != nil {
		return err
	}
	params, err := ask(ctx, auth.URL, browser)
	if err != nil {
		return err
	}
	tok, err := client.Finish(ctx, auth, params)
	if errors.Is(err, agent.ErrDenied) {
		fmt.Println("  You refused, so the agent has no token and can do nothing.")
		return nil
	}
	if err != nil {
		return err
	}
	if err := show(tok.AccessToken); err != nil {
		return err
	}

	session, err := client.Connect(ctx, server, tok)
	if err != nil {
		return err
	}
	defer func() { _ = session.Close() }()

	step("The agent reads the user's notes: allowed")
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "list_notes", Arguments: map[string]any{}})
	if err != nil {
		return err
	}
	out, err := json.Marshal(res.StructuredContent)
	if err != nil {
		return err
	}
	fmt.Println(" ", string(out))

	step("The agent tries to create a note: refused, because nobody approved that")
	_, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "create_note",
		Arguments: map[string]any{"title": "Unapproved", "body": "This must not be saved."}})
	if err == nil {
		return errors.New("the server allowed a call outside the grant")
	}
	fmt.Println("  server said:", err)

	step("A thief copies the access token and tries it: refused, because it lacks the agent's DPoP key")
	return replay(ctx, resource, tok.AccessToken)
}

// replay presents the token the way a thief would have to: without the key.
func replay(ctx context.Context, resource, raw string) error {
	for _, scheme := range []string{"Bearer", "DPoP"} {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, resource, strings.NewReader("{}"))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", scheme+" "+raw)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return err
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<10))
		_ = resp.Body.Close()
		if err != nil {
			return err
		}
		if resp.StatusCode != http.StatusUnauthorized {
			return fmt.Errorf("a stolen token gave status %d", resp.StatusCode)
		}
		fmt.Printf("  as %s: %d %s", scheme, resp.StatusCode, body)
	}
	return nil
}

func newAgent() (*agent.Client, error) {
	key, err := service.Key("AGENT_KEY_FILE")
	if err != nil {
		return nil, err
	}
	proofKey, err := agent.NewProofKey()
	if err != nil {
		return nil, err
	}
	return &agent.Client{ID: "assistant", Key: key, ProofKey: proofKey, RedirectURI: redirectURI, HTTP: &http.Client{Timeout: 10 * time.Second}}, nil
}

// discover retries for a while, because the servers may still be starting.
func discover(ctx context.Context, c *agent.Client, resource string) (*agent.Server, error) {
	deadline := time.Now().Add(30 * time.Second)
	for {
		server, err := c.Discover(ctx, resource)
		if err == nil || time.Now().After(deadline) || ctx.Err() != nil {
			return server, err
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func ask(ctx context.Context, authURL string, browser bool) (url.Values, error) {
	if browser {
		return agent.AwaitCallback(ctx, ":9402", redirectURI, func() {
			fmt.Printf("  Open this address and log in as alice:\n\n  %s\n\n", authURL)
		})
	}
	pw, err := service.Secret("USER_PASSWORD_FILE")
	if err != nil {
		return nil, err
	}
	fmt.Println("  the scripted user logs in as alice and approves")
	return (&agent.ScriptedUser{Username: "alice", Password: pw, Approve: true}).Decide(ctx, authURL, redirectURI)
}

// show prints a token's claims, never the token. Agents should treat tokens as
// opaque; this is only for people watching the demo.
func show(raw string) error {
	parsed, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return err
	}
	var c token.Claims
	if err := parsed.UnsafeClaimsWithoutVerification(&c); err != nil {
		return err
	}
	fmt.Printf("  token: user=%s agent=%s audience=%s scope=%q expires in %ds\n",
		c.Subject, c.Actor, c.Audience, c.Scope, c.Expiry-c.IssuedAt)
	return nil
}

var steps int

func step(text string) {
	steps++
	fmt.Printf("\n%d. %s\n", steps, text)
}
