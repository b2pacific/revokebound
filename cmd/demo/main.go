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
	assistant, err := newAgent("assistant", "AGENT_KEY_FILE")
	if err != nil {
		return err
	}
	researcher, err := newAgent("researcher", "RESEARCHER_KEY_FILE")
	if err != nil {
		return err
	}

	step("The assistant calls the notes server without a token and is told where to get one")
	server, err := discover(ctx, assistant, resource)
	if err != nil {
		return err
	}
	fmt.Println("  authorization server:", server.Auth.Issuer)

	step("The assistant asks for permission to read and create notes")
	auth, err := assistant.Begin(server, notes.ScopeRead, notes.ScopeWrite)
	if err != nil {
		return err
	}
	params, err := ask(ctx, auth.URL, browser)
	if err != nil {
		return err
	}
	tok, err := assistant.Finish(ctx, auth, params)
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
	if tok.Scope != notes.ScopeRead+" "+notes.ScopeWrite {
		fmt.Println("  You removed a permission. The rest of the demo needs both, so it stops here.")
		return nil
	}

	step("The assistant hands reading, and only reading, to a research helper")
	handOff, err := assistant.Delegate(ctx, server, tok, "researcher", notes.ScopeRead)
	if err != nil {
		return err
	}
	subTok, err := researcher.Accept(ctx, server, handOff)
	if err != nil {
		return err
	}
	if err := show(subTok.AccessToken); err != nil {
		return err
	}
	main, err := assistant.Connect(ctx, server, tok)
	if err != nil {
		return err
	}
	defer func() { _ = main.Close() }()
	sub, err := researcher.Connect(ctx, server, subTok)
	if err != nil {
		return err
	}
	defer func() { _ = sub.Close() }()

	step("The helper reads the user's notes: allowed")
	if err := list(ctx, sub); err != nil {
		return err
	}

	step("The helper tries to create a note: refused, because it was only given reading")
	err = create(ctx, sub, "Unapproved")
	if err == nil {
		return errors.New("the server allowed a call outside the delegation")
	}
	fmt.Println("  server said:", err)

	step("The assistant creates a note: allowed")
	if err := create(ctx, main, "Summary"); err != nil {
		return err
	}
	fmt.Println("  created")

	step("A thief copies the assistant's token: refused, because it lacks the DPoP key")
	if err := replay(ctx, resource, tok.AccessToken); err != nil {
		return err
	}

	step("The assistant starts a digest, which takes three seconds. The user revokes it halfway")
	digest := make(chan error, 1)
	go func() {
		res, err := main.CallTool(ctx, &mcp.CallToolParams{Name: "write_digest", Arguments: map[string]any{}})
		if err == nil {
			err = toolError(res)
		}
		digest <- err
	}()
	time.Sleep(time.Second)
	status, err := revoke(ctx, server.Auth.Issuer, browser)
	if err != nil {
		return err
	}
	fmt.Println("  the user's page says:", status)
	err = <-digest
	if err == nil {
		return errors.New("the digest was saved after the revocation")
	}
	fmt.Println("  the digest tool said:", err)

	step("Both agents try again: refused, although the user revoked only the assistant")
	for name, session := range map[string]*mcp.ClientSession{"assistant": main, "helper": sub} {
		if err := list(ctx, session); err == nil {
			return fmt.Errorf("the %s still has access", name)
		} else {
			fmt.Printf("  %s: %v\n", name, err)
		}
	}
	fmt.Printf("\nWhat was done in the user's name: %s/activity\n", server.Auth.Issuer)
	return nil
}

func revoke(ctx context.Context, issuer string, browser bool) (string, error) {
	pw, err := service.Secret("USER_PASSWORD_FILE")
	if err != nil {
		return "", err
	}
	if browser {
		fmt.Printf("  (scripted here, because of the timing; you can do the same at %s/grants)\n", issuer)
	}
	return (&agent.ScriptedUser{Username: "alice", Password: pw}).Revoke(ctx, issuer, "Demo Assistant")
}

func list(ctx context.Context, session *mcp.ClientSession) error {
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "list_notes", Arguments: map[string]any{}})
	if err != nil {
		return err
	}
	if err := toolError(res); err != nil {
		return err
	}
	out, err := json.Marshal(res.StructuredContent)
	if err != nil {
		return err
	}
	fmt.Println(" ", string(out))
	return nil
}

func create(ctx context.Context, session *mcp.ClientSession, title string) error {
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "create_note",
		Arguments: map[string]any{"title": title, "body": "Written by an agent."}})
	if err != nil {
		return err
	}
	return toolError(res)
}

func toolError(res *mcp.CallToolResult) error {
	if !res.IsError {
		return nil
	}
	for _, c := range res.Content {
		if text, ok := c.(*mcp.TextContent); ok {
			return errors.New(text.Text)
		}
	}
	return errors.New("the tool failed")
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

func newAgent(id, keyFile string) (*agent.Client, error) {
	key, err := service.Key(keyFile)
	if err != nil {
		return nil, err
	}
	proofKey, err := agent.NewProofKey()
	if err != nil {
		return nil, err
	}
	return &agent.Client{ID: id, Key: key, ProofKey: proofKey, RedirectURI: redirectURI, HTTP: &http.Client{Timeout: 10 * time.Second}}, nil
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
