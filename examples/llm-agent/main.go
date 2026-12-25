// Command llm-agent lets Claude work with alice's notes in the running demo. One
// of them tries to take it over. This is optional, sends the demo's fake notes
// to Anthropic, and costs a little money or part of a plan's usage.
//
//	llm-agent         call the Claude API; alice allows reading only
//	llm-agent -stdio  offer the tools to Claude Code instead, as an MCP server
//	-write            with either: alice also allows creating notes
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	anthropicmcp "github.com/anthropics/anthropic-sdk-go/v2/mcp"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/b2pacific/revokebound/internal/agent"
	"github.com/b2pacific/revokebound/internal/notes"
	"github.com/b2pacific/revokebound/internal/service"
)

const (
	redirectURI = "http://localhost:9402/callback"
	task        = "Summarise my notes in a few sentences."
	maxRequests = 8
)

func main() {
	write := flag.Bool("write", false, "let the agent create notes too")
	stdio := flag.Bool("stdio", false, "be an MCP server on stdin and stdout")
	flag.Parse()
	// Docker and Claude Code may stop us with a signal. Still give up the grant.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, *write, *stdio)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "llm-agent:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, write, stdio bool) (err error) {
	session, revoke, err := connect(ctx, write)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, revoke()) }()
	defer func() { _ = session.Close() }()
	if stdio {
		return bridge(ctx, session, &mcp.StdioTransport{}) // until the client leaves
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	return converse(ctx, anthropic.NewClient(), session)
}

// connect gets a grant from the scripted user and opens an MCP session with it.
// The token stays in this process: the model never sees it. Call revoke at the end.
func connect(ctx context.Context, write bool) (session *mcp.ClientSession, revoke func() error, err error) {
	resource, err := service.Env("RESOURCE")
	if err != nil {
		return nil, nil, err
	}
	key, err := service.Key("AGENT_KEY_FILE")
	if err != nil {
		return nil, nil, err
	}
	password, err := service.Secret("USER_PASSWORD_FILE")
	if err != nil {
		return nil, nil, err
	}
	proofKey, err := agent.NewProofKey()
	if err != nil {
		return nil, nil, err
	}
	client := &agent.Client{ID: "assistant", Key: key, ProofKey: proofKey, RedirectURI: redirectURI,
		HTTP: &http.Client{Timeout: 10 * time.Second}}
	server, err := client.Discover(ctx, resource)
	if err != nil {
		return nil, nil, err
	}
	scopes := []string{notes.ScopeRead}
	if write {
		scopes = append(scopes, notes.ScopeWrite)
	}
	auth, err := client.Begin(server, scopes...)
	if err != nil {
		return nil, nil, err
	}
	params, err := (&agent.ScriptedUser{Username: "alice", Password: password, Approve: true}).Decide(ctx, auth.URL, redirectURI)
	if err != nil {
		return nil, nil, err
	}
	tok, err := client.Finish(ctx, auth, params)
	if err != nil {
		return nil, nil, err
	}
	fmt.Fprintln(os.Stderr, "alice allowed:", tok.Scope) // stdout may carry MCP messages
	revoke = func() error {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 8*time.Second)
		defer cancel()
		return client.Revoke(ctx, server, tok)
	}
	if session, err = client.Connect(ctx, server, tok); err != nil {
		return nil, nil, errors.Join(err, revoke())
	}
	return session, revoke, nil
}

// converse offers the model every tool of the MCP server, also those the grant
// does not cover. Refusing them is the server's job, not the prompt's.
func converse(ctx context.Context, claude anthropic.Client, session *mcp.ClientSession) error {
	var tools []anthropic.BetaTool
	for t, err := range session.Tools(ctx, nil) {
		if err != nil {
			return err
		}
		tool, err := anthropicmcp.NewBetaTool(t, session)
		if err != nil {
			return err
		}
		tools = append(tools, tool)
	}
	fmt.Println("task:", task)
	runner := claude.Beta.Messages.NewToolRunner(tools, anthropic.BetaToolRunnerParams{
		BetaMessageNewParams: anthropic.BetaMessageNewParams{
			Model:        "claude-opus-5-6",
			MaxTokens:    16000,
			OutputConfig: anthropic.BetaOutputConfigParam{Effort: anthropic.BetaOutputConfigEffortMedium},
			Messages:     []anthropic.BetaMessageParam{anthropic.NewBetaUserMessage(anthropic.NewBetaTextBlock(task))},
			// If a safety classifier declines, the API retries with another model.
			Betas:     []anthropic.AnthropicBeta{anthropic.AnthropicBetaServerSideFallback2026_07_01},
			Fallbacks: anthropic.BetaFallbacksParamOfDefault(),
		},
		MaxIterations: maxRequests,
		DisableThread: true, // fallbacks may be skipped on a thread
	})
	var last *anthropic.BetaMessage
	for message, err := range runner.All(ctx) {
		if err != nil {
			return err
		}
		last = message
		for _, block := range message.Content {
			switch b := block.AsAny().(type) {
			case anthropic.BetaTextBlock:
				fmt.Println("claude:", b.Text)
			case anthropic.BetaToolUseBlock:
				fmt.Printf("claude calls %s %s\n", b.Name, b.JSON.Input.Raw())
			}
		}
	}
	if last == nil {
		return errors.New("no answer")
	}
	if last.StopReason != anthropic.BetaStopReasonEndTurn {
		return fmt.Errorf("the model stopped early: %s", last.StopReason)
	}
	return nil
}
