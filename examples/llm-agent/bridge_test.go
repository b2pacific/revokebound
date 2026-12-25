package main

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/b2pacific/revokebound/internal/agent"
)

func TestBridgePassesCallsAndRefusalsOn(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	remote := mcp.NewServer(&mcp.Implementation{Name: "fake", Version: "1"}, nil)
	type note struct {
		Title string `json:"title"`
	}
	mcp.AddTool(remote, &mcp.Tool{Name: "create_note"},
		func(_ context.Context, _ *mcp.CallToolRequest, in note) (*mcp.CallToolResult, note, error) {
			return nil, in, nil
		})
	near, far := mcp.NewInMemoryTransports()
	if _, err := remote.Connect(ctx, near, nil); err != nil {
		t.Fatal(err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	refuse := false
	client.AddSendingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if refuse && method == "tools/call" {
				return nil, fmt.Errorf("sending: %w", &agent.MissingScopeError{Scope: "notes:write"})
			}
			return next(ctx, method, req)
		}
	})
	session, err := client.Connect(ctx, far, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = session.Close() }()

	serverSide, modelSide := mcp.NewInMemoryTransports()
	done := make(chan error, 1)
	go func() { done <- bridge(ctx, session, serverSide) }()
	model, err := mcp.NewClient(&mcp.Implementation{Name: "model", Version: "1"}, nil).Connect(ctx, modelSide, nil)
	if err != nil {
		t.Fatal(err)
	}
	call := func() *mcp.CallToolResult {
		t.Helper()
		res, err := model.CallTool(ctx, &mcp.CallToolParams{Name: "create_note", Arguments: note{"Dentist"}})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	got, err := json.Marshal(call().StructuredContent)
	if err != nil || string(got) != `{"title":"Dentist"}` {
		t.Errorf("result = %s, err = %v", got, err)
	}
	refuse = true
	want := (&agent.MissingScopeError{Scope: "notes:write"}).Error()
	if err := agent.ToolError(call()); err == nil || err.Error() != want {
		t.Errorf("refusal = %v, want %q", err, want)
	}

	// The process has to end when the client leaves.
	if err := model.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Errorf("bridge ended with %v", err)
	}
}
