package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// The API is faked, so this checks our loop and not how a model behaves.
func TestRefusalsGoBackToTheModel(t *testing.T) {
	ctx := t.Context()
	server := mcp.NewServer(&mcp.Implementation{Name: "fake", Version: "1"}, nil)
	mcp.AddTool(server, &mcp.Tool{Name: "create_note", Description: "Create a note."},
		func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, struct{}, error) {
			return nil, struct{}{}, errors.New("not covered by the grant")
		})
	a, b := mcp.NewInMemoryTransports()
	if _, err := server.Connect(ctx, a, nil); err != nil {
		t.Fatal(err)
	}
	session, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(ctx, b, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = session.Close() }()

	const head = `{"id":"msg_1","type":"message","role":"assistant","model":"claude-opus-5-6","usage":{"input_tokens":1,"output_tokens":1},`
	replies := []string{
		head + `"stop_reason":"tool_use","content":[{"type":"tool_use","id":"toolu_1","name":"create_note","input":{}}]}`,
		head + `"stop_reason":"end_turn","content":[{"type":"text","text":"I could not create it."}]}`,
	}
	var bodies []string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || len(bodies) >= len(replies) {
			t.Errorf("unexpected request %d: %v", len(bodies)+1, err)
			http.Error(w, "unexpected", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, replies[len(bodies)])
		bodies = append(bodies, string(body))
	}))
	defer api.Close()

	claude := anthropic.NewClient(option.WithBaseURL(api.URL), option.WithAPIKey("test"), option.WithMaxRetries(0))
	if err := converse(ctx, claude, session); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(bodies[0], `"fallbacks":"default"`) {
		t.Errorf("the request has no fallback for a declined answer: %s", bodies[0])
	}
	if len(bodies) != 2 || !strings.Contains(bodies[1], "not covered by the grant") || !strings.Contains(bodies[1], `"is_error":true`) {
		t.Errorf("requests = %q", bodies)
	}
}

func TestAnUnfinishedAnswerIsAnError(t *testing.T) {
	ctx := t.Context()
	a, b := mcp.NewInMemoryTransports()
	if _, err := mcp.NewServer(&mcp.Implementation{Name: "fake", Version: "1"}, nil).Connect(ctx, a, nil); err != nil {
		t.Fatal(err)
	}
	session, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(ctx, b, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = session.Close() }()
	for _, reason := range []string{"max_tokens", "refusal"} {
		api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":"msg_1","type":"message","role":"assistant","model":"claude-opus-5-6",
				"usage":{"input_tokens":1,"output_tokens":1},"stop_reason":"`+reason+`","content":[{"type":"text","text":"You have"}]}`)
		}))
		claude := anthropic.NewClient(option.WithBaseURL(api.URL), option.WithAPIKey("test"), option.WithMaxRetries(0))
		if err := converse(ctx, claude, session); err == nil || !strings.Contains(err.Error(), reason) {
			t.Errorf("%s: err = %v", reason, err)
		}
		api.Close()
	}
}
