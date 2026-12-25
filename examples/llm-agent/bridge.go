package main

import (
	"context"
	"errors"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/b2pacific/revokebound/internal/agent"
)

// bridge offers the tools of the MCP server on another transport, for a client
// such as Claude Code that brings its own model. The token stays in this
// process. As in converse, the tools the grant does not cover are offered too.
func bridge(ctx context.Context, session *mcp.ClientSession, transport mcp.Transport) error {
	server := mcp.NewServer(&mcp.Implementation{Name: "revokebound-bridge", Version: "0.1.0"}, nil)
	for t, err := range session.Tools(ctx, nil) {
		if err != nil {
			return err
		}
		server.AddTool(t, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: req.Params.Name, Arguments: req.Params.Arguments})
			if err != nil {
				return refusal(err), nil // a tool error, so that the model sees it
			}
			return res, nil
		})
	}
	return server.Run(ctx, transport)
}

func refusal(err error) *mcp.CallToolResult {
	text := err.Error()
	if missing, ok := errors.AsType[*agent.MissingScopeError](err); ok {
		text = missing.Error() // without the transport's details around it
	}
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: text}}}
}
