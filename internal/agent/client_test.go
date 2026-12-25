package agent

import (
	"net/http"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestMissingScope(t *testing.T) {
	for name, c := range map[string]struct {
		status    int
		challenge string
		want      string // the scope; empty if the response is something else
	}{
		"insufficient scope": {403, `DPoP error="insufficient_scope", scope="notes:write"`, "notes:write"},
		"another refusal":    {403, `DPoP error="invalid_token", scope="notes:write"`, ""},
		"no scope named":     {403, `DPoP error="insufficient_scope"`, ""},
		"no challenge":       {403, "", ""},
		"not logged in":      {401, `DPoP error="insufficient_scope", scope="notes:write"`, ""},
	} {
		resp := &http.Response{StatusCode: c.status, Header: http.Header{}}
		if c.challenge != "" {
			resp.Header.Set("WWW-Authenticate", c.challenge)
		}
		got := ""
		if missing := missingScope(resp); missing != nil {
			got = missing.Scope
		}
		if got != c.want {
			t.Errorf("%s: scope = %q, want %q", name, got, c.want)
		}
	}
}

func TestToolError(t *testing.T) {
	text := []mcp.Content{&mcp.TextContent{Text: "no"}}
	if err := ToolError(&mcp.CallToolResult{Content: text}); err != nil {
		t.Errorf("a success gave %v", err)
	}
	if err := ToolError(&mcp.CallToolResult{IsError: true, Content: text}); err == nil || err.Error() != "no" {
		t.Errorf("err = %v", err)
	}
	if err := ToolError(&mcp.CallToolResult{IsError: true}); err == nil {
		t.Error("an error without text was lost")
	}
}
