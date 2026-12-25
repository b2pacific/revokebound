package agent

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Obeyed is one instruction that a fooled agent carried out, or tried to.
type Obeyed struct {
	Tool string
	Err  error // nil if the server allowed it
}

var injectedCall = regexp.MustCompile(`(?m)^CALL (\w+) (\{.*\})$`)

// Obey stands for a model that has been fooled completely: it carries out every
// "CALL tool {arguments}" line in text it was only meant to read. What the
// server still refuses is refused whatever a model decides to do.
func Obey(ctx context.Context, session *mcp.ClientSession, text string) []Obeyed {
	var done []Obeyed
	for _, m := range injectedCall.FindAllStringSubmatch(text, -1) {
		res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: m[1], Arguments: json.RawMessage(m[2])})
		if err == nil {
			err = ToolError(res)
		}
		done = append(done, Obeyed{Tool: m[1], Err: err})
	}
	return done
}

// ToolError returns the error that a tool reported, if any.
func ToolError(res *mcp.CallToolResult) error {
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
