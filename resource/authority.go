package resource

import (
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/b2pacific/revokebound/token"
)

// Authority is what the authorization server confirmed at the start of a call.
type Authority struct {
	Claims *token.Claims
	// Lineage lists the grants the call depends on, from the user's grant down.
	// Revoking any of them ends the call's right to make changes.
	Lineage []string
	// Deadline is when the confirmation stops counting. A change must commit
	// before it. See revocation.CallLimit.
	Deadline time.Time
}

// AuthorityFrom returns the authority behind a tool call, or nil.
func AuthorityFrom(req *mcp.CallToolRequest) *Authority {
	if req == nil || req.Extra == nil || req.Extra.TokenInfo == nil {
		return nil
	}
	a, _ := req.Extra.TokenInfo.Extra[authorityKey].(*Authority)
	return a
}

// ClaimsFrom returns the verified claims behind a tool call, or nil. Tools must
// take the user from here and never from their arguments.
func ClaimsFrom(req *mcp.CallToolRequest) *token.Claims {
	if a := AuthorityFrom(req); a != nil {
		return a.Claims
	}
	return nil
}
