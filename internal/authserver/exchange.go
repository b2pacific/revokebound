package authserver

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/b2pacific/revokebound/token"
)

const (
	exchangeGrantType = "urn:ietf:params:oauth:grant-type:token-exchange"

	// delegateParam is our own extension to RFC 8693, which has no way for a
	// client to say who may act next.
	delegateParam = "delegate_to"
)

func actorUnauthorized(description string) error {
	return badRequest("actor_unauthorized", description)
}

// exchange implements delegation with OAuth token exchange (RFC 8693), under
// the rules of draft-ietf-oauth-actor-profile-00. It takes two steps:
//
//  1. An agent exchanges its access token for a hand-off token with fewer
//     permissions, whose may_act claim names the sub-agent.
//  2. The sub-agent exchanges the hand-off token for its own access token,
//     using its own identity and key. This creates a child grant.
//
// So an agent can only pass on authority to a party it named, and the
// sub-agent never needs the agent's key.
func (s *Server) exchange(ctx context.Context, client *Client, form url.Values, jkt string) (*tokenResponse, error) {
	switch {
	case form.Get("subject_token_type") != token.TypeURI:
		return nil, badRequest("invalid_request", "subject_token_type must be an access token")
	case form.Has("actor_token"):
		return nil, badRequest("invalid_request", "actor_token is not supported; the authenticated client is the actor")
	case form.Has("requested_token_type") && form.Get("requested_token_type") != token.TypeURI:
		return nil, badRequest("invalid_request", "only access tokens can be requested")
	case form.Has("audience") || s.cfg.resource(form.Get("resource")) == nil:
		return nil, badRequest("invalid_target", "name one known resource, and no audience")
	}
	subject, err := token.Verify(ctx, form.Get("subject_token"), s.keys.verificationKey,
		token.Expected{Issuer: s.cfg.Issuer, Audience: form.Get("resource"), Now: s.now()})
	if errors.Is(err, token.ErrInvalid) {
		return nil, badRequest("invalid_request", "subject_token: "+err.Error())
	}
	if err != nil {
		return nil, err
	}

	var resp *tokenResponse
	var refusal error
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var parent grant
		var redeemed bool
		err := tx.QueryRow(ctx, `SELECT t.redeemed_at IS NOT NULL, `+grantColumns+`
			FROM access_tokens t JOIN grants g ON g.id = t.grant_id WHERE t.jti = $1 FOR UPDATE OF t`, subject.ID).
			Scan(append([]any{&redeemed}, parent.fields()...)...)
		if errors.Is(err, pgx.ErrNoRows) {
			refusal = badRequest("invalid_request", "unknown subject_token")
			return nil
		}
		if err != nil {
			return err
		}
		alive, err := s.lockAlive(ctx, tx, &parent)
		if err != nil {
			return err
		}
		x := &exchangeRequest{client: client, subject: subject, parent: &parent, jkt: jkt, scopes: subject.Scopes()}
		if form.Has("scope") {
			x.scopes = strings.Fields(form.Get("scope"))
		}
		if !alive || redeemed {
			refusal = badRequest("invalid_request", "subject_token is revoked or already redeemed")
		} else if refusal = s.checkTarget(form, &parent, jkt); refusal == nil {
			if form.Has(delegateParam) {
				resp, refusal, err = s.offer(ctx, tx, x, form.Get(delegateParam))
			} else {
				resp, refusal, err = s.accept(ctx, tx, x)
			}
		}
		if err != nil {
			return err
		}
		if refusal != nil {
			return s.audit(ctx, tx, auditEvent{event: "delegation.refused", userID: parent.userID, clientID: client.ID,
				grantID: parent.id, detail: map[string]any{"error": refusal.Error()}})
		}
		resp.IssuedTokenType = token.TypeURI
		return nil
	})
	if err != nil {
		return nil, err
	}
	return resp, refusal
}

type exchangeRequest struct {
	client  *Client
	subject *token.Claims
	parent  *grant // the grant behind the subject token
	jkt     string
	scopes  []string
}

// offer is step 1. The agent keeps acting as itself, so it must prove that it
// holds the key its token is bound to.
func (s *Server) offer(ctx context.Context, tx pgx.Tx, x *exchangeRequest, delegate string) (_ *tokenResponse, refusal, _ error) {
	if x.client.ID != x.parent.clientID {
		return nil, actorUnauthorized("only the token's current actor can delegate"), nil
	}
	if c := x.subject.Confirmation; c != nil && c.JKT != x.jkt {
		return nil, badRequest("invalid_dpop_proof", "the proof must use the key subject_token is bound to"), nil
	}
	if refusal := s.checkDelegation(x, s.cfg.client(delegate)); refusal != nil {
		return nil, refusal, nil
	}
	g := *x.parent
	g.scopes = x.scopes
	resp, err := s.mint(ctx, tx, &g, x.jkt, delegate)
	return resp, nil, err
}

// accept is step 2. The may_act claim must name the client that authenticated.
func (s *Server) accept(ctx context.Context, tx pgx.Tx, x *exchangeRequest) (_ *tokenResponse, refusal, _ error) {
	if m := x.subject.MayAct; m == nil || m.Issuer != s.cfg.Issuer || m.Subject != x.client.ID {
		return nil, actorUnauthorized("subject_token was not handed to this client"), nil
	}
	if refusal := s.checkDelegation(x, x.client); refusal != nil {
		return nil, refusal, nil
	}
	if _, err := tx.Exec(ctx, "UPDATE access_tokens SET redeemed_at = $2 WHERE jti = $1", x.subject.ID, s.now()); err != nil {
		return nil, nil, err
	}
	child := &grant{userID: x.parent.userID, clientID: x.client.ID, resource: x.parent.resource,
		scopes: x.scopes, expiresAt: x.parent.expiresAt}
	if err := s.createGrant(ctx, tx, child, x.parent); err != nil {
		return nil, nil, err
	}
	if err := s.audit(ctx, tx, auditEvent{event: "delegation.accepted", userID: child.userID, clientID: child.clientID,
		grantID: child.id, detail: map[string]any{"parent": x.parent.id, "scope": strings.Join(child.scopes, " "),
			"actor": s.actor(child).String()}}); err != nil {
		return nil, nil, err
	}
	resp, err := s.mint(ctx, tx, child, x.jkt, "")
	if err != nil {
		return nil, nil, err
	}
	resp.RefreshToken, err = newRefreshToken(ctx, tx, x.client, child.id, x.jkt)
	return resp, nil, err
}

// reachable lists the agents that could end up with some of these permissions:
// those the last agent in the chain may delegate to, those they may delegate to,
// and so on. The consent page shows them, so follow the rules of checkDelegation.
func (s *Server) reachable(chain []*Client, resource string, scopes []string) []*Client {
	if len(chain) >= token.MaxDepth {
		return nil
	}
	var out []*Client
	for _, id := range chain[len(chain)-1].DelegatesTo {
		to := s.cfg.client(id)
		passed := slices.DeleteFunc(slices.Clone(scopes), func(sc string) bool { return !slices.Contains(to.Allowed[resource], sc) })
		if len(passed) == 0 || slices.Contains(chain, to) {
			continue
		}
		out = append(out, to)
		out = append(out, s.reachable(append(slices.Clip(chain), to), resource, passed)...)
	}
	return out
}

// checkDelegation applies the rules both steps share. They run twice because
// the sub-agent may ask for less than it was offered, never for more.
func (s *Server) checkDelegation(x *exchangeRequest, to *Client) error {
	from := s.cfg.client(x.parent.clientID)
	switch {
	case to == nil || from == nil || !slices.Contains(from.DelegatesTo, to.ID):
		return actorUnauthorized("this agent may not delegate to that one")
	case slices.Contains(x.parent.actors, to.ID):
		return actorUnauthorized("that agent is already part of the chain")
	case len(x.parent.actors) >= token.MaxDepth:
		return badRequest("invalid_request", "the delegation chain is too long")
	case len(x.scopes) == 0:
		return badRequest("invalid_scope", "name the permissions the sub-task needs")
	}
	for _, sc := range x.scopes {
		if !x.subject.HasScope(sc) || !slices.Contains(to.Allowed[x.parent.resource], sc) {
			return badRequest("invalid_scope", "more than the delegating agent holds, or than the sub-agent may have")
		}
	}
	return nil
}
