package authserver

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// authRequest is a validated authorization request.
type authRequest struct {
	client        *Client
	resource      *Resource
	redirectURI   string
	scopes        []string
	state         string
	codeChallenge string
	dpopJKT       string // the key the agent will use, if it said so
}

// authorize validates an authorization request, makes sure the user is logged
// in, and shows the consent page.
func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || !storable(q) {
		s.errorPage(w, r, http.StatusBadRequest, "The request is malformed.")
		return
	}
	// Until the client and its redirect URI are known to be genuine, errors stay
	// on this page. Redirecting them would make this an open redirect.
	id := q.Get("client_id")
	if len(q["client_id"]) != 1 {
		s.errorPage(w, r, http.StatusBadRequest, "The request does not say which agent it is from.")
		return
	}
	ses, err := s.currentSession(r)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	// Looking up an unregistered agent contacts its site. Only users may cause that.
	if ses == nil && s.cfg.client(id) == nil && isDocumentURL(id) {
		s.toLogin(w, r)
		return
	}
	client, err := s.client(r.Context(), id)
	if err != nil {
		s.log.WarnContext(r.Context(), "client refused", "client", id, "error", err)
		s.errorPage(w, r, http.StatusBadRequest, "The agent that sent you here is not registered, or its details could not be checked.")
		return
	}
	redirectURI := q.Get("redirect_uri")
	if len(q["redirect_uri"]) != 1 || !client.mayRedirect(redirectURI) {
		s.errorPage(w, r, http.StatusBadRequest, "The agent asked to send you to an address it has not registered.")
		return
	}
	req, oerr := s.parseAuthRequest(q, client)
	if oerr != nil {
		s.redirectBack(w, r, redirectURI, url.Values{
			"error": {oerr.Code}, "error_description": {oerr.Description}, "state": {q.Get("state")}})
		return
	}
	if ses == nil {
		s.toLogin(w, r)
		return
	}
	requestID, hash := newSecret()
	if _, err := s.pool.Exec(r.Context(), `INSERT INTO authorization_requests
		(id_hash, session_hash, client_id, redirect_uri, resource, scopes, state, code_challenge, dpop_jkt, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		hash, ses.hash, client.ID, req.redirectURI, req.resource.ID, req.scopes, req.state, req.codeChallenge, req.dpopJKT,
		s.now().Add(requestTTL)); err != nil {
		s.serverError(w, r, err)
		return
	}
	target, err := url.Parse(redirectURI)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	view := consentView{RequestID: requestID, Username: ses.username, Client: client, Resource: req.resource,
		RedirectHost: target.Host, Durations: s.cfg.durationViews(),
		Unproven: client.Public && isLoopback(target.Hostname())}
	if err := s.pool.QueryRow(r.Context(), `SELECT count(*) FROM grants g
		WHERE cardinality(g.lineage) = 1 AND g.revoked_at IS NULL AND g.expires_at > $1 AND `+activeFor,
		s.now(), ses.userID, client.ID, req.resource.ID).Scan(&view.Earlier); err != nil {
		s.serverError(w, r, err)
		return
	}
	for _, name := range req.scopes {
		view.Scopes = append(view.Scopes, req.resource.scope(name))
	}
	for _, to := range s.reachable([]*Client{client}, req.resource.ID, req.scopes) {
		if !slices.Contains(view.Delegates, to.Name) {
			view.Delegates = append(view.Delegates, to.Name)
		}
	}
	w.Header().Set("Content-Security-Policy", contentSecurityPolicy(target.Scheme+"://"+target.Host))
	s.render(w, r, http.StatusOK, "consent", view)
}

func (s *Server) toLogin(w http.ResponseWriter, r *http.Request) {
	next := url.Values{"next": {"/authorize?" + r.URL.RawQuery}}
	http.Redirect(w, r, "/login?"+next.Encode(), http.StatusSeeOther)
}

func (s *Server) parseAuthRequest(q url.Values, client *Client) (*authRequest, *oauthError) {
	// OAuth forbids repeated parameters. Reading the first of several could
	// differ from what another party in the flow read.
	for name, values := range q {
		if len(values) > 1 {
			if name == "resource" {
				return nil, badRequest("invalid_target", "request exactly one resource")
			}
			return nil, badRequest("invalid_request", "repeated parameter")
		}
	}
	if q.Get("response_type") != "code" {
		return nil, badRequest("unsupported_response_type", "only the code response type is supported")
	}
	challenge := q.Get("code_challenge")
	if raw, err := base64.RawURLEncoding.DecodeString(challenge); err != nil || len(raw) != 32 || q.Get("code_challenge_method") != "S256" {
		return nil, badRequest("invalid_request", "PKCE with S256 is required")
	}
	jkt := q.Get("dpop_jkt")
	if raw, err := base64.RawURLEncoding.DecodeString(jkt); jkt != "" && (err != nil || len(raw) != 32) {
		return nil, badRequest("invalid_request", "dpop_jkt is malformed")
	}
	resource := s.cfg.resource(q.Get("resource"))
	if resource == nil || client.Allowed[resource.ID] == nil {
		return nil, badRequest("invalid_target", "unknown resource, or not available to this client")
	}
	scopes := strings.Fields(q.Get("scope"))
	slices.Sort(scopes)
	scopes = slices.Compact(scopes)
	if len(scopes) == 0 {
		return nil, badRequest("invalid_scope", "name the permissions the task needs")
	}
	// An unregistered agent asks for all that the MCP server lists, because it
	// cannot know what this server lets it have. It gets the part that it may.
	if client.Unregistered {
		if allowed := slices.DeleteFunc(slices.Clone(scopes), func(name string) bool {
			return resource.scope(name) != nil && !slices.Contains(client.Allowed[resource.ID], name)
		}); len(allowed) > 0 {
			scopes = allowed
		}
	}
	for _, name := range scopes {
		if resource.scope(name) == nil || !slices.Contains(client.Allowed[resource.ID], name) {
			return nil, badRequest("invalid_scope", "unknown permission, or not available to this client")
		}
	}
	return &authRequest{client: client, resource: resource, redirectURI: q.Get("redirect_uri"), scopes: scopes,
		state: q.Get("state"), codeChallenge: challenge, dpopJKT: jkt}, nil
}

// consent records the user's decision and returns them to the agent.
func (s *Server) consent(w http.ResponseWriter, r *http.Request) {
	ses, err := s.currentSession(r)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if ses == nil {
		s.errorPage(w, r, http.StatusUnauthorized, "You are no longer logged in. Start again from the agent.")
		return
	}
	d := decision{session: ses, requestID: r.PostForm.Get("request"),
		approve: r.PostForm.Get("decision") == "approve", scopes: r.PostForm["scope"],
		minutes: r.PostForm.Get("minutes"), replace: r.PostForm.Has("replace")}
	redirectURI, params, err := s.decide(r.Context(), d)
	if errors.Is(err, errBadDecision) {
		s.errorPage(w, r, http.StatusBadRequest, "This request has expired or was already answered. Start again from the agent.")
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.redirectBack(w, r, redirectURI, params)
}

type decision struct {
	session   *session
	requestID string
	approve   bool
	scopes    []string // what the user left ticked
	minutes   string   // how long the agent may act; empty means the usual time
	replace   bool     // end what this agent may already do at this resource
}

var errBadDecision = errors.New("no such pending request, or a choice that was not offered")

// decide answers a pending request exactly once. On approval it creates the
// grant and an authorization code.
func (s *Server) decide(ctx context.Context, d decision) (redirectURI string, params url.Values, err error) {
	duration, ok := s.cfg.chosenDuration(d.minutes)
	if !ok {
		return "", nil, errBadDecision
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var clientID, resource, state, challenge, jkt string
		var requested []string
		// Matching the session stops one user from approving another's request.
		// Deleting the row is what makes the decision final.
		err := tx.QueryRow(ctx, `DELETE FROM authorization_requests
			WHERE id_hash = $1 AND session_hash = $2 AND expires_at > $3
			RETURNING client_id, redirect_uri, resource, scopes, state, code_challenge, dpop_jkt`,
			hashSecret(d.requestID), d.session.hash, s.now()).
			Scan(&clientID, &redirectURI, &resource, &requested, &state, &challenge, &jkt)
		if errors.Is(err, pgx.ErrNoRows) {
			return errBadDecision
		}
		if err != nil {
			return err
		}
		granted := slices.DeleteFunc(slices.Clone(requested), func(sc string) bool { return !slices.Contains(d.scopes, sc) })
		if len(granted) != len(d.scopes) {
			return errBadDecision // the form was edited to add or repeat a permission
		}
		if !d.approve || len(granted) == 0 {
			params = url.Values{"error": {"access_denied"}, "state": {state}}
			return s.audit(ctx, tx, auditEvent{event: "consent.denied", userID: d.session.userID, clientID: clientID,
				detail: map[string]any{"resource": resource, "requested": requested}})
		}
		g := &grant{userID: d.session.userID, clientID: clientID, resource: resource, scopes: granted, expiresAt: s.now().Add(duration)}
		if err := lockGrantsOf(ctx, tx, g.userID); err != nil {
			return err
		}
		if d.replace {
			// The next regular run tells the MCP server. New calls stop right away.
			if _, err := s.revokeWhere(ctx, tx, "replaced by a new approval", activeFor, g.userID, clientID, resource); err != nil {
				return err
			}
		}
		if err := s.createGrant(ctx, tx, g, nil); err != nil {
			return err
		}
		code, hash := newSecret()
		if _, err := tx.Exec(ctx, `INSERT INTO authorization_codes
			(code_hash, grant_id, client_id, redirect_uri, code_challenge, dpop_jkt, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7)`,
			hash, g.id, clientID, redirectURI, challenge, jkt, s.now().Add(codeTTL)); err != nil {
			return err
		}
		params = url.Values{"code": {code}, "state": {state}}
		return s.audit(ctx, tx, auditEvent{event: "consent.approved", userID: d.session.userID, clientID: clientID,
			grantID: g.id, detail: map[string]any{"resource": resource, "requested": requested, "granted": granted,
				"minutes": int(duration / time.Minute)}})
	})
	return redirectURI, params, err
}

// redirectBack returns the user to an agent. The URI must already have been
// checked against the client's registration. Every response names this server,
// so that a client using several can detect a mix-up (RFC 9207).
func (s *Server) redirectBack(w http.ResponseWriter, r *http.Request, redirectURI string, params url.Values) {
	params.Set("iss", s.cfg.Issuer)
	if params.Get("state") == "" {
		params.Del("state")
	}
	// Registered URIs have no query, so appending one is safe.
	http.Redirect(w, r, redirectURI+"?"+params.Encode(), http.StatusSeeOther) //nolint:gosec // registered URIs only
}
