package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// ScriptedUser plays the human in tests and in the scripted demo: it logs in
// and answers the consent page as a browser would. Real agents never see the
// user's password.
type ScriptedUser struct {
	Username, Password string
	Approve            bool
	Keep               []string // permissions to leave ticked; nil keeps them all
}

var (
	requestField = regexp.MustCompile(`name="request" value="([^"]+)"`)
	grantField   = regexp.MustCompile(`name="grant" value="([^"]+)"`)
	statusText   = regexp.MustCompile(`(?s)<p role="status">(.*?)</p>`)
	scopeField   = regexp.MustCompile(`name="scope" value="([^"]+)"`)
)

// Decide opens the authorization URL and returns the callback parameters.
func (u *ScriptedUser) Decide(ctx context.Context, authURL, redirectURI string) (url.Values, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	browser := &http.Client{Jar: jar, CheckRedirect: func(r *http.Request, _ []*http.Request) error {
		if strings.HasPrefix(r.URL.String(), redirectURI+"?") {
			return http.ErrUseLastResponse // the agent's address: stop and read it
		}
		return nil
	}}
	p, err := load(ctx, browser, http.MethodGet, authURL, nil)
	if err != nil {
		return nil, err
	}
	if p.url.Path == "/login" {
		form := url.Values{"username": {u.Username}, "password": {u.Password}, "next": {p.url.Query().Get("next")}}
		if p, err = load(ctx, browser, http.MethodPost, p.sibling("/login"), form); err != nil {
			return nil, err
		}
	}
	if m := requestField.FindStringSubmatch(p.body); m != nil {
		form := url.Values{"request": {m[1]}, "decision": {"deny"}, "scope": u.Keep}
		if u.Approve {
			form.Set("decision", "approve")
		}
		if u.Keep == nil {
			for _, s := range scopeField.FindAllStringSubmatch(p.body, -1) {
				form.Add("scope", s[1])
			}
		}
		if p, err = load(ctx, browser, http.MethodPost, p.sibling("/consent"), form); err != nil {
			return nil, err
		}
	}
	query, ok := strings.CutPrefix(p.location, redirectURI+"?")
	if !ok {
		return nil, fmt.Errorf("the user did not get back to the agent (status %d)", p.status)
	}
	return url.ParseQuery(query)
}

// Revoke logs in and revokes the named agent on the user's own page. It returns
// what the page then says.
func (u *ScriptedUser) Revoke(ctx context.Context, issuer, agentName string) (string, error) {
	in, err := u.LogIn(ctx, issuer)
	if err != nil {
		return "", err
	}
	return in.Revoke(ctx, agentName)
}

// LoggedIn is the browser of a scripted user who has logged in.
type LoggedIn struct {
	browser *http.Client
	issuer  string
}

// LogIn logs in without doing anything else. Checking a password is slow on
// purpose, so do it first when the time of a revocation matters.
func (u *ScriptedUser) LogIn(ctx context.Context, issuer string) (*LoggedIn, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	browser := &http.Client{Jar: jar}
	p, err := load(ctx, browser, http.MethodPost, issuer+"/login",
		url.Values{"username": {u.Username}, "password": {u.Password}, "next": {"/grants"}})
	if err != nil {
		return nil, err
	}
	if p.status != http.StatusOK {
		return nil, fmt.Errorf("the login failed (status %d)", p.status)
	}
	return &LoggedIn{browser: browser, issuer: issuer}, nil
}

// Revoke revokes the named agent on the user's own page. It returns what the
// page then says.
func (l *LoggedIn) Revoke(ctx context.Context, agentName string) (string, error) {
	p, err := load(ctx, l.browser, http.MethodGet, l.issuer+"/grants", nil)
	if err != nil {
		return "", err
	}
	_, section, found := strings.Cut(p.body, "<h2>"+agentName+"</h2>")
	m := grantField.FindStringSubmatch(section)
	if !found || m == nil {
		return "", fmt.Errorf("%s has no active grant on the page (status %d)", agentName, p.status)
	}
	if p, err = load(ctx, l.browser, http.MethodPost, l.issuer+"/grants", url.Values{"grant": {m[1]}}); err != nil {
		return "", err
	}
	if m := statusText.FindStringSubmatch(p.body); m != nil {
		return strings.Join(strings.Fields(m[1]), " "), nil
	}
	return "", fmt.Errorf("the page shows no revocation (status %d)", p.status)
}

// page is what the scripted user sees after redirects.
type page struct {
	url      *url.URL
	status   int
	location string
	body     string
}

func (p *page) sibling(path string) string {
	return p.url.ResolveReference(&url.URL{Path: path}).String()
}

func load(ctx context.Context, c *http.Client, method, target string, form url.Values) (*page, error) {
	req, err := http.NewRequestWithContext(ctx, method, target, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	return &page{url: resp.Request.URL, status: resp.StatusCode, location: resp.Header.Get("Location"), body: string(body)}, nil
}

// AwaitCallback listens on the redirect URI for a real browser to come back.
// Call ready once the listener is up.
func AwaitCallback(ctx context.Context, listen, redirectURI string, ready func()) (url.Values, error) {
	target, err := url.Parse(redirectURI)
	if err != nil {
		return nil, err
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", listen)
	if err != nil {
		return nil, err
	}
	got := make(chan url.Values, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+target.Path, func(w http.ResponseWriter, r *http.Request) {
		select {
		case got <- r.URL.Query():
		default: // only the first answer counts
		}
		_, _ = io.WriteString(w, "Done. You can close this page and return to the agent.\n")
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		// Let the browser receive its page before the listener goes away.
		stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(stop)
	}()
	ready()
	select {
	case v := <-got:
		return v, nil
	case <-ctx.Done():
		return nil, errors.New("gave up waiting for the user")
	}
}
