package authserver

import (
	"bytes"
	"embed"
	"html/template"
	"io/fs"
	"net/http"
	"time"
)

//go:embed pages/*.html pages/style.css
var pageFiles embed.FS

var pages = template.Must(template.ParseFS(pageFiles, "pages/*.html"))

func pagesDir() fs.FS {
	sub, err := fs.Sub(pageFiles, "pages")
	if err != nil {
		panic(err) // the directory is embedded, so this cannot happen
	}
	return sub
}

type loginView struct {
	Next     string
	Failed   bool
	Local    bool   // there are local accounts
	External string // name of the external provider, if any
}

type consentView struct {
	RequestID    string
	Username     string
	Client       *Client
	Unproven     bool // any program on the user's computer could be asking
	RedirectHost string
	Resource     *Resource
	Scopes       []*Scope
	Delegates    []string // names of agents that may receive part of this
	Durations    []durationView
	Earlier      int // how many times this agent has access already
}

type grantView struct {
	ID, Agent, Via, Resource string
	Scopes                   []string
	Depth                    int
	Active                   bool
	Ends                     string
	Revoked                  *revokedView // set on the grant the user revoked
}

type revokedView struct {
	Confirmed time.Time // zero until the MCP server has confirmed
	Latest    time.Time // when running calls end even without confirmation
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, page string, data any) {
	var buf bytes.Buffer
	if err := pages.ExecuteTemplate(&buf, page+".html", data); err != nil {
		s.serverError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = buf.WriteTo(w)
}

func (s *Server) errorPage(w http.ResponseWriter, r *http.Request, status int, message string) {
	s.render(w, r, status, "error", message)
}

func (s *Server) serverError(w http.ResponseWriter, r *http.Request, err error) {
	s.log.ErrorContext(r.Context(), "request failed", "path", r.URL.Path, "error", err)
	http.Error(w, "internal error", http.StatusInternalServerError)
}

// securityHeaders applies to every response. The consent page widens
// form-action, because browsers apply it to the redirect after the form too.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", contentSecurityPolicy(""))
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func contentSecurityPolicy(redirectOrigin string) string {
	p := "default-src 'none'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
	if redirectOrigin != "" {
		p += " " + redirectOrigin
	}
	return p
}
