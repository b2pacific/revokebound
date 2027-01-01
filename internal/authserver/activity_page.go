package authserver

import (
	"net/http"
	"net/url"
	"time"

	"github.com/jackc/pgx/v5"
)

const activityPath = "/activity"

// eventText says in plain words what each audit event means.
var eventText = map[string]string{
	"login.succeeded":     "You logged in",
	"logout":              "You logged out",
	"logout.everywhere":   "You logged out everywhere",
	"consent.approved":    "You approved an agent",
	"consent.denied":      "You refused an agent",
	"token.issued":        "Access was issued or renewed",
	"token.refused":       "A request for access was refused",
	"delegation.accepted": "An agent received part of another agent's permission",
	"delegation.refused":  "Passing on a permission was refused",
	"grant.revoked":       "Permission was revoked",
	"tool.called":         "A tool was called",
	"tool.refused":        "A tool call was refused",
	"tool.saved":          "A change was saved",
	"tool.stopped":        "A running call was stopped before it saved anything",
}

type activityView struct {
	At                          time.Time
	Text, Agents, Tool, Problem string
}

// activityPage shows a user what was done in their name.
func (s *Server) activityPage(w http.ResponseWriter, r *http.Request) {
	ses, err := s.currentSession(r)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if ses == nil {
		http.Redirect(w, r, "/login?"+url.Values{"next": {activityPath}}.Encode(), http.StatusSeeOther)
		return
	}
	rows, err := s.pool.Query(r.Context(), `SELECT at, event, COALESCE(detail->>'actor', client_id, ''),
			COALESCE(detail->>'tool', ''), COALESCE(detail->>'reason', detail->>'error', '')
		FROM audit_events WHERE user_id = $1 ORDER BY id DESC LIMIT 200`, ses.userID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	events, err := pgx.CollectRows(rows, pgx.RowToStructByPos[activityView])
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	for i := range events {
		if text, ok := eventText[events[i].Text]; ok {
			events[i].Text = text
		}
	}
	s.render(w, r, http.StatusOK, "activity", struct {
		Username string
		Events   []activityView
	}{ses.username, events})
}
