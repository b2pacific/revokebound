package resource

import (
	"errors"
	"io"
	"mime"
	"net/http"

	"github.com/b2pacific/revokebound/revocation"
)

// receiveRevocation accepts a signed revocation event (pushed as in RFC 8935).
// The 202 goes out only after OnRevoked has returned, so for the sender it
// means that no running call can still make a change under this grant.
func (g *Guard) receiveRevocation(w http.ResponseWriter, r *http.Request) {
	if ct, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || ct != revocation.ContentType {
		http.Error(w, "expected "+revocation.ContentType, http.StatusUnsupportedMediaType)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxEvent))
	if err != nil {
		http.Error(w, "event too large or unreadable", http.StatusRequestEntityTooLarge)
		return
	}
	e, err := revocation.Verify(r.Context(), string(body), g.Verifier.keys.key, g.Verifier.issuer, g.Verifier.resource)
	if errors.Is(err, revocation.ErrInvalid) {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err == nil {
		err = g.OnRevoked(r.Context(), e)
	}
	if err != nil {
		g.Log.ErrorContext(r.Context(), "cannot apply a revocation", "error", err)
		http.Error(w, "try again", http.StatusServiceUnavailable)
		return
	}
	g.Log.InfoContext(r.Context(), "grant revoked", "grant", e.Grant)
	w.WriteHeader(http.StatusAccepted)
}
