package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"cthangover/keyserver/internal/store"
	"cthangover/keyserver/internal/ticket"
)

func (h *Handler) serveAuthorConsent(w http.ResponseWriter, r *http.Request, ctx context.Context, claims ticket.Claims, hash string, now time.Time) {
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var body struct {
		Version string `json:"version"`
	}
	if decoder.Decode(&body) != nil || decoder.Decode(new(any)) != io.EOF || h.AuthorConsentVersion == "" || body.Version != h.AuthorConsentVersion {
		respond(w, 400, map[string]string{"error": "invalid_consent_version"})
		return
	}
	if err := h.Store.AcceptAuthorConsent(ctx, claims, hash, body.Version, now); err != nil {
		if errors.Is(err, store.ErrRevoked) {
			respond(w, 403, map[string]string{"error": "publishing_denied"})
		} else {
			respond(w, 503, map[string]string{"error": "unavailable"})
		}
		return
	}
	respond(w, 200, map[string]bool{"accepted": true})
}

func (h *Handler) requireAuthorConsent(w http.ResponseWriter, ctx context.Context, claims ticket.Claims) bool {
	if h.AuthorConsentVersion == "" || claims.Admin {
		return true
	}
	accepted, err := h.Store.AuthorConsentAccepted(ctx, claims.AuthorID, h.AuthorConsentVersion)
	if err != nil {
		respond(w, 503, map[string]string{"error": "unavailable"})
		return false
	}
	if !accepted {
		respond(w, 403, map[string]string{"error": "author_consent_required"})
		return false
	}
	return true
}
