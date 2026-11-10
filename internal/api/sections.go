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

func (h *Handler) serveCreateSection(w http.ResponseWriter, r *http.Request, claims ticket.Claims, hash string) {
	if !claims.Admin {
		respond(w, 403, map[string]string{"error": "admin_required"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var body struct {
		ID string `json:"id"`
	}
	if decoder.Decode(&body) != nil || !ticket.ValidSection(body.ID) || decoder.Decode(new(any)) != io.EOF {
		respond(w, 400, map[string]string{"error": "invalid_section"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	created, err := h.Store.CreateSection(ctx, claims, hash, body.ID, h.Now())
	if err != nil {
		if errors.Is(err, store.ErrRevoked) {
			respond(w, 403, map[string]string{"error": "publishing_denied"})
		} else {
			respond(w, 503, map[string]string{"error": "unavailable"})
		}
		return
	}
	if h.Repository != nil {
		if err = h.Repository.CreateSection(body.ID); err != nil {
			respond(w, 503, map[string]string{"error": "storage_unavailable"})
			return
		}
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	respond(w, status, map[string]string{"id": body.ID})
}
