package api

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"cthangover/keyserver/internal/store"
	"cthangover/keyserver/internal/ticket"
)

func (h *Handler) publisher(r *http.Request, ctx context.Context, now time.Time) (ticket.Claims, string, error) {
	auth := r.Header.Values("Authorization")
	if len(auth) != 1 || !strings.HasPrefix(auth[0], "Bearer ") {
		return ticket.Claims{}, "", ticket.ErrInvalid
	}
	raw, err := ticket.Decode(strings.TrimPrefix(auth[0], "Bearer "))
	if err != nil {
		return ticket.Claims{}, "", ticket.ErrInvalid
	}
	record, found, err := h.Store.Record(ctx, ticket.Hash(raw))
	if err != nil {
		return ticket.Claims{}, "", err
	}
	key, known := h.Keys[record.KeyID]
	if !found || !known {
		return ticket.Claims{}, "", ticket.ErrInvalid
	}
	claims, err := ticket.Open(key, record, raw, now)
	if err != nil || claims.AuthorID == "" {
		return ticket.Claims{}, "", ticket.ErrInvalid
	}
	return claims, record.TokenHash, nil
}

func (h *Handler) servePublishing(w http.ResponseWriter, r *http.Request, ctx context.Context, source string, now time.Time) {
	claims, hash, err := h.publisher(r, ctx, now)
	if err != nil {
		if errors.Is(err, ticket.ErrInvalid) {
			h.refuse(w, ctx, source, now, 403, "publishing_denied")
		} else {
			respond(w, 503, map[string]string{"error": "unavailable"})
		}
		return
	}
	if !h.withinKeyBudget(w, hash, now) {
		return
	}
	if r.URL.Path == "/v1/author-consent" {
		h.serveAuthorConsent(w, r, ctx, claims, hash, now)
		return
	}
	if r.URL.Path == "/v1/sections" {
		h.serveCreateSection(w, r, claims, hash)
		return
	}
	if r.Method == http.MethodGet {
		sections, err := h.Store.Sections(ctx, claims)
		if err != nil {
			respond(w, 503, map[string]string{"error": "unavailable"})
			return
		}
		answer := map[string]any{"author_id": claims.AuthorID, "author": claims.User, "sections": sections, "section_patterns": claims.Sections, "is_admin": claims.Admin, "max_archive_bytes": maxUploadBytes, "max_mods": store.MaxModsPerAuthor}
		if h.AuthorConsentVersion != "" && !claims.Admin {
			accepted, err := h.Store.AuthorConsentAccepted(ctx, claims.AuthorID, h.AuthorConsentVersion)
			if err != nil {
				respond(w, 503, map[string]string{"error": "unavailable"})
				return
			}
			answer["author_consent"] = map[string]any{"version": h.AuthorConsentVersion, "url": h.AuthorConsentURL, "accepted": accepted}
		}
		respond(w, 200, answer)
		return
	}
	w.Header().Set("Allow", http.MethodGet)
	respond(w, 405, map[string]any{"error": "method_not_allowed"})
}

func validSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func validVersion(s string) bool {
	if len(s) == 0 || len(s) > 64 || !(s[0] >= 'a' && s[0] <= 'z' || s[0] >= 'A' && s[0] <= 'Z' || s[0] >= '0' && s[0] <= '9') {
		return false
	}
	for _, ch := range s {
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || strings.ContainsRune(".-+", ch)) {
			return false
		}
	}
	return true
}
