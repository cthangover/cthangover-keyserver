package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"cthangover/keyserver/internal/catalog"
	"cthangover/keyserver/internal/store"
	"cthangover/keyserver/internal/ticket"
)

// Resumable publishing. Unstable connections are normal operation, so one
// release is a session instead of one long request:
//
//	POST  /v1/uploads                  {section, file_name, size, entry} → {upload_id, offset}
//	GET   /v1/uploads/<id>             → {offset, size, complete}
//	PATCH /v1/uploads/<id>             Upload-Offset: N, body = next bytes → {offset}
//	POST  /v1/uploads/<id>/complete    → 201, the same answer on every repeat
//
// Every received byte is kept, also from a request that broke mid-body; the
// client asks for the offset and continues. Opening the same release again
// (after a game restart) resumes the existing session.

const maxUploadBytes = catalog.MaxArchiveBytes
const maxEntryBytes int64 = 256 << 10

func isUploadSession(path string) bool { return strings.HasPrefix(path, "/v1/uploads/") }

func uploadPath(fileID string) string { return "uploads/" + fileID + ".archive" }

func (h *Handler) serveUploads(w http.ResponseWriter, r *http.Request, ctx context.Context, source string, now time.Time) {
	if h.Files == nil {
		respond(w, 503, map[string]string{"error": "unavailable"})
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/v1/uploads")
	id, action, _ := strings.Cut(strings.TrimPrefix(rest, "/"), "/")
	allowed := http.MethodPost
	switch {
	case rest == "":
	case !validUploadID(id) || action != "" && action != "complete":
		h.refuse(w, ctx, source, now, 404, "upload_not_found")
		return
	case action == "":
		allowed = http.MethodGet + ", " + http.MethodPatch
	}
	if !slices.Contains(strings.Split(allowed, ", "), r.Method) {
		w.Header().Set("Allow", allowed)
		respond(w, 405, map[string]any{"error": "method_not_allowed"})
		return
	}
	claims, tokenHash, err := h.publisher(r, ctx, now)
	if err != nil {
		if errors.Is(err, ticket.ErrInvalid) {
			h.refuse(w, ctx, source, now, 403, "publishing_denied")
		} else {
			respond(w, 503, map[string]string{"error": "unavailable"})
		}
		return
	}
	if (rest == "" || action == "complete") && !h.requireAuthorConsent(w, ctx, claims) {
		return
	}
	if rest == "" {
		h.openUpload(w, r, ctx, claims, tokenHash, now)
		return
	}
	u, found, err := h.Store.Upload(ctx, id, claims.AuthorID)
	if err != nil {
		respond(w, 503, map[string]string{"error": "unavailable"})
		return
	}
	if !found {
		h.refuse(w, ctx, source, now, 404, "upload_not_found")
		return
	}
	switch {
	case action == "complete":
		h.completeUpload(w, r, claims, tokenHash, u)
	case r.Method == http.MethodPatch:
		h.appendUpload(w, r, claims, u)
	default:
		offset, err := h.uploadOffset(u)
		if err != nil {
			respond(w, 503, map[string]string{"error": "unavailable"})
			return
		}
		respond(w, 200, map[string]any{"offset": offset, "size": u.Size, "complete": u.Result != nil})
	}
}

// refuse answers a request that named no valid route, link, session or key.
// All such refusals share one sliding window per source (store.LimitKey), so
// guessing keys, links or session IDs ends in a ban; a player's valid
// requests, transfers and retries are never counted.
func (h *Handler) refuse(w http.ResponseWriter, ctx context.Context, source string, now time.Time, status int, code string) {
	if h.countRefusal(w, ctx, source, now) {
		respond(w, status, map[string]any{"error": code})
	}
}

// countRefusal records one refused request. It returns false when it has
// already answered: the source is banned now, or the database is unavailable.
func (h *Handler) countRefusal(w http.ResponseWriter, ctx context.Context, source string, now time.Time) bool {
	allowed, until, err := h.Store.Allow(ctx, source, now)
	if err != nil {
		respond(w, 503, map[string]any{"error": "unavailable"})
		return false
	}
	if !allowed {
		w.Header().Set("Retry-After", strconv.FormatInt(int64(math.Ceil(until.Sub(now).Seconds())), 10))
		respond(w, 429, map[string]any{"error": "ip_blocked", "blocked_until": until.UTC().Format(time.RFC3339)})
		return false
	}
	return true
}

func (h *Handler) openUpload(w http.ResponseWriter, r *http.Request, ctx context.Context, claims ticket.Claims, tokenHash string, now time.Time) {
	var request struct {
		Section  string          `json:"section"`
		Kind     string          `json:"kind"`
		FileName string          `json:"file_name"`
		Size     int64           `json:"size"`
		Entry    json.RawMessage `json:"entry"`
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxEntryBytes+4096))
	if err != nil || json.Unmarshal(raw, &request) != nil {
		respond(w, 400, map[string]string{"error": "invalid_upload"})
		return
	}
	if !claims.AllowsSection(request.Section) {
		respond(w, 403, map[string]string{"error": "publishing_denied"})
		return
	}
	var entry map[string]json.RawMessage
	if json.Unmarshal(request.Entry, &entry) != nil || entry == nil {
		respond(w, 400, map[string]string{"error": "invalid_entry"})
		return
	}
	// Checked before any archive byte is sent: only known fields of the right
	// type reach the players of the section.
	if request.Kind == "" {
		request.Kind = "mod"
	}
	check := catalog.CheckAuthorEntry
	if request.Kind == "collection" {
		check = catalog.CheckAuthorCollection
	} else if request.Kind != "mod" {
		respond(w, 400, map[string]string{"error": "invalid_kind"})
		return
	}
	if err = check(entry); err != nil {
		respond(w, 400, map[string]string{"error": "invalid_entry", "detail": err.Error()})
		return
	}
	var id, version string
	var downloads []map[string]json.RawMessage
	if json.Unmarshal(entry["id"], &id) != nil || !ticket.ValidSection(id) || json.Unmarshal(entry["version"], &version) != nil || !validVersion(version) || json.Unmarshal(entry["downloads"], &downloads) != nil || len(downloads) != 1 {
		respond(w, 400, map[string]string{"error": "invalid_entry"})
		return
	}
	var releaseVersion, installHash, expectedHash string
	if json.Unmarshal(downloads[0]["version"], &releaseVersion) != nil || releaseVersion != version || json.Unmarshal(downloads[0]["install_sha256"], &installHash) != nil || !validSHA256(installHash) || json.Unmarshal(downloads[0]["archive_sha256"], &expectedHash) != nil || !validSHA256(expectedHash) {
		respond(w, 400, map[string]string{"error": "invalid_release"})
		return
	}
	extension := strings.ToLower(filepath.Ext(request.FileName))
	if extension != ".zip" && extension != ".7z" {
		respond(w, 400, map[string]string{"error": "unsupported_archive"})
		return
	}
	if request.Size <= 0 {
		respond(w, 400, map[string]string{"error": "invalid_upload"})
		return
	}
	limit := int64(maxUploadBytes)
	if request.Kind == "collection" {
		limit = catalog.MaxCollectionBytes
	}
	if request.Size > limit {
		respond(w, 413, map[string]any{"error": "archive_too_large", "max_archive_bytes": limit})
		return
	}
	if err = h.Store.CheckPublishEntity(ctx, request.Kind, claims, tokenHash, request.Section, id, now); err != nil {
		publishError(w, err)
		return
	}
	// Neither IDs nor file names can name a destination: the server generates
	// both the session secret and the file path (O_EXCL, inside os.Root).
	secret, nonce := make([]byte, 32), make([]byte, 24)
	if _, err = rand.Read(secret); err == nil {
		_, err = rand.Read(nonce)
	}
	if err != nil {
		respond(w, 503, map[string]string{"error": "unavailable"})
		return
	}
	stored, err := json.Marshal(entry)
	if err != nil {
		respond(w, 400, map[string]string{"error": "invalid_entry"})
		return
	}
	u, dropped, err := h.Store.OpenUpload(ctx, store.Upload{
		ID: base64.RawURLEncoding.EncodeToString(secret), AuthorID: claims.AuthorID, TokenHash: tokenHash,
		Section: request.Section, Kind: request.Kind, ModID: id, Version: version, Entry: stored,
		FileID: "upload-" + hex.EncodeToString(nonce), Extension: extension, SHA256: strings.ToLower(expectedHash), Size: request.Size,
	}, now)
	if err != nil {
		respond(w, 503, map[string]string{"error": "unavailable"})
		return
	}
	for _, fileID := range dropped {
		_ = h.Files.Remove(uploadPath(fileID))
	}
	if err = h.Files.Mkdir("uploads", 0700); err != nil && !os.IsExist(err) {
		respond(w, 503, map[string]string{"error": "unavailable"})
		return
	}
	file, err := h.Files.OpenFile(uploadPath(u.FileID), os.O_WRONLY|os.O_CREATE, 0600)
	if err == nil {
		err = file.Close()
	}
	offset, statErr := h.uploadOffset(u)
	if err != nil || statErr != nil {
		respond(w, 503, map[string]string{"error": "unavailable"})
		return
	}
	respond(w, 201, map[string]any{"upload_id": u.ID, "offset": offset, "size": u.Size})
}

func (h *Handler) uploadOffset(u store.Upload) (int64, error) {
	if u.Result != nil {
		return u.Size, nil
	}
	stat, err := h.Files.Stat(uploadPath(u.FileID))
	if err != nil {
		return 0, err
	}
	return stat.Size(), nil
}

func (h *Handler) appendUpload(w http.ResponseWriter, r *http.Request, claims ticket.Claims, u store.Upload) {
	controller := http.NewResponseController(w)
	finish := func(status int, body map[string]any) {
		_ = controller.SetWriteDeadline(time.Now().Add(15 * time.Second))
		respond(w, status, body)
	}
	if u.Result != nil {
		finish(200, map[string]any{"offset": u.Size, "size": u.Size, "complete": true})
		return
	}
	offset, err := strconv.ParseInt(r.Header.Get("Upload-Offset"), 10, 64)
	if err != nil || offset < 0 {
		finish(400, map[string]any{"error": "invalid_offset"})
		return
	}
	release := h.uploadsByAuthor.acquire(claims.AuthorID)
	if release == nil {
		w.Header().Set("Retry-After", retryAfterBusy)
		finish(429, map[string]any{"error": "upload_concurrency_limit"})
		return
	}
	defer release()
	transfer := h.uploadOwners.take(u.ID, controller)
	if transfer == nil {
		w.Header().Set("Retry-After", retryAfterBusy)
		finish(409, map[string]any{"error": "upload_busy"})
		return
	}
	defer transfer.release()
	file, err := h.Files.OpenFile(uploadPath(u.FileID), os.O_WRONLY, 0)
	if err != nil {
		finish(503, map[string]any{"error": "unavailable"})
		return
	}
	defer file.Close()
	stat, err := file.Stat()
	if err != nil {
		finish(503, map[string]any{"error": "unavailable"})
		return
	}
	current := stat.Size()
	if offset != current {
		finish(409, map[string]any{"error": "offset_mismatch", "offset": current, "size": u.Size})
		return
	}
	if _, err = file.Seek(current, io.SeekStart); err != nil {
		finish(503, map[string]any{"error": "unavailable"})
		return
	}
	body := transfer.reader(r.Body)
	n, copyErr := io.Copy(file, io.LimitReader(body, u.Size-current))
	tooLarge := copyErr == nil && current+n == u.Size && readsMore(body)
	syncErr := file.Sync()
	if n > 0 {
		// The request context may already be cancelled by a vanished client;
		// progress is recorded regardless so the session does not expire.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
		_ = h.Store.TouchUpload(ctx, u.ID, h.Now())
		cancel()
	}
	saved := current
	if syncErr == nil {
		saved += n
	}
	switch {
	case tooLarge:
		finish(413, map[string]any{"error": "archive_too_large", "offset": saved, "size": u.Size})
	case copyErr != nil || syncErr != nil:
		finish(400, map[string]any{"error": "upload_interrupted", "offset": saved, "size": u.Size})
	default:
		finish(200, map[string]any{"offset": saved, "size": u.Size, "complete": false})
	}
}

func readsMore(r io.Reader) bool {
	var one [1]byte
	n, _ := io.ReadFull(r, one[:])
	return n > 0
}

func (h *Handler) completeUpload(w http.ResponseWriter, r *http.Request, claims ticket.Claims, tokenHash string, u store.Upload) {
	controller := http.NewResponseController(w)
	finish := func(status int, body any) {
		_ = controller.SetWriteDeadline(time.Now().Add(15 * time.Second))
		respond(w, status, body)
	}
	if u.Result != nil {
		_ = controller.SetWriteDeadline(time.Now().Add(15 * time.Second))
		w.WriteHeader(201)
		_, _ = w.Write(u.Result)
		return
	}
	// Taking the session stops a stale append still waiting on a dead connection.
	transfer := h.uploadOwners.take(u.ID, controller)
	if transfer == nil {
		w.Header().Set("Retry-After", retryAfterBusy)
		finish(409, map[string]any{"error": "upload_busy"})
		return
	}
	defer transfer.release()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 30*time.Second)
	defer cancel()
	// A session that can never be committed releases its disk space at once.
	discard := func() {
		_ = h.Store.DropUpload(ctx, u.ID)
		_ = h.Files.Remove(uploadPath(u.FileID))
	}
	file, err := h.Files.Open(uploadPath(u.FileID))
	if err != nil {
		finish(503, map[string]any{"error": "unavailable"})
		return
	}
	sum := sha256.New()
	size, err := io.Copy(sum, file)
	file.Close()
	if err != nil {
		finish(503, map[string]any{"error": "unavailable"})
		return
	}
	if size != u.Size {
		finish(409, map[string]any{"error": "upload_incomplete", "offset": size, "size": u.Size})
		return
	}
	actualHash := hex.EncodeToString(sum.Sum(nil))
	if actualHash != u.SHA256 {
		discard()
		finish(400, map[string]any{"error": "archive_hash_mismatch"})
		return
	}
	var entry map[string]json.RawMessage
	var downloads []map[string]json.RawMessage
	if json.Unmarshal(u.Entry, &entry) != nil || json.Unmarshal(entry["downloads"], &downloads) != nil || len(downloads) != 1 {
		discard()
		finish(400, map[string]any{"error": "invalid_entry"})
		return
	}
	if u.Kind == "collection" {
		archive, openErr := h.Files.Open(uploadPath(u.FileID))
		if openErr != nil {
			finish(503, map[string]any{"error": "unavailable"})
			return
		}
		validationErr := catalog.CheckCollectionArchive(archive, u.Size, entry)
		archive.Close()
		if validationErr != nil {
			discard()
			finish(400, map[string]any{"error": "invalid_collection_package"})
			return
		}
	}
	downloads[0]["file_ids"], _ = json.Marshal([]string{u.FileID})
	delete(downloads[0], "urls")
	downloads[0]["archive_sha256"], _ = json.Marshal(actualHash)
	downloads[0]["size_bytes"], _ = json.Marshal(size)
	entry["downloads"], _ = json.Marshal(downloads)
	entry["author"], _ = json.Marshal(claims.User)
	entry["author_id"], _ = json.Marshal(claims.AuthorID)
	delete(entry, "source_urls")
	delete(entry, "variant_conflict")
	raw, err := json.Marshal(entry)
	if err != nil {
		discard()
		finish(400, map[string]any{"error": "invalid_entry"})
		return
	}
	answer := map[string]any{"id": u.ModID, "version": u.Version, "storage_saved": h.Repository == nil}
	result, _ := json.Marshal(answer)
	storedFile := catalog.File{ID: u.FileID, Path: uploadPath(u.FileID), Name: u.ModID + u.Extension, SHA256: actualHash, Size: size}
	// Publish rechecks revocation, ownership and the mod limit under the write lock.
	if err = h.Store.PublishEntity(ctx, u.Kind, claims, tokenHash, u.Section, u.ModID, raw, storedFile, u.ID, result, h.Now(), h.AuthorConsentVersion); err != nil {
		if errors.Is(err, store.ErrAuthorName) || errors.Is(err, store.ErrOwnership) || errors.Is(err, store.ErrModLimit) || errors.Is(err, store.ErrRevoked) {
			discard()
		}
		publishError(w, err)
		return
	}
	if h.Repository != nil {
		mirrorCtx, mirrorCancel := context.WithTimeout(context.WithoutCancel(r.Context()), 30*time.Second)
		mirrorErr := h.Repository.PublishEntity(mirrorCtx, u.Kind, u.Section, u.ModID, u.Version, storedFile, raw)
		mirrorCancel()
		answer["storage_saved"] = mirrorErr == nil
		if mirrorErr != nil {
			log.Printf("repository mirror failed for %s/%s/%s: %v", u.Section, u.ModID, u.Version, mirrorErr)
		}
		result, _ = json.Marshal(answer)
		_ = h.Store.SetUploadResult(ctx, u.ID, result)
	}
	finish(201, answer)
}

func publishError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrAuthorConsent):
		respond(w, 403, map[string]string{"error": "author_consent_required"})
	case errors.Is(err, store.ErrAuthorName):
		respond(w, 409, map[string]string{"error": "author_name_taken", "message": err.Error()})
	case errors.Is(err, store.ErrOwnership):
		respond(w, 409, map[string]string{"error": "mod_id_reserved"})
	case errors.Is(err, store.ErrModLimit):
		respond(w, 403, map[string]any{"error": "mod_limit_reached", "max_mods": store.MaxModsPerAuthor})
	case errors.Is(err, store.ErrRevoked):
		respond(w, 403, map[string]string{"error": "publishing_denied"})
	case errors.Is(err, store.ErrUploadNotFound):
		respond(w, 409, map[string]string{"error": "upload_busy"})
	default:
		respond(w, 503, map[string]string{"error": "unavailable"})
	}
}

func validUploadID(id string) bool {
	if len(id) != 43 {
		return false
	}
	_, err := base64.RawURLEncoding.DecodeString(id)
	return err == nil
}

// CleanupUploads removes sessions without progress for store.UploadIdle.
func (h *Handler) CleanupUploads(ctx context.Context, now time.Time) error {
	files, err := h.Store.ExpireUploads(ctx, now)
	if err != nil || h.Files == nil {
		return err
	}
	for _, fileID := range files {
		if removeErr := h.Files.Remove(uploadPath(fileID)); removeErr != nil && !os.IsNotExist(removeErr) {
			err = errors.Join(err, removeErr)
		}
	}
	return err
}
