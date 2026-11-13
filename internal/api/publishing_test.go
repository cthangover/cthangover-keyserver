package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"cthangover/keyserver/internal/catalog"
	"cthangover/keyserver/internal/store"
	"cthangover/keyserver/internal/ticket"
)

func publishingFixture(t *testing.T) (*Handler, ticket.Issuer, string) {
	t.Helper()
	dir := t.TempDir()
	s, err := store.Open(filepath.Join(dir, "keys.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	issuer, key, err := ticket.Generate("publish-test")
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	h := New(s, []ticket.Server{key}, nil, false)
	h.Files = root
	h.PublicBase = "https://example.test"
	return h, issuer, dir
}

func publishingToken(t *testing.T, h *Handler, issuer ticket.Issuer, name, author string, sections ...string) (string, ticket.Record) {
	t.Helper()
	token, record, err := ticket.IssueForAuthor(issuer, name, author, sections, h.Now(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = h.Store.Import(context.Background(), record); err != nil {
		t.Fatal(err)
	}
	return token, record
}

// uploadEntry is the client DTO; the forged author, URLs and file IDs must be ignored.
func uploadEntry(id, version, declared string) json.RawMessage {
	sum := sha256.Sum256([]byte(declared))
	return json.RawMessage(fmt.Sprintf(`{"id":%q,"version":%q,"author":"FORGED","author_id":"FORGED","downloads":[{"version":%q,"archive_sha256":%q,"install_sha256":%q,"urls":["https://bad.invalid"],"file_ids":["archive1"]}]}`, id, version, version, hex.EncodeToString(sum[:]), strings.Repeat("a", 64)))
}

func uploadCall(h *Handler, addr, token, method, path string, body io.Reader, offset int64) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://example.test"+path, body)
	r.RemoteAddr = addr
	r.Header.Set("Authorization", "Bearer "+token)
	if offset >= 0 {
		r.Header.Set("Upload-Offset", fmt.Sprint(offset))
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func openUpload(h *Handler, addr, token, section, id, version, declared string, size int64) *httptest.ResponseRecorder {
	body, _ := json.Marshal(map[string]any{"section": section, "file_name": "../../evil.zip", "size": size, "entry": uploadEntry(id, version, declared)})
	return uploadCall(h, addr, token, "POST", "/v1/uploads", bytes.NewReader(body), -1)
}

type uploadState struct {
	UploadID string `json:"upload_id"`
	Offset   int64  `json:"offset"`
	Size     int64  `json:"size"`
	Complete bool   `json:"complete"`
	Error    string `json:"error"`
}

func decodeUpload(t *testing.T, w *httptest.ResponseRecorder) uploadState {
	t.Helper()
	var state uploadState
	if err := json.Unmarshal(w.Body.Bytes(), &state); err != nil {
		t.Fatal(w.Code, w.Body.String(), err)
	}
	return state
}

// publishFlow runs the whole resumable protocol and returns the first refusal
// or the completion answer. declared is the content whose hash the DTO names.
func publishFlow(h *Handler, addr, token, section, id, version, declared, payload string) *httptest.ResponseRecorder {
	open := openUpload(h, addr, token, section, id, version, declared, int64(len(payload)))
	var state uploadState
	if open.Code != 201 || json.Unmarshal(open.Body.Bytes(), &state) != nil {
		return open
	}
	session := "/v1/uploads/" + state.UploadID
	if w := uploadCall(h, addr, token, "PATCH", session, strings.NewReader(payload[state.Offset:]), state.Offset); w.Code != 200 {
		return w
	}
	return uploadCall(h, addr, token, "POST", session+"/complete", nil, -1)
}

func publishRequest(t *testing.T, h *Handler, token, section, id, version, payload string) *httptest.ResponseRecorder {
	t.Helper()
	return publishFlow(h, "192.0.2.1:1234", token, section, id, version, payload, payload)
}

func TestPublishingOwnershipRotationAndDownloads(t *testing.T) {
	h, issuer, _ := publishingFixture(t)
	alice, oldRecord := publishingToken(t, h, issuer, "Alice", "author-001", "story")
	bob, _ := publishingToken(t, h, issuer, "Alice", "author-002", "story", "secret")
	readonly, _ := publishingToken(t, h, issuer, "Alice", "", "story")
	if w := publishRequest(t, h, readonly, "story", "new_mod", "1.0", "one"); w.Code != 403 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := request(h, "GET", "/v1/publishing", alice); w.Code != 200 || !strings.Contains(w.Body.String(), `"author_id":"author-001"`) {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := publishRequest(t, h, alice, "secret", "new_mod", "1.0", "one"); w.Code != 403 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := publishRequest(t, h, alice, "story", "new_mod", "1.0", "one"); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	first := assertCatalog(t, request(h, "GET", "/v1/catalog", alice), 1, 0)
	if !strings.Contains(string(first.Mods[0]), `"author_id":"author-001"`) || strings.Contains(string(first.Mods[0]), "FORGED") || strings.Contains(string(first.Mods[0]), "bad.invalid") {
		t.Fatal(string(first.Mods[0]))
	}
	link := downloadPath(t, first)
	if w := request(h, "GET", link, ""); w.Code != 200 || w.Body.String() != "one" {
		t.Fatal(w.Code, w.Body.String())
	}
	for _, section := range []string{"story", "secret"} {
		if w := publishRequest(t, h, bob, section, "new_mod", "2.0", "hostile"); w.Code != 409 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	renewed, _ := publishingToken(t, h, issuer, "Alice Renamed", "author-001", "story")
	if err := h.Store.Revoke(context.Background(), oldRecord.TokenHash, h.Now()); err != nil {
		t.Fatal(err)
	}
	if w := publishRequest(t, h, alice, "story", "new_mod", "2.0", "old key"); w.Code != 403 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := publishRequest(t, h, renewed, "story", "new_mod", "2.0", "two"); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	second := assertCatalog(t, request(h, "GET", "/v1/catalog", renewed), 1, 0)
	var mod struct {
		Author    string            `json:"author"`
		Downloads []json.RawMessage `json:"downloads"`
	}
	if err := json.Unmarshal(second.Mods[0], &mod); err != nil || mod.Author != "Alice Renamed" || len(mod.Downloads) != 2 {
		t.Fatal(string(second.Mods[0]), err)
	}
	if w := request(h, "GET", downloadPath(t, second), ""); w.Code != 200 || w.Body.String() != "two" {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := request(h, "GET", link, ""); w.Code != 404 {
		t.Fatal("revoked key still downloads", w.Code)
	}
	// Administrative catalog replacement keeps author uploads and their owners.
	if err := h.Store.ReplaceCatalog(context.Background(), catalog.Bundle{}); err != nil {
		t.Fatal(err)
	}
	assertCatalog(t, request(h, "GET", "/v1/catalog", renewed), 1, 0)
}

func TestPublishingConcurrentClaimAndFailedCleanup(t *testing.T) {
	h, issuer, dir := publishingFixture(t)
	a, _ := publishingToken(t, h, issuer, "A", "a", "story")
	b, _ := publishingToken(t, h, issuer, "B", "b", "story")
	var wg sync.WaitGroup
	results := make(chan int, 2)
	for _, token := range []string{a, b} {
		wg.Add(1)
		go func(token string) {
			defer wg.Done()
			results <- publishRequest(t, h, token, "story", "raced", "1", "data").Code
		}(token)
	}
	wg.Wait()
	close(results)
	counts := map[int]int{}
	for code := range results {
		counts[code]++
	}
	if counts[201] != 1 || counts[409] != 1 {
		t.Fatal(counts)
	}
	files, err := filepath.Glob(filepath.Join(dir, "uploads", "upload-*.archive"))
	if err != nil || len(files) != 1 {
		t.Fatal(files, err)
	}
	// Bytes that do not match the declared hash never claim an ID or stay on disk.
	if w := publishFlow(h, "192.0.2.1:1", a, "story", "broken", "1", "data", "evil"); w.Code != 400 || !strings.Contains(w.Body.String(), "archive_hash_mismatch") {
		t.Fatal(w.Code, w.Body.String())
	}
	files, _ = filepath.Glob(filepath.Join(dir, "uploads", "upload-*.archive"))
	if len(files) != 1 {
		t.Fatal(files)
	}
	if w := publishRequest(t, h, a, "story", "broken", "1", "fixed"); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
}

func TestPublishingLegacyReservationAndAssignment(t *testing.T) {
	h, issuer, _ := publishingFixture(t)
	token, _ := publishingToken(t, h, issuer, "Owner", "stable-id", "story")
	bundle, err := catalog.Parse([]byte(`{"sections":[{"id":"story","mods":[{"id":"legacy","author":"Owner"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if err = h.Store.ReplaceCatalog(context.Background(), bundle); err != nil {
		t.Fatal(err)
	}
	if w := publishRequest(t, h, token, "story", "legacy", "1", "mine?"); w.Code != 409 {
		t.Fatal(w.Code, w.Body.String())
	}
	if err = h.Store.AssignAuthor(context.Background(), "legacy", "stable-id"); err != nil {
		t.Fatal(err)
	}
	if w := publishRequest(t, h, token, "story", "legacy", "1", "mine"); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	if err = h.Store.AssignAuthor(context.Background(), "legacy", "another-id"); err == nil {
		t.Fatal("ownership reassigned")
	}
	if err = h.Store.ReplaceCatalog(context.Background(), bundle); err == nil {
		t.Fatal("import overwrote published mod")
	}
}

func TestPublishingExpiredDuringUpload(t *testing.T) {
	h, issuer, _ := publishingFixture(t)
	now := time.Now()
	token, record, err := ticket.IssueForAuthor(issuer, "A", "stable", []string{"story"}, now, now.Add(time.Minute).Unix())
	if err != nil {
		t.Fatal(err)
	}
	if err = h.Store.Import(context.Background(), record); err != nil {
		t.Fatal(err)
	}
	calls := 0
	h.Now = func() time.Time {
		calls++
		if calls == 1 {
			return now
		}
		return now.Add(2 * time.Minute)
	}
	if w := publishRequest(t, h, token, "story", "expired", "1", "bytes"); w.Code != 403 {
		t.Fatal(w.Code, w.Body.String())
	}
}

// Revocation happens only once the handler starts reading the authorized body.
// This exercises a key revoked during upload, rather than before authentication.
type revokingUpload struct {
	reader  *strings.Reader
	handler *Handler
	hash    string
	revoked bool
}

func (r *revokingUpload) Read(p []byte) (int, error) {
	if !r.revoked {
		r.revoked = true
		if err := r.handler.Store.Revoke(context.Background(), r.hash, r.handler.Now()); err != nil {
			return 0, err
		}
	}
	return r.reader.Read(p)
}

func TestPublishingRevokedDuringTransfer(t *testing.T) {
	h, issuer, dir := publishingFixture(t)
	token, record := publishingToken(t, h, issuer, "Author", "stable", "story")
	open := openUpload(h, "192.0.2.1:1", token, "story", "cancelled", "1", "payload", 7)
	if open.Code != 201 {
		t.Fatal(open.Code, open.Body.String())
	}
	session := "/v1/uploads/" + decodeUpload(t, open).UploadID
	source := &revokingUpload{reader: strings.NewReader("payload"), handler: h, hash: record.TokenHash}
	uploadCall(h, "192.0.2.1:1", token, "PATCH", session, source, 0)
	if w := uploadCall(h, "192.0.2.1:1", token, "POST", session+"/complete", nil, -1); w.Code != 403 {
		t.Fatal(w.Code, w.Body.String())
	}
	renewed, _ := publishingToken(t, h, issuer, "Author", "other-stable", "story")
	if w := publishRequest(t, h, renewed, "story", "cancelled", "1", "payload"); w.Code != 201 {
		t.Fatal("failed upload claimed ID", w.Code, w.Body.String())
	}
	// The orphaned session keeps its bytes only until idle expiry.
	if err := h.CleanupUploads(context.Background(), h.Now().Add(store.UploadIdle+time.Hour)); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "uploads", "*.archive"))
	if len(files) != 1 {
		t.Fatal("expired session left files", files)
	}
}

func TestPublishingOwnershipSurvivesRestartAndMasterRotation(t *testing.T) {
	h, issuer, dir := publishingFixture(t)
	token, _ := publishingToken(t, h, issuer, "Original Name", "permanent-id", "story")
	if w := publishRequest(t, h, token, "story", "persisted", "1", "old"); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	if err := h.Store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := store.Open(filepath.Join(dir, "keys.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reopened.Close() })
	h.Store = reopened
	newIssuer, key, err := ticket.Generate("publish-test")
	if err != nil {
		t.Fatal(err)
	}
	h.Keys[key.KeyID] = key
	renewed, _ := publishingToken(t, h, newIssuer, "New Name", "permanent-id", "story")
	if w := publishRequest(t, h, renewed, "story", "persisted", "2", "new"); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	other, _ := publishingToken(t, h, newIssuer, "New Name", "other-id", "story")
	if w := publishRequest(t, h, other, "story", "persisted", "3", "attack"); w.Code != 409 {
		t.Fatal(w.Code, w.Body.String())
	}
	assertCatalog(t, request(h, "GET", "/v1/catalog", renewed), 1, 0)
}

func TestPublishingProtocolAndLegacyAccess(t *testing.T) {
	h, issuer, _ := publishingFixture(t)
	token, _ := publishingToken(t, h, issuer, "Publisher", "publisher", "story")
	readonly, _ := publishingToken(t, h, issuer, "Reader", "", "story")
	for _, method := range []string{"POST", "DELETE"} {
		if w := request(h, method, "/v1/publishing", token); w.Code != 405 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	if w := request(h, "POST", "/v1/publish", token); w.Code != 404 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := request(h, "GET", "/v1/uploads", token); w.Code != 405 || w.Header().Get("Allow") != "POST" {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := request(h, "DELETE", "/v1/uploads/"+strings.Repeat("A", 43), token); w.Code != 405 || w.Header().Get("Allow") != "GET, PATCH" {
		t.Fatal(w.Code, w.Body.String())
	}
	for _, key := range []string{"", readonly, strings.Repeat("A", 1024)} {
		if w := request(h, "GET", "/v1/publishing", key); w.Code != 403 || strings.Contains(w.Body.String(), "publisher") {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	if w := request(h, "GET", "/v1/publishing?author_id=publisher", token); w.Code != 400 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := publishRequest(t, h, token, "story", "../escape", "1", "bytes"); w.Code != 400 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := publishRequest(t, h, token, "story", "valid", "1.0.0-beta+build", "bytes"); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
}

// Author entries reach every player of the section: icon URLs (a tracking
// pixel for player IPs) and mistyped fields (they break catalog parsing in the
// game) are refused before any archive byte is sent.
func TestAuthorEntryFieldsAreWhitelisted(t *testing.T) {
	h, issuer, _ := publishingFixture(t)
	token, _ := publishingToken(t, h, issuer, "Author", "author-001", "story")
	for _, extra := range []string{`"icon_url":"https://tracker.example/p.png"`, `"tags":"x"`, `"categories":["line\nfeed"]`, `"categories":[false]`, `"categories":"weapons"`} {
		var entry map[string]json.RawMessage
		_ = json.Unmarshal(uploadEntry("tracked", "1", "x"), &entry)
		var field map[string]json.RawMessage
		_ = json.Unmarshal([]byte("{"+extra+"}"), &field)
		for k, v := range field {
			entry[k] = v
		}
		body, _ := json.Marshal(map[string]any{"section": "story", "file_name": "m.zip", "size": 1, "entry": entry})
		w := uploadCall(h, "192.0.2.1:1", token, "POST", "/v1/uploads", bytes.NewReader(body), -1)
		if w.Code != 400 || !strings.Contains(w.Body.String(), `"invalid_entry"`) {
			t.Fatal(extra, w.Code, w.Body.String())
		}
	}
}

func TestAuthorCustomCategoryIsAccepted(t *testing.T) {
	h, issuer, _ := publishingFixture(t)
	token, _ := publishingToken(t, h, issuer, "Author", "author-001", "story")
	var entry map[string]json.RawMessage
	if err := json.Unmarshal(uploadEntry("weapon_mod", "1", "x"), &entry); err != nil {
		t.Fatal(err)
	}
	entry["categories"] = json.RawMessage(`["RPG","Weap ons! 世界"]`)
	body, _ := json.Marshal(map[string]any{"section": "story", "file_name": "m.zip", "size": 1, "entry": entry})
	w := uploadCall(h, "192.0.2.1:1", token, "POST", "/v1/uploads", bytes.NewReader(body), -1)
	if w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
}
