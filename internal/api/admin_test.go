package api

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cthangover/keyserver/internal/catalog"
	"cthangover/keyserver/internal/store"
	"cthangover/keyserver/internal/ticket"
)

func adminToken(t *testing.T, h *Handler, issuer ticket.Issuer) (string, ticket.Record) {
	t.Helper()
	token, record, err := ticket.IssueWithAccess(issuer, "Administrator", "admin-owner", nil, true, h.Now(), h.Now().Add(24*time.Hour).Unix())
	if err != nil {
		t.Fatal(err)
	}
	if err = h.Store.Import(context.Background(), record); err != nil {
		t.Fatal(err)
	}
	return token, record
}

func createSection(t *testing.T, h *Handler, token, id string) *httptest.ResponseRecorder {
	t.Helper()
	raw, _ := json.Marshal(map[string]string{"id": id})
	r := httptest.NewRequest("POST", "https://example.test/v1/sections", strings.NewReader(string(raw)))
	r.RemoteAddr = "192.0.2.1:1"
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestMasksFilterCatalogAndNeverGrantAdministrator(t *testing.T) {
	h, issuer, _ := publishingFixture(t)
	owner, _ := publishingToken(t, h, issuer, "Owner", "owner", "rpg_*", "story_?")
	all, _ := publishingToken(t, h, issuer, "Another", "other", "*")
	reader, _ := publishingToken(t, h, issuer, "Reader", "", "rpg_*", "story_?")
	admin, _ := adminToken(t, h, issuer)
	for _, item := range []struct{ section, id string }{{"rpg_story", "rpgmod"}, {"story_a", "storymod"}, {"secret", "hidden"}} {
		if w := publishRequest(t, h, admin, item.section, item.id, "1", "bytes"); w.Code != 201 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	assertCatalog(t, request(h, "GET", "/v1/catalog", reader), 2, 0)
	assertCatalog(t, request(h, "GET", "/v1/catalog", admin), 3, 0)
	if w := request(h, "GET", "/v1/publishing", owner); w.Code != 200 || strings.Contains(w.Body.String(), `"secret"`) || strings.Contains(w.Body.String(), `"is_admin":true`) {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := publishRequest(t, h, owner, "rpg_new", "my_mod", "1", "mine"); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := publishRequest(t, h, owner, "secret", "forbidden", "1", "bytes"); w.Code != 403 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := publishRequest(t, h, all, "rpg_new", "my_mod", "2", "foreign"); w.Code != 409 {
		t.Fatal("wildcard bypassed owner", w.Code, w.Body.String())
	}
	if w := createSection(t, h, all, "empty_section"); w.Code != 403 {
		t.Fatal("wildcard created administrative section", w.Code, w.Body.String())
	}
	if w := request(h, "GET", "/v1/publishing", reader); w.Code != 403 {
		t.Fatal("reader gained publishing", w.Code)
	}
}

func TestAdminCreatesSectionsUpdatesOthersAndPreservesOwnership(t *testing.T) {
	h, issuer, dir := publishingFixture(t)
	owner, _ := publishingToken(t, h, issuer, "Original Author", "original", "story")
	admin, adminRecord := adminToken(t, h, issuer)
	if w := createSection(t, h, admin, "empty_section"); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := createSection(t, h, admin, "empty_section"); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := createSection(t, h, admin, "rpg_*"); w.Code != 400 {
		t.Fatal("mask became section", w.Code)
	}
	if w := publishRequest(t, h, owner, "story", "authored", "1", "original"); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := publishRequest(t, h, admin, "new_admin_section", "authored", "2", "admin update"); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	result := assertCatalog(t, request(h, "GET", "/v1/catalog", owner), 1, 0)
	var mod struct {
		Author   string `json:"author"`
		AuthorID string `json:"author_id"`
		Version  string `json:"version"`
	}
	if err := json.Unmarshal(result.Mods[0], &mod); err != nil || mod.Author != "Original Author" || mod.AuthorID != "original" || mod.Version != "2" {
		t.Fatal("admin stole authorship", mod, err)
	}
	if w := publishRequest(t, h, owner, "story", "authored", "3", "author update"); w.Code != 201 {
		t.Fatal("owner lost update rights", w.Code, w.Body.String())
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
	permissions := request(h, "GET", "/v1/publishing", admin)
	if permissions.Code != 200 || !strings.Contains(permissions.Body.String(), `"empty_section"`) || !strings.Contains(permissions.Body.String(), `"is_admin":true`) {
		t.Fatal(permissions.Code, permissions.Body.String())
	}
	if err = h.Store.Revoke(context.Background(), adminRecord.TokenHash, h.Now()); err != nil {
		t.Fatal(err)
	}
	if w := createSection(t, h, admin, "revoked_section"); w.Code != 403 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := publishRequest(t, h, admin, "story", "authored", "4", "revoked"); w.Code != 403 {
		t.Fatal(w.Code, w.Body.String())
	}
}

func TestImportedEmptySectionsAndSQLMaskParity(t *testing.T) {
	h, issuer, _ := publishingFixture(t)
	bundle, err := catalog.Parse([]byte(`{"sections":[{"id":"rpg_empty"},{"id":"rpg_a","mods":[{"id":"a"}]},{"id":"rpg_ab","mods":[{"id":"ab"}]},{"id":"secret","mods":[{"id":"hidden"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if err = h.Store.ReplaceCatalog(context.Background(), bundle); err != nil {
		t.Fatal(err)
	}
	token, _ := publishingToken(t, h, issuer, "Author", "author", "rpg_?")
	assertCatalog(t, request(h, "GET", "/v1/catalog", token), 1, 0)
	all, _ := publishingToken(t, h, issuer, "Author", "another", "rpg_*")
	permissions := request(h, "GET", "/v1/publishing", all)
	if permissions.Code != 200 || !strings.Contains(permissions.Body.String(), `"rpg_empty"`) || strings.Contains(permissions.Body.String(), `"secret"`) {
		t.Fatal(permissions.Code, permissions.Body.String())
	}
	if w := request(h, "GET", "/v1/sections", all); w.Code != 405 || w.Header().Get("Allow") != "POST" {
		t.Fatal(w.Code, w.Body.String())
	}
}
