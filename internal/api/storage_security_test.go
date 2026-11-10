package api

import (
	"context"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cthangover/keyserver/internal/catalog"
	"cthangover/keyserver/internal/repository"
	"cthangover/keyserver/internal/store"
)

// Regression tests for the 2026-11-04 review (KS-2026-03..08).

func storageFixture(t *testing.T, h *Handler, dir string) (*repository.Repository, string) {
	t.Helper()
	storage := t.TempDir()
	repo, err := repository.New(storage, dir, h.Files, h.Store)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { repo.Close() })
	return repo, storage
}

func putStorageFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
}

func putDiskMod(t *testing.T, storage, section, id, version, manifest string) {
	t.Helper()
	base := filepath.Join(storage, section, id, version)
	putStorageFile(t, filepath.Join(base, "manifest.json"), manifest)
	putStorageFile(t, filepath.Join(base, "content.txt"), "official content")
	putStorageFile(t, filepath.Join(base, ".ready"), "")
}

func publishFrom(t *testing.T, h *Handler, addr, token, section, id, version, payload string) *httptest.ResponseRecorder {
	t.Helper()
	return publishFlow(h, addr, token, section, id, version, payload, payload)
}

// KS-2026-03: an author who reserved an ID first (here: before the scanner ran,
// so no mirror exists) must not inherit the administrator's disk mod in another
// section, nor push releases into that section afterwards.
func TestStorageModIsNotMergedIntoAnotherAuthorsID(t *testing.T) {
	h, issuer, dir := publishingFixture(t)
	mallory, _ := publishingToken(t, h, issuer, "Mallory", "mallory", "personal")
	reader, _ := publishingToken(t, h, issuer, "Reader", "", "public")
	if w := publishRequest(t, h, mallory, "personal", "shared_mod", "0.0.1", "squat"); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	// No h.Repository: the squatter's releases have no storage-root mirror.
	repo, storage := storageFixture(t, h, dir)
	putDiskMod(t, storage, "public", "shared_mod", "1.0.0", `{"id":"shared_mod","version":"1.0.0","name":"Official"}`)
	err := repo.Scan(context.Background())
	if err == nil || !strings.Contains(err.Error(), `belongs to author "mallory"`) {
		t.Fatalf("conflict not reported: %v", err)
	}
	assertCatalog(t, request(h, "GET", "/v1/catalog", reader), 0, 0)
	if w := publishRequest(t, h, mallory, "personal", "shared_mod", "9.9.9", "MALICIOUS"); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	if err = repo.Scan(context.Background()); err == nil {
		t.Fatal("conflict disappeared without an administrator decision")
	}
	assertCatalog(t, request(h, "GET", "/v1/catalog", reader), 0, 0)
	// An explicit administrative delegation is the only way to merge.
	putStorageFile(t, filepath.Join(storage, "public", "shared_mod", ".owner.json"), `{"author_id":"mallory"}`)
	if err = repo.Scan(context.Background()); err != nil && strings.Contains(err.Error(), "belongs to author") {
		t.Fatal(err)
	}
	merged := assertCatalog(t, request(h, "GET", "/v1/catalog", reader), 1, 0)
	if !strings.Contains(string(merged.Mods[0]), `"author_id":"mallory"`) {
		t.Fatal(string(merged.Mods[0]))
	}
}

// KS-2026-04: author_id inside a package's manifest.json is not ownership.
func TestManifestAuthorIDDoesNotGrantOwnership(t *testing.T) {
	h, issuer, dir := publishingFixture(t)
	repo, storage := storageFixture(t, h, dir)
	h.Repository = repo
	mallory, _ := publishingToken(t, h, issuer, "Mallory", "mallory", "community")
	reader, _ := publishingToken(t, h, issuer, "Reader", "", "community")
	putDiskMod(t, storage, "community", "coolmod", "1.0.0", `{"id":"coolmod","version":"1.0.0","name":"Cool","author_id":"mallory"}`)
	if err := repo.Scan(context.Background()); err != nil {
		t.Fatal(err)
	}
	entry := assertCatalog(t, request(h, "GET", "/v1/catalog", reader), 1, 0)
	if strings.Contains(string(entry.Mods[0]), "mallory") {
		t.Fatal(string(entry.Mods[0]))
	}
	if w := publishRequest(t, h, mallory, "community", "coolmod", "2.0.0", "MALICIOUS"); w.Code != 409 {
		t.Fatal(w.Code, w.Body.String())
	}
}

// KS-2026-05: a local catalog import keeps storage-root mods and refuses to
// shadow them with a second source of the same mod ID.
func TestImportCatalogKeepsStorageMods(t *testing.T) {
	h, issuer, dir := publishingFixture(t)
	repo, storage := storageFixture(t, h, dir)
	h.Repository = repo
	reader, _ := publishingToken(t, h, issuer, "Reader", "", "public")
	putDiskMod(t, storage, "public", "plain", "1.0.0", `{"id":"plain","version":"1.0.0","name":"Plain"}`)
	if err := repo.Scan(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := h.Store.ReplaceCatalog(context.Background(), catalog.Bundle{Sections: []string{"other"}}); err != nil {
		t.Fatal(err)
	}
	if err := repo.Scan(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertCatalog(t, request(h, "GET", "/v1/catalog", reader), 1, 0)
	shadow := catalog.Bundle{Entries: []catalog.Entry{{Section: "other", Kind: "mod", ID: "plain", Data: []byte(`{"id":"plain"}`)}}}
	if err := h.Store.ReplaceCatalog(context.Background(), shadow); err == nil {
		t.Fatal("import shadowed a storage-root mod")
	}
}

// KS-2026-06: one author owns at most store.MaxModsPerAuthor mod IDs; updates
// of owned mods still work at the limit.
func TestAuthorModLimit(t *testing.T) {
	h, issuer, _ := publishingFixture(t)
	author, _ := publishingToken(t, h, issuer, "Author", "author-001", "story")
	if w := request(h, "GET", "/v1/publishing", author); w.Code != 200 || !strings.Contains(w.Body.String(), fmt.Sprintf(`"max_mods":%d`, store.MaxModsPerAuthor)) || !strings.Contains(w.Body.String(), fmt.Sprintf(`"max_archive_bytes":%d`, 200<<20)) {
		t.Fatal(w.Code, w.Body.String())
	}
	for n := 0; n < store.MaxModsPerAuthor; n++ {
		addr := fmt.Sprintf("198.51.100.%d:1", n)
		if w := publishFrom(t, h, addr, author, "story", fmt.Sprintf("mod%03d", n), "1.0", "x"); w.Code != 201 {
			t.Fatal(n, w.Code, w.Body.String())
		}
	}
	w := publishFrom(t, h, "203.0.113.1:1", author, "story", "one_too_many", "1.0", "x")
	if w.Code != 403 || !strings.Contains(w.Body.String(), `"mod_limit_reached"`) {
		t.Fatal(w.Code, w.Body.String())
	}
	if w = publishFrom(t, h, "203.0.113.2:1", author, "story", "mod000", "1.1", "update"); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	// The rejected ID is not reserved by the failed attempt.
	other, _ := publishingToken(t, h, issuer, "Other", "author-002", "story")
	if w = publishFrom(t, h, "203.0.113.3:1", other, "story", "one_too_many", "1.0", "x"); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
}

// KS-2026-06: a release above 200 MiB is refused before any byte is sent, and
// a session never grows beyond its declared size.
func TestUploadAboveSizeLimitIsRejected(t *testing.T) {
	h, issuer, dir := publishingFixture(t)
	author, _ := publishingToken(t, h, issuer, "Author", "author-001", "story")
	if w := openUpload(h, "192.0.2.1:1", author, "story", "big", "1", "x", maxUploadBytes+1); w.Code != 413 {
		t.Fatal(w.Code, w.Body.String())
	}
	open := openUpload(h, "192.0.2.1:1", author, "story", "small", "1", "four", 4)
	session := "/v1/uploads/" + decodeUpload(t, open).UploadID
	if w := uploadCall(h, "192.0.2.1:1", author, "PATCH", session, strings.NewReader("four and more"), 0); w.Code != 413 {
		t.Fatal(w.Code, w.Body.String())
	}
	files, _ := filepath.Glob(filepath.Join(dir, "uploads", "*.archive"))
	if stat, err := os.Stat(files[0]); len(files) != 1 || err != nil || stat.Size() != 4 {
		t.Fatal(files, err)
	}
}

// KS-2026-08: valid links are free to retry; unknown links use the catalog's
// sliding window and end in the same IP ban. The catalog request of a valid
// key is not a refusal either, so the ban comes exactly at the 101st unknown link.
func TestUnknownDownloadLinksCountTowardBan(t *testing.T) {
	h, token, _ := fixture(t)
	link := downloadPath(t, assertCatalog(t, request(h, "GET", "/v1/catalog", token), 1, 1))
	for n := 0; n < 150; n++ {
		if w := request(h, "GET", link, ""); w.Code != 200 {
			t.Fatal("valid download counted as an attempt", n, w.Code)
		}
	}
	unknown := "/v1/download/" + strings.Repeat("A", 43)
	for n := 0; n < 100; n++ {
		if w := request(h, "GET", unknown, ""); w.Code != 404 {
			t.Fatal("premature ban", n, w.Code)
		}
	}
	if w := request(h, "GET", unknown, ""); w.Code != 429 {
		t.Fatal("unknown links never banned", w.Code)
	}
	if w := request(h, "GET", link, ""); w.Code != 429 {
		t.Fatal("banned IP still downloads", w.Code)
	}
}
