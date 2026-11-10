package api

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cthangover/keyserver/internal/catalog"
	"cthangover/keyserver/internal/repository"
	"cthangover/keyserver/internal/store"
)

func TestAuthorNicknameRefusedBeforeUploadAndAtCompletion(t *testing.T) {
	h, issuer, dir := publishingFixture(t)
	alice, _ := publishingToken(t, h, issuer, "Alice", "alice-id", "secret")
	impostor, _ := publishingToken(t, h, issuer, "Аl_ice", "other-id", "story")
	// Both names are initially free. The final transaction must recheck the
	// name after another author publishes while this session is transferring.
	open := openUpload(h, "192.0.2.1:1", impostor, "story", "impostor", "1", "x", 1)
	if open.Code != 201 {
		t.Fatal(open.Code, open.Body.String())
	}
	session := "/v1/uploads/" + decodeUpload(t, open).UploadID
	if w := uploadCall(h, "192.0.2.1:1", impostor, "PATCH", session, strings.NewReader("x"), 0); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := publishRequest(t, h, alice, "secret", "authentic", "1", "original"); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := uploadCall(h, "192.0.2.1:1", impostor, "POST", session+"/complete", nil, -1); w.Code != 409 || !strings.Contains(w.Body.String(), "author_name_taken") || !strings.Contains(w.Body.String(), "nickname") {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := openUpload(h, "192.0.2.1:1", impostor, "story", "new_impostor", "1", "x", 1); w.Code != 409 || !strings.Contains(w.Body.String(), "author_name_taken") {
		t.Fatal(w.Code, w.Body.String())
	}
	files, err := filepath.Glob(filepath.Join(dir, "uploads", "*.archive"))
	if err != nil || len(files) != 1 {
		t.Fatal("refused upload left bytes", files, err)
	}
	if _, found, err := h.Store.Upload(context.Background(), strings.TrimPrefix(session, "/v1/uploads/"), "other-id"); err != nil || found {
		t.Fatal("refused session survived", err)
	}
	if w := publishRequest(t, h, alice, "secret", "second_authentic", "1", "original"); w.Code != 201 {
		t.Fatal("own nickname blocked", w.Code, w.Body.String())
	}
}

func TestLegacyImportedNicknamesAndAdministrativeException(t *testing.T) {
	h, issuer, _ := publishingFixture(t)
	bundle, err := catalog.Parse([]byte(`{"sections":[{"id":"secret","mods":[{"id":"legacy","author":"A\u200bl_ice"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if err = h.Store.ReplaceCatalog(context.Background(), bundle); err != nil {
		t.Fatal(err)
	}
	alice, _ := publishingToken(t, h, issuer, "Alice", "alice-id", "story")
	if w := publishRequest(t, h, alice, "story", "fake_legacy", "1", "bytes"); w.Code != 409 || !strings.Contains(w.Body.String(), "author_name_taken") {
		t.Fatal(w.Code, w.Body.String())
	}
	admin, _ := adminToken(t, h, issuer)
	owner, _ := publishingToken(t, h, issuer, "Administrator", "another-owner", "story")
	if w := publishRequest(t, h, owner, "story", "owned", "1", "one"); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	// The administrator's nickname collides, but this update keeps the
	// original owner's credit. Publishing the administrator's own mod fails.
	if w := publishRequest(t, h, admin, "story", "owned", "2", "two"); w.Code != 201 {
		t.Fatal("admin update refused", w.Code, w.Body.String())
	}
	if w := publishRequest(t, h, admin, "story", "admin_own", "1", "bytes"); w.Code != 409 || !strings.Contains(w.Body.String(), "author_name_taken") {
		t.Fatal("admin own mod bypassed nickname check", w.Code, w.Body.String())
	}
	if w := publishRequest(t, h, admin, "secret", "legacy", "1", "bytes"); w.Code != 201 {
		t.Fatal("admin legacy update refused", w.Code, w.Body.String())
	}
	// The server compares legacy names without imposing new-name validation.
	legacy, _ := publishingToken(t, h, issuer, "Old 😀 author", "old-id", "story")
	if w := publishRequest(t, h, legacy, "story", "old_key", "1", "bytes"); w.Code != 201 {
		t.Fatal("legacy key was validated as a new nickname", w.Code, w.Body.String())
	}
}

func TestRenamePublishedAuthorSurvivesRestartAndReconciliation(t *testing.T) {
	h, issuer, archives := publishingFixture(t)
	directory := t.TempDir()
	r, err := repository.New(directory, archives, h.Files, h.Store)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	h.Repository = r
	alice, _ := publishingToken(t, h, issuer, "Alice", "alice-id", "story")
	bob, _ := publishingToken(t, h, issuer, "Bob", "bob-id", "story")
	archive := func(id, version string) string {
		var b bytes.Buffer
		z := zip.NewWriter(&b)
		f, err := z.Create("manifest.json")
		if err != nil {
			t.Fatal(err)
		}
		data, _ := json.Marshal(map[string]string{"id": id, "version": version, "author": "Manifest Credit"})
		if _, err = f.Write(data); err != nil {
			t.Fatal(err)
		}
		if err = z.Close(); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	for _, version := range []string{"1", "2"} {
		if w := publishRequest(t, h, alice, "story", "renamed", version, archive("renamed", version)); w.Code != 201 || !strings.Contains(w.Body.String(), `"storage_saved":true`) {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	if w := publishRequest(t, h, bob, "story", "bob_mod", "1", archive("bob_mod", "1")); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	ctx := context.Background()
	// Establish repository_entries before the rename as well as sidecars.
	for n := 0; n < 2; n++ {
		if err = r.Scan(ctx); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(directory, "story", "renamed", "1", ".release.json")
	before, _ := os.ReadFile(path)
	if _, err = repository.RenameAuthor(ctx, h.Store, directory, "alice-id", "B0b", false); err != store.ErrAuthorName {
		t.Fatal("conflict accepted", err)
	}
	if _, err = repository.RenameAuthor(ctx, h.Store, directory, "alice-id", "New Alice", true); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("dry run changed sidecar")
	}
	current, _ := h.Store.Catalog(ctx, []string{"*"})
	if !strings.Contains(string(current.Mods[1]), "Alice") && !strings.Contains(string(current.Mods[0]), "Alice") {
		t.Fatal("dry run changed catalog")
	}
	mods, err := repository.RenameAuthor(ctx, h.Store, directory, "alice-id", "New Alice", false)
	if err != nil || len(mods) != 1 || mods[0] != "renamed" {
		t.Fatal(mods, err)
	}
	for _, version := range []string{"1", "2"} {
		data, err := os.ReadFile(filepath.Join(directory, "story", "renamed", version, ".release.json"))
		if err != nil || !strings.Contains(string(data), `"author":"New Alice"`) {
			t.Fatal("historical sidecar unchanged", string(data), err)
		}
	}
	if err = r.Close(); err != nil {
		t.Fatal(err)
	}
	if err = h.Store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := store.Open(filepath.Join(archives, "keys.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	r2, err := repository.New(directory, archives, h.Files, reopened)
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Close()
	for n := 0; n < 2; n++ {
		if err = r2.Scan(ctx); err != nil {
			t.Fatal(err)
		}
	}
	assertName := func(s *store.Store) {
		t.Helper()
		current, err := s.Catalog(ctx, []string{"*"})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, raw := range current.Mods {
			var m struct{ ID, Author string }
			_ = json.Unmarshal(raw, &m)
			if m.ID == "renamed" {
				found = true
				if m.Author != "New Alice" {
					t.Fatal("old nickname resurrected", string(raw))
				}
			}
		}
		if !found {
			t.Fatal("renamed mod disappeared")
		}
	}
	assertName(reopened)
	// Rebuilding a fresh database forces metadata to come from sidecars,
	// proving the manifest inside the immutable ZIP cannot resurrect X.
	fresh, err := store.Open(filepath.Join(t.TempDir(), "fresh.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	r3, err := repository.New(directory, archives, h.Files, fresh)
	if err != nil {
		t.Fatal(err)
	}
	defer r3.Close()
	for n := 0; n < 2; n++ {
		if err = r3.Scan(ctx); err != nil {
			t.Fatal(err)
		}
	}
	assertName(fresh)
}
