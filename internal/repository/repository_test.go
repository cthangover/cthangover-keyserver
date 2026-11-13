package repository

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cthangover/keyserver/internal/store"
	"cthangover/keyserver/internal/ticket"
)

func fixture(t *testing.T) (*Repository, *store.Store, string, string) {
	t.Helper()
	base := t.TempDir()
	source := filepath.Join(base, "storage")
	archives := filepath.Join(base, "archives")
	if err := os.MkdirAll(archives, 0700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(archives)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	s, err := store.Open(filepath.Join(base, "keys.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	r, err := New(source, archives, root, s)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r, s, source, archives
}
func put(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
}
func scan(t *testing.T, r *Repository) {
	t.Helper()
	if err := r.Scan(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := r.Scan(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestFoldersCreateCatalogVersionsAndImmutableSnapshots(t *testing.T) {
	r, s, source, archives := fixture(t)
	directory := filepath.Join(source, "rpg_story", "my_mod", "1.0.0")
	put(t, filepath.Join(directory, "manifest.json"), `{"id":"my_mod","version":"1.0.0","name":"A mod","author":"Alice"}`)
	put(t, filepath.Join(directory, "data.txt"), "original")
	put(t, filepath.Join(directory, ".git", "private"), "secret")
	put(t, filepath.Join(source, "rpg_story", "my_mod", ".owner.json"), `{"author_id":"alice-id"}`)
	if err := r.Scan(context.Background()); err != nil {
		t.Fatal(err)
	}
	empty, err := s.Catalog(context.Background(), []string{"rpg_*"})
	if err != nil || len(empty.Mods) != 0 {
		t.Fatal("unstable release published", err)
	}
	scan(t, r)
	first, err := s.Catalog(context.Background(), []string{"rpg_*"})
	if err != nil || len(first.Mods) != 1 {
		t.Fatal(first, err)
	}
	var entry struct {
		Name      string `json:"name"`
		AuthorID  string `json:"author_id"`
		Version   string `json:"version"`
		Downloads []struct {
			FileIDs []string `json:"file_ids"`
			Hash    string   `json:"archive_sha256"`
			Install string   `json:"install_sha256"`
		} `json:"downloads"`
	}
	if err = json.Unmarshal(first.Mods[0], &entry); err != nil || entry.AuthorID != "alice-id" || entry.Name != "A mod" {
		t.Fatal(entry, err)
	}
	snapshot := filepath.Join(archives, "snapshots", entry.Downloads[0].Hash+".zip")
	oldBytes, err := os.ReadFile(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	zipReader, err := zip.NewReader(bytes.NewReader(oldBytes), int64(len(oldBytes)))
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range zipReader.File {
		if strings.Contains(file.Name, ".git") {
			t.Fatal("hidden files leaked")
		}
	}
	sum := sha256.Sum256(oldBytes)
	if hex.EncodeToString(sum[:]) != entry.Downloads[0].Hash || len(entry.Downloads[0].Install) != 64 {
		t.Fatal("missing/mismatched checksums")
	}
	put(t, filepath.Join(source, "rpg_story", "my_mod", "1.10.0", "manifest.json"), `{"id":"my_mod","version":"1.10.0","author":"Alice"}`)
	put(t, filepath.Join(source, "rpg_story", "my_mod", "1.2.0", "manifest.json"), `{"id":"my_mod","version":"1.2.0","author":"Alice"}`)
	scan(t, r)
	next, _ := s.Catalog(context.Background(), []string{"*"})
	_ = json.Unmarshal(next.Mods[0], &entry)
	if entry.Version != "1.10.0" || len(entry.Downloads) != 3 {
		t.Fatal("version ordering", entry)
	}
	if err = os.RemoveAll(directory); err != nil {
		t.Fatal(err)
	}
	scan(t, r)
	next, _ = s.Catalog(context.Background(), []string{"*"})
	_ = json.Unmarshal(next.Mods[0], &entry)
	if len(entry.Downloads) != 2 {
		t.Fatal("removed version remains current", entry)
	}
	unchanged, err := os.ReadFile(snapshot)
	if err != nil || !bytes.Equal(oldBytes, unchanged) {
		t.Fatal("old download bytes lost", err)
	}
}

func TestIncompleteMismatchedAndDuplicateModsKeepPreviousCatalog(t *testing.T) {
	r, s, source, _ := fixture(t)
	directory := filepath.Join(source, "section", "mod_a", "1")
	put(t, filepath.Join(directory, "manifest.json"), `{"id":"mod_a","version":"1"}`)
	scan(t, r)
	put(t, filepath.Join(source, "section", "mod_a", "2", "manifest.json"), `{"id":"someone_else","version":"2"}`)
	_ = r.Scan(context.Background())
	if err := r.Scan(context.Background()); err == nil {
		t.Fatal("mismatched manifest accepted")
	}
	before, _ := s.Catalog(context.Background(), []string{"*"})
	if len(before.Mods) != 1 || strings.Contains(string(before.Mods[0]), `"version":"2"`) {
		t.Fatal("bad upload replaced catalog")
	}
	put(t, filepath.Join(source, "other", "mod_a", "1", "manifest.json"), `{"id":"mod_a","version":"1"}`)
	if err := r.Scan(context.Background()); err == nil {
		t.Fatal("duplicate mod ID accepted")
	}
	after, _ := s.Catalog(context.Background(), []string{"*"})
	if len(after.Mods) != 1 {
		t.Fatal("duplicate erased existing mod")
	}
}

func TestEmptySectionsAndOverlappingRoots(t *testing.T) {
	r, s, source, archives := fixture(t)
	if err := r.CreateSection("empty"); err != nil {
		t.Fatal(err)
	}
	scan(t, r)
	sections, err := s.Sections(context.Background(), ticket.Claims{Sections: []string{"*"}})
	if err != nil || len(sections) != 1 || sections[0] != "empty" {
		t.Fatal(sections, err)
	}
	if err = r.CreateSection("bad/*"); err == nil {
		t.Fatal("unsafe section accepted")
	}
	if _, err = New(source, source, r.archives, s); err == nil {
		t.Fatal("overlapping roots accepted")
	}
	if _, err = New(filepath.Join(archives, "nested"), archives, r.archives, s); err == nil {
		t.Fatal("nested roots accepted")
	}
}

func TestReadyZipAndEmptySectionRemoval(t *testing.T) {
	r, s, source, _ := fixture(t)
	directory := filepath.Join(source, "zip_section", "zip_mod", "1")
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	file, err := os.Create(filepath.Join(directory, "package.zip"))
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(file)
	entry, err := zw.Create("manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = entry.Write([]byte(`{"id":"zip_mod","version":"1","name":"Ready ZIP"}`)); err != nil {
		t.Fatal(err)
	}
	if err = zw.Close(); err != nil {
		t.Fatal(err)
	}
	file.Close()
	scan(t, r)
	result, err := s.Catalog(context.Background(), []string{"zip_*"})
	if err != nil || len(result.Mods) != 1 || !strings.Contains(string(result.Mods[0]), "Ready ZIP") {
		t.Fatal(result, err)
	}
	if err = r.CreateSection("empty_remove"); err != nil {
		t.Fatal(err)
	}
	scan(t, r)
	if err = os.Remove(filepath.Join(source, "empty_remove")); err != nil {
		t.Fatal(err)
	}
	scan(t, r)
	sections, err := s.Sections(context.Background(), ticket.Claims{Sections: []string{"*"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, section := range sections {
		if section == "empty_remove" {
			t.Fatal("removed empty directory remains in registry")
		}
	}
}

func TestReleaseCategoriesFromManifest(t *testing.T) {
	for _, categories := range []string{`["RPG","Weap ons! 世界"]`, `"weapons"`, `[true]`, `[null]`, `["line\nfeed"]`} {
		t.Run(categories, func(t *testing.T) {
			r, s, source, _ := fixture(t)
			directory := filepath.Join(source, "rpg_story", "my_mod", "1.0.0")
			put(t, filepath.Join(directory, "manifest.json"), `{"id":"my_mod","version":"1.0.0","categories":`+categories+`}`)
			if err := r.Scan(context.Background()); err != nil {
				t.Fatal(err)
			}
			scanErr := r.Scan(context.Background())
			if categories == `["RPG","Weap ons! 世界"]` && scanErr != nil {
				t.Fatal(scanErr)
			}
			if categories != `["RPG","Weap ons! 世界"]` && (scanErr == nil || !strings.Contains(scanErr.Error(), "manifest.json: categories")) {
				t.Fatalf("missing manifest categories diagnostic: %v", scanErr)
			}
			result, err := s.Catalog(context.Background(), []string{"rpg_*"})
			if err != nil {
				t.Fatal(err)
			}
			if categories == `["RPG","Weap ons! 世界"]` {
				if len(result.Mods) != 1 {
					t.Fatalf("valid release missing: %v", result)
				}
				var entry map[string]json.RawMessage
				if err := json.Unmarshal(result.Mods[0], &entry); err != nil {
					t.Fatal(err)
				}
				if string(entry["categories"]) != categories {
					t.Fatalf("lost categories: %s", result.Mods[0])
				}
			} else if len(result.Mods) != 0 {
				t.Fatalf("malformed release published: %s", result.Mods[0])
			}
		})
	}
}

func TestZipManifestCategoryValidationCannotBeHiddenByMetadata(t *testing.T) {
	r, s, source, _ := fixture(t)
	directory := filepath.Join(source, "zip_section", "zip_mod", "1")
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	file, err := os.Create(filepath.Join(directory, "package.zip"))
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(file)
	entry, err := zw.Create("manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = entry.Write([]byte(`{"id":"zip_mod","version":"1","categories":[false]}`)); err != nil {
		t.Fatal(err)
	}
	if err = zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err = file.Close(); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(directory, ".release.json"), `{"categories":["weapons"]}`)
	if err = r.Scan(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err = r.Scan(context.Background()); err == nil || !strings.Contains(err.Error(), "manifest.json: categories") {
		t.Fatalf("expected archive manifest category error: %v", err)
	}
	result, err := s.Catalog(context.Background(), []string{"zip_*"})
	if err != nil || len(result.Mods) != 0 {
		t.Fatal("invalid ZIP release published", result, err)
	}
}
