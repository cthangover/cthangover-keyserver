package repository

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenameSourceFolderAndRollbackOnSidecarFailure(t *testing.T) {
	r, s, source, archives := fixture(t)
	for _, version := range []string{"1", "2"} {
		base := filepath.Join(source, "story", "mod_a", version)
		put(t, filepath.Join(base, "manifest.json"), `{"id":"mod_a","version":"`+version+`","author":"Alice"}`)
	}
	put(t, filepath.Join(source, "story", "mod_a", ".owner.json"), `{"author_id":"alice-id"}`)
	scan(t, r)
	first := filepath.Join(source, "story", "mod_a", "1", ".release.json")
	second := filepath.Join(source, "story", "mod_a", "2", ".release.json")
	// A pre-existing staging file must not be removed or overwritten. Failure
	// on the second version must undo the newly created first sidecar as well.
	put(t, second+".filepart", "external staging file")
	if _, err := RenameAuthor(context.Background(), s, source, "alice-id", "New Alice", false); err == nil {
		t.Fatal("sidecar failure ignored")
	}
	if _, err := os.Stat(first); !os.IsNotExist(err) {
		t.Fatal("rollback left a new sidecar", err)
	}
	staging, err := os.ReadFile(second + ".filepart")
	if err != nil || string(staging) != "external staging file" {
		t.Fatal("staging file overwritten", err)
	}
	current, err := s.Catalog(context.Background(), []string{"*"})
	if err != nil || len(current.Mods) != 1 || strings.Contains(string(current.Mods[0]), "New Alice") {
		t.Fatal("failed rename changed database", current, err)
	}
	if err = os.Remove(second + ".filepart"); err != nil {
		t.Fatal(err)
	}
	if _, err = RenameAuthor(context.Background(), s, source, "alice-id", " New Alice ", true); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(first); !os.IsNotExist(err) {
		t.Fatal("dry run created a sidecar", err)
	}
	if _, err = RenameAuthor(context.Background(), s, source, "alice-id", " New Alice ", false); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{first, second} {
		data, err := os.ReadFile(path)
		if err != nil || !bytes.Contains(data, []byte(`"author":"New Alice"`)) {
			t.Fatal(string(data), err)
		}
	}
	// Drop the scanner's prepared-release cache and force a filesystem scan.
	fresh, err := New(source, archives, r.archives, s)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	scan(t, fresh)
	current, err = s.Catalog(context.Background(), []string{"*"})
	if err != nil || len(current.Mods) != 1 || !strings.Contains(string(current.Mods[0]), `"author":"New Alice"`) {
		t.Fatal("manifest restored old author", current, err)
	}
}
