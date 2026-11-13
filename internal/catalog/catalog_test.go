package catalog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSourceValidation(t *testing.T) {
	for _, raw := range []string{`{"sections":[{"id":"a","mods":[{"id":"mod"}]}]}`, `{"sections":[{"id":"a","mods":[{"id":"mod"}]},{"id":"b","mods":[{"id":"mod"}]}]}`} {
		if _, err := Parse([]byte(raw)); err != nil {
			t.Fatal(err)
		}
	}
	for _, raw := range []string{`{"sections":[{"id":"a"},{"id":"a"}]}`, `{"sections":[{"id":"a","mods":[{"name":"no ID"}]}]}`, `{"sections":[{"id":"a","mods":[{"id":"mod","version":"1"}]},{"id":"b","mods":[{"id":"mod","version":"2"}]}]}`, `{"sections":[{"id":"../hidden"}]}`, `{"sections":[{"id":"a","mods":[{"id":"mod"},{"id":"mod"}]}]}`, `{"sections":[{"id":"a","mods":[{"id":"mod","downloads":[{"urls":["https://static/file.zip"]}]}]}]}`} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Fatalf("invalid source accepted: %s", raw)
		}
	}
}
func TestFileTraversalAndHashMismatch(t *testing.T) {
	hash := strings.Repeat("0", 64)
	for _, p := range []string{"../outside.7z", "/absolute.7z", `C:\\private.7z`, `folder\\archive.7z`} {
		source := `{"files":[{"id":"f","path":"` + p + `","sha256":"` + hash + `"}],"sections":[]}`
		if _, err := Parse([]byte(source)); err == nil {
			t.Fatal("unsafe path accepted")
		}
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "archive.7z"), []byte("wrong bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	source := `{"files":[{"id":"f","path":"archive.7z","sha256":"` + hash + `"}],"sections":[]}`
	bundle, err := Parse([]byte(source))
	if err != nil {
		t.Fatal(err)
	}
	if err = VerifyFiles(dir, &bundle); err == nil {
		t.Fatal("incorrect archive hash accepted")
	}
}

func TestImportedArchiveSizeLimit(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "big.zip"))
	if err != nil {
		t.Fatal(err)
	}
	// Sparse file: the size check runs before any byte is hashed.
	if err = f.Truncate(MaxArchiveBytes + 1); err != nil {
		t.Fatal(err)
	}
	f.Close()
	bundle := Bundle{Files: []File{{ID: "big", Path: "big.zip", Name: "big.zip", SHA256: strings.Repeat("0", 64)}}}
	if err = VerifyFiles(dir, &bundle); err == nil || !strings.Contains(err.Error(), "200 MiB") {
		t.Fatalf("oversized archive accepted: %v", err)
	}
}

func TestImportedCategoriesUseOpenCodesAndExactTypes(t *testing.T) {
	for _, field := range []string{`["RPG","Weap ons! 世界"]`, `"weapons"`, `[false]`, `[null]`, `["line\nfeed"]`} {
		raw := `{"sections":[{"id":"a","mods":[{"id":"mod","categories":` + field + `}]}]}`
		_, err := Parse([]byte(raw))
		if field == `["RPG","Weap ons! 世界"]` && err != nil {
			t.Fatal(err)
		}
		if field != `["RPG","Weap ons! 世界"]` && (err == nil || !strings.Contains(err.Error(), "categories")) {
			t.Fatalf("JSON type/server input limit was not enforced: %s, %v", field, err)
		}
	}
}
