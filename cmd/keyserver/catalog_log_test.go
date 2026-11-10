package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"path/filepath"
	"strings"
	"testing"

	"cthangover/keyserver/internal/catalog"
	"cthangover/keyserver/internal/store"
)

func TestCatalogInventoryLogsSectionsVersionsAndChangesWithoutSecrets(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "catalog.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	entry := catalog.Entry{Section: "stories", Kind: "mod", ID: "story", Data: json.RawMessage(`{"id":"story","version":"2.0.0","description":"private-description","downloads":[{"version":"2.0.0","urls":["https://example.test/secret-link"]},{"version":"1.0.0"}]}`)}
	if err := st.ReplaceCatalog(ctx, catalog.Bundle{Sections: []string{"stories", "empty"}, Entries: []catalog.Entry{entry}}); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	logger := log.New(&output, "", 0)
	inventory := catalogInventoryLog{}
	if err := inventory.write(ctx, st, logger); err != nil {
		t.Fatal(err)
	}
	want := "catalog: 2 sections, 1 mod entries\ncatalog: section \"empty\" (0 mods)\ncatalog: section \"stories\" (1 mods)\ncatalog:   mod \"story\" version=\"2.0.0\" available=[\"1.0.0\" \"2.0.0\"]\n"
	if output.String() != want {
		t.Fatalf("inventory log:\n%s\nwant:\n%s", output.String(), want)
	}
	output.Reset()
	if err := inventory.write(ctx, st, logger); err != nil {
		t.Fatal(err)
	}
	if output.Len() != 0 {
		t.Fatal("unchanged catalog was logged again")
	}
	if err := st.ReplaceCatalog(ctx, catalog.Bundle{Sections: []string{"empty", "stories"}}); err != nil {
		t.Fatal(err)
	}
	if err := inventory.write(ctx, st, logger); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "2 sections, 0 mod entries") || strings.Contains(output.String(), "mod \"story\"") {
		t.Fatalf("removed mod is still in log: %s", output.String())
	}
}

func TestCatalogInventoryLogsEmptyCatalog(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "catalog.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var output bytes.Buffer
	inventory := catalogInventoryLog{}
	if err := inventory.write(context.Background(), st, log.New(&output, "", 0)); err != nil {
		t.Fatal(err)
	}
	if output.String() != "catalog: 0 sections, 0 mod entries\n" {
		t.Fatal(output.String())
	}
}
