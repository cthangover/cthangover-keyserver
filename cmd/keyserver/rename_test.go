package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"cthangover/keyserver/internal/catalog"
	"cthangover/keyserver/internal/store"
)

func TestRenameAuthorCommand(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "keys.db")
	storage := filepath.Join(dir, "mods")
	if err := os.Mkdir(storage, 0700); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	bundle, err := catalog.Parse([]byte(`{"sections":[{"id":"story","mods":[{"id":"one","author":"Alice"},{"id":"two","author":"Bob"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if err = st.ReplaceCatalog(context.Background(), bundle); err != nil {
		t.Fatal(err)
	}
	if err = st.AssignAuthor(context.Background(), "one", "alice-id"); err != nil {
		t.Fatal(err)
	}
	args := []string{"rename-author", "--db", db, "--storage-root", storage, "--author-id", "alice-id", "--name", "New Alice"}
	if err = run(append(args, "--dry-run")); err != nil {
		t.Fatal(err)
	}
	name := func() string {
		t.Helper()
		c, err := st.Catalog(context.Background(), []string{"*"})
		if err != nil {
			t.Fatal(err)
		}
		for _, raw := range c.Mods {
			var m struct{ ID, Author string }
			_ = json.Unmarshal(raw, &m)
			if m.ID == "one" {
				return m.Author
			}
		}
		t.Fatal("mod missing")
		return ""
	}
	if name() != "Alice" {
		t.Fatal("dry run changed database")
	}
	if err = run(args); err != nil || name() != "New Alice" {
		t.Fatal("rename command failed", err)
	}
	for _, invalid := range []string{"B0b", "Аlice", "A\u200bB"} {
		bad := append([]string(nil), args...)
		bad[len(bad)-1] = invalid
		if err = run(bad); err == nil || name() != "New Alice" {
			t.Fatal("conflict or invalid name accepted", invalid, err)
		}
	}
}

func TestRenameAuthorWithoutModsIsNoOp(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "keys.db")
	storage := filepath.Join(dir, "storage-not-created")
	for _, dry := range []bool{false, true} {
		args := []string{"rename-author", "--db", db, "--storage-root", storage, "--author-id", "new-author", "--name", "New Alice"}
		if dry {
			args = append(args, "--dry-run")
		}
		output, err := os.CreateTemp(t.TempDir(), "stdout")
		if err != nil {
			t.Fatal(err)
		}
		old := os.Stdout
		os.Stdout = output
		err = run(args)
		os.Stdout = old
		output.Close()
		data, readErr := os.ReadFile(output.Name())
		if err != nil || readErr != nil || string(data) != "No mods owned by author new-author; nothing to rename.\n" {
			t.Fatal("no-op rename failed", string(data), err, readErr)
		}
		if _, err = os.Stat(storage); !os.IsNotExist(err) {
			t.Fatal("no-op rename touched storage", err)
		}
	}
	for _, name := range []string{"a", "Аlice", "a\u200bb"} {
		if err := run([]string{"rename-author", "--db", db, "--storage-root", storage, "--author-id", "new-author", "--name", name}); err == nil {
			t.Fatal("no-op rename skipped nickname validation", name)
		}
	}
}
