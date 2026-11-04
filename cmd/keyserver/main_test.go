package main

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"cthangover/keyserver/internal/localfiles"
	"cthangover/keyserver/internal/store"
	"cthangover/keyserver/internal/ticket"
)

func TestOfflineIssueImportRevoke(t *testing.T) {
	dir := t.TempDir()
	keys := filepath.Join(dir, "keys")
	tokenPath := filepath.Join(dir, "private", "alice.token")
	dbPath := filepath.Join(dir, "data", "keys.db")
	i, key, err := ticket.Generate("example")
	if err != nil {
		t.Fatal(err)
	}
	token, r, err := ticket.Issue(i, "alice", []string{"story"}, time.Now(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = localfiles.WriteJSON(filepath.Join(keys, "server.json"), key); err != nil {
		t.Fatal(err)
	}
	if err = localfiles.WriteJSON(tokenPath+".record.json", r); err != nil {
		t.Fatal(err)
	}
	if err = localfiles.WriteNew(tokenPath, []byte(token+"\n")); err != nil {
		t.Fatal(err)
	}
	if err = run([]string{"import", "--keys", filepath.Join(keys, "server.json"), "--record", tokenPath + ".record.json", "--db", dbPath}); err != nil {
		t.Fatal(err)
	}
	raw, err := ticket.Decode(token)
	if err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	r, ok, err := s.Record(context.Background(), ticket.Hash(raw))
	if err != nil || !ok {
		t.Fatal("imported ticket missing")
	}
	c, err := ticket.Open(key, r, raw, time.Now())
	if err != nil || c.User != "alice" {
		t.Fatal("issued ticket could not be opened")
	}
	if err = run([]string{"revoke", "--db", dbPath, "--token-file", tokenPath}); err != nil {
		t.Fatal(err)
	}
	if _, ok, err = s.Record(context.Background(), ticket.Hash(raw)); err != nil || ok {
		t.Fatal("CLI revocation failed")
	}
	if err = run([]string{"init", "--out", keys}); err == nil {
		t.Fatal("server exposes offline issuing command")
	}
}

func TestUnsafeServeConfigurationsRejected(t *testing.T) {
	for _, args := range [][]string{
		{"serve", "--listen", "0.0.0.0:8080", "--insecure-local-http"},
		{"serve", "--tls-cert", "cert.pem"},
		{"serve", "--listen", "localhost:8080"},
	} {
		if err := run(args); err == nil {
			t.Fatalf("unsafe server accepted: %v", args)
		}
	}
}
