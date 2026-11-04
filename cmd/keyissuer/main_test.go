package main

import (
	"cthangover/keyserver/internal/localfiles"
	"cthangover/keyserver/internal/ticket"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestManualOfflineIssue(t *testing.T) {
	dir := t.TempDir()
	keys := filepath.Join(dir, "keys")
	out := filepath.Join(dir, "alice.token")
	if err := run([]string{"init", "--out", keys, "--audience", "test"}); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"init", "--out", keys}); err == nil {
		t.Fatal("keys overwritten")
	}
	if err := run([]string{"issue", "--issuer", filepath.Join(keys, "issuer.json"), "--user", "alice", "--sections", "story,rpg", "--out", out}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := ticket.Decode(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	var s ticket.Server
	var rec ticket.Record
	if err = localfiles.ReadJSON(filepath.Join(keys, "server.json"), &s); err != nil {
		t.Fatal(err)
	}
	if err = localfiles.ReadJSON(out+".record.json", &rec); err != nil {
		t.Fatal(err)
	}
	claims, err := ticket.Open(s, rec, raw, time.Now())
	if err != nil || len(claims.Sections) != 2 {
		t.Fatal("offline issue failed")
	}
	if err = run([]string{"serve"}); err == nil {
		t.Fatal("issuer exposes service")
	}
}
