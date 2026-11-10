package main

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"cthangover/keyserver/internal/store"
	"cthangover/keyserver/internal/ticket"
)

func TestWithdrawAuthorConsentCommand(t *testing.T) {
	ctx := context.Background()
	db := filepath.Join(t.TempDir(), "keys.db")
	s, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	issuer, key, err := ticket.Generate("consent-cli")
	if err != nil {
		t.Fatal(err)
	}
	token, record, err := ticket.IssueForAuthor(issuer, "Author", "author", []string{"story"}, now, 0)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := ticket.Decode(token)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := ticket.Open(key, record, raw, now)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Import(ctx, record); err != nil {
		t.Fatal(err)
	}
	for _, version := range []string{"v1", "v2"} {
		if err = s.AcceptAuthorConsent(ctx, claims, record.TokenHash, version, now); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	args := []string{"withdraw-author-consent", "--db", db, "--author-id", "author"}
	for n := 0; n < 2; n++ {
		if err = run(args); err != nil {
			t.Fatal(err)
		}
	}
	s, err = store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, version := range []string{"v1", "v2"} {
		if accepted, err := s.AuthorConsentAccepted(ctx, "author", version); err != nil || accepted {
			t.Fatal(version, accepted, err)
		}
	}
	if _, found, err := s.Record(ctx, record.TokenHash); err != nil || !found {
		t.Fatal("withdrawal revoked key", found, err)
	}
	for _, author := range []string{"", "../escape", "unknown"} {
		if err = run([]string{"withdraw-author-consent", "--db", db, "--author-id", author}); err == nil {
			t.Fatal("invalid withdrawal accepted", author)
		}
	}
}

func TestAuthorConsentServeFlags(t *testing.T) {
	for _, args := range [][]string{
		{"serve", "--author-consent-version", "2026-11-09"},
		{"serve", "--author-consent-version", "2026-11-09", "--author-consent-url", "http://example.test/consent"},
		{"serve", "--author-consent-version", "2026-11-09", "--author-consent-url", "https://user:password@example.test/consent"},
		{"serve", "--author-consent-version", "bad version", "--author-consent-url", "https://example.test/consent"},
	} {
		if err := run(args); err == nil {
			t.Fatal("unsafe consent configuration accepted", args)
		}
	}
	if !validConsentVersion("2026-11-09") || validConsentVersion("") || validConsentVersion("x\n") {
		t.Fatal("invalid version validation")
	}
}
