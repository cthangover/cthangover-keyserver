package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cthangover/keyserver/internal/catalog"
	"cthangover/keyserver/internal/ticket"
)

func TestAuthorConsentMigrationReceiptsAndRetention(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "keys.db")
	// An existing schema-5 registry upgrades in place without losing its keys.
	legacy, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = legacy.Exec(`PRAGMA user_version=5`); err != nil {
		t.Fatal(err)
	}
	legacy.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.Close() }()
	var version int
	if err = s.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != 7 {
		t.Fatal(version, err)
	}
	now := time.Date(2026, 11, 9, 14, 15, 16, 0, time.FixedZone("test", 2*60*60))
	claims := ticket.Claims{ID: strings.Repeat("a", 64), IssuedAt: now.Unix(), AuthorID: "author", User: "Original", Sections: []string{"story"}}
	// The existing signing fixtures import a real ticket so the acceptance cannot
	// be obtained with a revoked or unregistered token hash.
	issuer, _, err := ticket.Generate("consent-test")
	if err != nil {
		t.Fatal(err)
	}
	_, record, err := ticket.IssueForAuthor(issuer, claims.User, claims.AuthorID, claims.Sections, now, 0)
	if err != nil {
		t.Fatal(err)
	}
	claims.Audience = issuer.Audience
	if err = s.Import(ctx, record); err != nil {
		t.Fatal(err)
	}
	if err = s.AcceptAuthorConsent(ctx, claims, record.TokenHash, "v1", now); err != nil {
		t.Fatal(err)
	}
	claims.User = "Renamed"
	if err = s.AcceptAuthorConsent(ctx, claims, record.TokenHash, "v1", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	var name, accepted string
	var withdrawn sql.NullString
	if err = s.db.QueryRow(`SELECT author_name,accepted_at,withdrawn_at FROM author_consents WHERE author_id='author' AND version='v1'`).Scan(&name, &accepted, &withdrawn); err != nil || name != "Original" || accepted != "2026-11-09T12:15:16Z" || withdrawn.Valid {
		t.Fatal(name, accepted, withdrawn, err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := s.AuthorConsentAccepted(ctx, "author", "v1"); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if ok, err := s.AuthorConsentAccepted(ctx, "author", "v2"); err != nil || ok {
		t.Fatal(ok, err)
	}
	if err = s.WithdrawAuthorConsent(ctx, "author", now.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err = s.WithdrawAuthorConsent(ctx, "author", now.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.AuthorConsentAccepted(ctx, "author", "v1"); err != nil || ok {
		t.Fatal(ok, err)
	}
	if err = s.AcceptAuthorConsent(ctx, claims, record.TokenHash, "v1", now.Add(4*time.Hour)); err != nil {
		t.Fatal(err)
	}
	var count int
	if err = s.db.QueryRow(`SELECT COUNT(*) FROM author_consent_history WHERE author_name='Original' AND accepted_at='2026-11-09T12:15:16Z' AND withdrawn_at='2026-11-09T14:15:16Z'`).Scan(&count); err != nil || count != 1 {
		t.Fatal(count, err)
	}
	if err = s.Cleanup(ctx, now.Add(365*24*time.Hour+2*time.Hour-time.Second)); err != nil {
		t.Fatal(err)
	}
	if err = s.db.QueryRow(`SELECT COUNT(*) FROM author_consent_history`).Scan(&count); err != nil || count != 1 {
		t.Fatal(count, err)
	}
	if err = s.Cleanup(ctx, now.Add(365*24*time.Hour+2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err = s.db.QueryRow(`SELECT COUNT(*) FROM author_consent_history`).Scan(&count); err != nil || count != 0 {
		t.Fatal(count, err)
	}
	if ok, err := s.AuthorConsentAccepted(ctx, "author", "v1"); err != nil || !ok {
		t.Fatal("active consent expired", ok, err)
	}
	if err = s.WithdrawAuthorConsent(ctx, "author", now.Add(5*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err = s.Cleanup(ctx, now.Add(365*24*time.Hour+5*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err = s.db.QueryRow(`SELECT COUNT(*) FROM author_consents`).Scan(&count); err != nil || count != 0 {
		t.Fatal(count, err)
	}
	if err = s.WithdrawAuthorConsent(ctx, "unknown", now); err == nil {
		t.Fatal("unknown author accepted")
	}
}

func TestAuthorConsentRejectsRevokedKeyAndProtectsCommit(t *testing.T) {
	s := dbForTest(t)
	ctx := context.Background()
	now := time.Now()
	issuer, _, err := ticket.Generate("consent-test")
	if err != nil {
		t.Fatal(err)
	}
	_, record, err := ticket.IssueForAuthor(issuer, "Author", "author", []string{"story"}, now, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Import(ctx, record); err != nil {
		t.Fatal(err)
	}
	claims := ticket.Claims{ID: strings.Repeat("a", 64), IssuedAt: now.Unix(), AuthorID: "author", User: "Author", Audience: issuer.Audience, Sections: []string{"story"}}
	// Even a direct commit cannot bypass the current consent requirement.
	err = s.Publish(ctx, claims, record.TokenHash, "story", "missing", nil, catalog.File{}, "", nil, now, "v1")
	if !errors.Is(err, ErrAuthorConsent) {
		t.Fatal(err)
	}
	if err = s.AcceptAuthorConsent(ctx, claims, record.TokenHash, "v1", now); err != nil {
		t.Fatal(err)
	}
	if err = s.WithdrawAuthorConsent(ctx, "author", now); err != nil {
		t.Fatal(err)
	}
	err = s.Publish(ctx, claims, record.TokenHash, "story", "withdrawn", nil, catalog.File{}, "", nil, now, "v1")
	if !errors.Is(err, ErrAuthorConsent) {
		t.Fatal(err)
	}
	if err = s.Revoke(ctx, record.TokenHash, now); err != nil {
		t.Fatal(err)
	}
	if err = s.AcceptAuthorConsent(ctx, claims, record.TokenHash, "v1", now); !errors.Is(err, ErrRevoked) {
		t.Fatal(err)
	}
	var count int
	if err = s.db.QueryRow(`SELECT COUNT(*) FROM author_consent_history`).Scan(&count); err != nil || count != 0 {
		t.Fatal("revoked acceptance archived receipt", count, err)
	}
}
