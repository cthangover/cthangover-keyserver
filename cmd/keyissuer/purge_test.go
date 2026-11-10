package main

import (
	"bytes"
	"cthangover/keyserver/internal/localfiles"
	"cthangover/keyserver/internal/ticket"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var purgeNow = time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)

// writeKey stores a key the way keyissuer does: bearer, registration and,
// when withProfile, the GUI's renewal profile with the nickname.
func writeKey(t *testing.T, i ticket.Issuer, path string, issued time.Time, expires time.Time, withProfile bool) {
	t.Helper()
	var exp int64
	if !expires.IsZero() {
		exp = expires.Unix()
	}
	token, r, err := ticket.Issue(i, "nick-"+filepath.Base(path), []string{"story"}, issued, exp)
	if err != nil {
		t.Fatal(err)
	}
	if err = localfiles.WriteJSON(path+recordSuffix, r); err != nil {
		t.Fatal(err)
	}
	if err = localfiles.WriteNew(path, []byte(token+"\n")); err != nil {
		t.Fatal(err)
	}
	if withProfile {
		writeProfile(t, path+profileSuffix, expires)
	}
}

func writeProfile(t *testing.T, path string, expires time.Time) {
	t.Helper()
	at := ""
	if !expires.IsZero() {
		at = expires.Format(time.RFC3339)
	}
	b, _ := json.Marshal(map[string]any{"format": "cthangover-keyissuer-user-v1", "user": "nick", "can_publish": false,
		"is_admin": false, "author_id": "", "sections": []string{"story"}, "expires_at": at})
	if err := localfiles.WriteNew(path, b); err != nil {
		t.Fatal(err)
	}
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func TestPurgeExpiredKeepsGraceAndDeletesOldKeys(t *testing.T) {
	i, s, err := ticket.Generate("test")
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := ticket.Generate("test")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	day := 24 * time.Hour
	issued := purgeNow.Add(-200 * day)
	old := filepath.Join(dir, "old.token")
	nested := filepath.Join(dir, "2026", "nested.token")
	grace := filepath.Join(dir, "grace.token")
	permanent := filepath.Join(dir, "permanent.token")
	active := filepath.Join(dir, "active.token")
	foreign := filepath.Join(dir, "foreign.token")
	norecord := filepath.Join(dir, "norecord.token")
	writeKey(t, i, old, issued, purgeNow.Add(-40*day), true)
	writeKey(t, i, nested, issued, purgeNow.Add(-31*day), false)
	writeKey(t, i, grace, issued, purgeNow.Add(-10*day), true)
	writeKey(t, i, permanent, issued, time.Time{}, true)
	writeKey(t, i, active, issued, purgeNow.Add(100*day), true)
	writeKey(t, other, foreign, issued, purgeNow.Add(-40*day), false)
	writeKey(t, i, norecord, issued, purgeNow.Add(-40*day), false)
	if err = os.Remove(norecord + recordSuffix); err != nil {
		t.Fatal(err)
	}
	orphanOld := filepath.Join(dir, "orphan-old.token")
	orphanPermanent := filepath.Join(dir, "orphan-permanent.token")
	writeProfile(t, orphanOld+profileSuffix, purgeNow.Add(-40*day))
	writeProfile(t, orphanPermanent+profileSuffix, time.Time{})
	unrelated := filepath.Join(dir, "notes.txt")
	if err = os.WriteFile(unrelated, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}

	// A dry run reports the same decisions and touches nothing.
	var out bytes.Buffer
	dry, err := purgeExpired(dir, s, DefaultPurgeGrace, purgeNow, true, &out)
	if err != nil {
		t.Fatal(err)
	}
	if dry.Deleted != 3 || !exists(old) || !exists(old+profileSuffix) || !exists(orphanOld+profileSuffix) {
		t.Fatalf("dry run deleted files or miscounted: %+v\n%s", dry, out.String())
	}

	out.Reset()
	report, err := purgeExpired(dir, s, DefaultPurgeGrace, purgeNow, false, &out)
	if err != nil {
		t.Fatal(err)
	}
	want := purgeReport{Deleted: 3, Active: 2, Permanent: 2, Unknown: 2}
	if report != want {
		t.Fatalf("report %+v, want %+v\n%s", report, want, out.String())
	}
	for _, gone := range []string{old, old + recordSuffix, old + profileSuffix, nested, nested + recordSuffix, orphanOld + profileSuffix} {
		if exists(gone) {
			t.Fatalf("%s survived", gone)
		}
	}
	for _, kept := range []string{grace, grace + profileSuffix, permanent, permanent + profileSuffix, active, active + recordSuffix,
		foreign, foreign + recordSuffix, norecord, orphanPermanent + profileSuffix, unrelated} {
		if !exists(kept) {
			t.Fatalf("%s deleted", kept)
		}
	}
	if !strings.Contains(out.String(), "expiry unknown") {
		t.Fatalf("unknown keys not reported:\n%s", out.String())
	}

	// Past the grace period the remaining dated key goes too; nothing else changes.
	report, err = purgeExpired(dir, s, DefaultPurgeGrace, purgeNow.Add(25*day), false, &bytes.Buffer{})
	if err != nil || report.Deleted != 1 || exists(grace) || exists(grace+profileSuffix) || !exists(active) {
		t.Fatalf("grace key not purged later: %+v %v", report, err)
	}
}

func TestPurgeExpiredDoesNotFollowLinks(t *testing.T) {
	i, s, err := ticket.Generate("test")
	if err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	target := filepath.Join(outside, "expired.token")
	writeKey(t, i, target, purgeNow.Add(-200*24*time.Hour), purgeNow.Add(-40*24*time.Hour), true)
	dir := t.TempDir()
	if err = os.Symlink(outside, filepath.Join(dir, "linked")); err != nil {
		t.Skip("symbolic links unavailable:", err)
	}
	report, err := purgeExpired(dir, s, DefaultPurgeGrace, purgeNow, false, &bytes.Buffer{})
	if err != nil || report.Deleted != 0 || !exists(target) || !exists(target+profileSuffix) {
		t.Fatalf("purge followed a link: %+v %v", report, err)
	}
}

func TestPurgeExpiredCommand(t *testing.T) {
	dir := t.TempDir()
	keys := filepath.Join(dir, "keys")
	private := filepath.Join(dir, "private")
	if err := run([]string{"init", "--out", keys, "--audience", "test"}); err != nil {
		t.Fatal(err)
	}
	expires := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	token := filepath.Join(private, "alice.token")
	if err := run([]string{"issue", "--issuer", filepath.Join(keys, "issuer.json"), "--user", "alice", "--sections", "story", "--expires", expires, "--out", token}); err != nil {
		t.Fatal(err)
	}
	server := filepath.Join(keys, "server.json")
	if err := run([]string{"purge-expired", "--dir", private, "--keys", server}); err != nil {
		t.Fatal(err)
	}
	if !exists(token) {
		t.Fatal("an active key was purged")
	}
	if err := run([]string{"purge-expired", "--dir", private, "--keys", server, "--grace-days", "-1"}); err == nil {
		t.Fatal("negative grace accepted")
	}
	if err := run([]string{"purge-expired", "--dir", filepath.Join(dir, "missing"), "--keys", server}); err == nil {
		t.Fatal("missing folder accepted")
	}
}
