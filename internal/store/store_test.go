package store

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cthangover/keyserver/internal/catalog"
	"cthangover/keyserver/internal/ticket"
)

func dbForTest(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "keys.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestArchivePathCannotBeReusedForDifferentBytes(t *testing.T) {
	s := dbForTest(t)
	ctx := context.Background()
	first := catalog.File{ID: "v1", Path: "story.zip", Name: "story.zip", SHA256: "old-hash", Size: 123}
	if err := s.ReplaceCatalog(ctx, catalog.Bundle{Files: []catalog.File{first}}); err != nil {
		t.Fatal(err)
	}
	// Removing the catalog entry does not retire the path: old download grants
	// can still refer to it. A new ID must not give those links different bytes.
	if err := s.ReplaceCatalog(ctx, catalog.Bundle{}); err != nil {
		t.Fatal(err)
	}
	second := first
	second.ID, second.SHA256 = "v2", "new-hash"
	if err := s.ReplaceCatalog(ctx, catalog.Bundle{Files: []catalog.File{second}}); err == nil {
		t.Fatal("new file ID allowed replacement of a historically registered archive path")
	}
	// An alias for identical immutable bytes is safe; a new path is also safe.
	second.SHA256 = first.SHA256
	if err := s.ReplaceCatalog(ctx, catalog.Bundle{Files: []catalog.File{second}}); err != nil {
		t.Fatal(err)
	}
	second.ID, second.Path, second.SHA256 = "v3", "story-v3.zip", "new-hash"
	if err := s.ReplaceCatalog(ctx, catalog.Bundle{Files: []catalog.File{second}}); err != nil {
		t.Fatal(err)
	}
}

func TestSlidingWindowBanPersistenceAndExpiry(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "keys.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 10, 31, 12, 0, 0, 0, time.UTC)
	for n := 0; n < 100; n++ {
		ok, _, err := s.Allow(ctx, "192.0.2.1", now)
		if err != nil || !ok {
			t.Fatalf("request %d: %v %v", n, ok, err)
		}
	}
	ok, ban, err := s.Allow(ctx, "192.0.2.1", now)
	if err != nil || ok || !ban.Equal(now.Add(7*24*time.Hour)) {
		t.Fatalf("101st request: %v %v %v", ok, ban, err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ok, same, err := s.Allow(ctx, "192.0.2.1", now.Add(time.Hour))
	if err != nil || ok || !same.Equal(ban) {
		t.Fatal("ban lost or extended after restart")
	}
	if ok, _, err = s.Allow(ctx, "192.0.2.2", now); err != nil || !ok {
		t.Fatal("other IP blocked")
	}
	if ok, _, err = s.Allow(ctx, "192.0.2.1", ban); err != nil || !ok {
		t.Fatal("ban did not expire at boundary")
	}
	// Requests near a wall-clock minute boundary still share one window.
	for n := 0; n < 100; n++ {
		ok, _, err = s.Allow(ctx, "192.0.2.3", now.Add(59*time.Second))
		if err != nil || !ok {
			t.Fatal(err)
		}
	}
	ok, _, err = s.Allow(ctx, "192.0.2.3", now.Add(60*time.Second))
	if err != nil || ok {
		t.Fatal("fixed-minute boundary bypass")
	}
	// Exactly 60-second-old attempts expire, without needing cleanup.
	for n := 0; n < 100; n++ {
		ok, _, err = s.Allow(ctx, "192.0.2.4", now)
		if err != nil || !ok {
			t.Fatal(err)
		}
	}
	ok, _, err = s.Allow(ctx, "192.0.2.4", now.Add(time.Minute))
	if err != nil || !ok {
		t.Fatal("sliding window expiry failed")
	}
}

func TestConcurrentLimitAcrossDatabaseHandles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys.db")
	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	var accepted, denied, failed atomic.Int32
	var wg sync.WaitGroup
	now := time.Date(2026, 10, 31, 12, 0, 0, 0, time.UTC)
	for n := 0; n < 120; n++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			s := a
			if n%2 == 0 {
				s = b
			}
			ok, _, err := s.Allow(context.Background(), "192.0.2.1", now)
			if err != nil {
				failed.Add(1)
			} else if ok {
				accepted.Add(1)
			} else {
				denied.Add(1)
			}
		}(n)
	}
	wg.Wait()
	if accepted.Load() != 100 || denied.Load() != 20 || failed.Load() != 0 {
		t.Fatalf("accepted=%d denied=%d failed=%d", accepted.Load(), denied.Load(), failed.Load())
	}
}

func TestRevocationCannotBeUndoneByReimport(t *testing.T) {
	s := dbForTest(t)
	ctx := context.Background()
	i, _, err := ticket.Generate("a")
	if err != nil {
		t.Fatal(err)
	}
	_, r, err := ticket.Issue(i, "bob", []string{"a"}, time.Now(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Import(ctx, r); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.Record(ctx, r.TokenHash); err != nil || !ok {
		t.Fatal("record missing")
	}
	if err = s.Revoke(ctx, r.TokenHash, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err = s.Import(ctx, r); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.Record(ctx, r.TokenHash); err != nil || ok {
		t.Fatal("reimport resurrected ticket")
	}
}

func TestUnbanAndCleanup(t *testing.T) {
	s := dbForTest(t)
	ctx := context.Background()
	now := time.Now()
	for n := 0; n < 101; n++ {
		if _, _, err := s.Allow(ctx, "192.0.2.1", now); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Cleanup(ctx, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if ok, _, err := s.Allow(ctx, "192.0.2.1", now.Add(time.Hour)); err != nil || ok {
		t.Fatal("cleanup removed active ban")
	}
	if err := s.Unban(ctx, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if ok, _, err := s.Allow(ctx, "192.0.2.1", now.Add(time.Hour)); err != nil || !ok {
		t.Fatal("manual unblock failed")
	}
	if err := s.Cleanup(ctx, now.Add(8*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
}

func TestGrantsPerTokenAreBounded(t *testing.T) {
	s := dbForTest(t)
	ctx := context.Background()
	issuer, _, err := ticket.Generate("grant-test")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	_, record, err := ticket.Issue(issuer, "Reader", []string{"s"}, now, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Import(ctx, record); err != nil {
		t.Fatal(err)
	}
	var bundle catalog.Bundle
	for n := 0; n < 512; n++ {
		id := fmt.Sprintf("m%03d", n)
		bundle.Files = append(bundle.Files, catalog.File{ID: "f" + id, Path: id + ".zip", Name: id + ".zip", SHA256: strings.Repeat("0", 64), Size: 1})
		bundle.Entries = append(bundle.Entries, catalog.Entry{Section: "s", Kind: "mod", ID: id, Data: []byte(`{"id":"` + id + `","downloads":[{"version":"1","file_ids":["f` + id + `"]}]}`)})
	}
	if err = s.ReplaceCatalog(ctx, bundle); err != nil {
		t.Fatal(err)
	}
	secrets := make([]string, 5)
	for n := range secrets {
		result, err := s.PersonalCatalog(ctx, []string{"s"}, record.TokenHash, now.Add(time.Duration(n+1)*time.Minute), "https://example.test")
		if err != nil {
			t.Fatal(err)
		}
		var mod struct {
			Downloads []struct {
				URLs []string `json:"urls"`
			} `json:"downloads"`
		}
		if err = json.Unmarshal(result.Mods[0], &mod); err != nil {
			t.Fatal(err)
		}
		secrets[n] = strings.TrimPrefix(mod.Downloads[0].URLs[0], "https://example.test/v1/download/")
	}
	var count int
	if err = s.db.QueryRow(`SELECT COUNT(*) FROM download_grants WHERE token_hash=?`, record.TokenHash).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != MaxGrantsPerToken {
		t.Fatalf("grants per token: %d", count)
	}
	if _, found, err := s.Download(ctx, secrets[4], now); err != nil || !found {
		t.Fatal("newest link evicted", err)
	}
	if _, found, err := s.Download(ctx, secrets[0], now); err != nil || found {
		t.Fatal("oldest link survived the bound", err)
	}
}

func TestLimitKeyGroupsIPv6ByPrefix(t *testing.T) {
	for _, tc := range []struct{ ip, want string }{
		{"192.0.2.7", "192.0.2.7"},
		{"::ffff:192.0.2.7", "192.0.2.7"},
		{"2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64"},
		{"2001:db8:1:2::1", "2001:db8:1:2::/64"},
	} {
		if got := LimitKey(netip.MustParseAddr(tc.ip)); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.ip, got, tc.want)
		}
	}
}
