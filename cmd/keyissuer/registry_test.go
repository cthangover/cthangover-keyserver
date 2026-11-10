package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cthangover/keyserver/internal/authorname"
)

func registryFixture(t *testing.T) (string, string, string) {
	t.Helper()
	dir := t.TempDir()
	keys := filepath.Join(dir, "keys")
	if err := run([]string{"init", "--out", keys, "--audience", "registry-test"}); err != nil {
		t.Fatal(err)
	}
	return dir, filepath.Join(keys, "issuer.json"), filepath.Join(keys, "registry.json")
}

func issueRegistry(t *testing.T, issuer, out, name string, flags ...string) error {
	t.Helper()
	args := []string{"issue", "--issuer", issuer, "--out", out, "--user", name, "--sections", "story"}
	return run(append(args, flags...))
}

func captureIssuer(t *testing.T, args ...string) (string, error) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stdout")
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = f
	defer func() { os.Stdout = old; f.Close() }()
	runErr := run(args)
	b, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(b), runErr
}

func TestRegistryIssueUniquenessRenameAndAdmin(t *testing.T) {
	dir, issuer, path := registryFixture(t)
	first := filepath.Join(dir, "first.token")
	if err := issueRegistry(t, issuer, first, "Alice", "--author-id", "a-one", "--order", "Inv42", "--receipt", "Receipt42"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ALICE", "Al_ice", "Аlice", "admin", "поддержка", "A\u200blice"} {
		out := filepath.Join(dir, "rejected.token")
		if err := issueRegistry(t, issuer, out, name, "--new-author"); err == nil || exists(out) || exists(out+recordSuffix) {
			t.Fatalf("accepted %q or left output: %v", name, err)
		}
	}
	if err := run([]string{"reserve", "--registry", path, "--add", "Catalog Owner"}); err != nil {
		t.Fatal(err)
	}
	if err := issueRegistry(t, issuer, filepath.Join(dir, "reserved.token"), "Catalog_Owner", "--new-author"); err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatal("custom reservation ignored", err)
	}
	out, err := captureIssuer(t, "issue", "--issuer", issuer, "--user", "Alicia", "--author-id", "a-one", "--sections", "story", "--order", "Inv42", "--out", filepath.Join(dir, "renewed.token"))
	if err != nil || !strings.Contains(out, "Nickname changed: run on the server: keyserver rename-author --author-id a-one --name \"Alicia\"") || !strings.Contains(out, "already has keys") {
		t.Fatal(out, err)
	}
	if err = issueRegistry(t, issuer, filepath.Join(dir, "freed.token"), "Alice", "--new-author"); err != nil {
		t.Fatal("old nickname was not released", err)
	}
	expiry := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	if err = issueRegistry(t, issuer, filepath.Join(dir, "admin.token"), "admin", "--admin", "--expires", expiry); err != nil {
		t.Fatal(err)
	}
	if err = issueRegistry(t, issuer, filepath.Join(dir, "admin-collision.token"), "Alice", "--admin", "--author-id", "admin-two", "--expires", expiry); err == nil || !strings.Contains(err.Error(), "taken") {
		t.Fatal("admin bypassed uniqueness", err)
	}
	if err = issueRegistry(t, issuer, filepath.Join(dir, "reader.token"), "admin"); err != nil {
		t.Fatal("reader nickname reserved", err)
	}
	r, err := readRegistry(path, "registry-test", false)
	if err != nil {
		t.Fatal(err)
	}
	if r.Authors["a-one"].Nick != "Alicia" || r.Authors["a-one"].NickKey != authorname.Key("Alicia") || len(r.Authors) != 3 || len(r.Keys) != 5 {
		t.Fatal("wrong registry", r)
	}
	if r.Keys[len(r.Keys)-1].AuthorID != "" || !exists(path+".bak") {
		t.Fatal("reader owns nickname or missing backup")
	}
	data, _ := os.ReadFile(path)
	var raw map[string]json.RawMessage
	_ = json.Unmarshal(data, &raw)
	if strings.Contains(string(raw["keys"]), "Alicia") || strings.Contains(string(raw["keys"]), `"nick"`) {
		t.Fatal("nickname leaked into key history")
	}
	for _, k := range r.Keys {
		if k.AuthorID != "" && k.AuthorID != "a-one" && k.AuthorID != "admin" && (len(k.AuthorID) != 10 || !strings.HasPrefix(k.AuthorID, "a-")) {
			t.Fatal("bad generated identity", k.AuthorID)
		}
	}
}

func TestRegistryFailureRollsBackOnlyNewOutputs(t *testing.T) {
	dir, issuer, path := registryFixture(t)
	first := filepath.Join(dir, "first.token")
	if err := issueRegistry(t, issuer, first, "Alice", "--author-id", "a-one"); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	// A directory at the backup path deterministically fails after record and
	// token creation, even on Windows and when tests run with elevated rights.
	if err := os.Mkdir(path+".bak", 0700); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "failed.token")
	if err := issueRegistry(t, issuer, out, "Bob", "--new-author"); err == nil || exists(out) || exists(out+recordSuffix) {
		t.Fatal("registry failure left an unregistered key", err)
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) || !exists(first) || !exists(first+recordSuffix) {
		t.Fatal("registry failure changed old data")
	}
	if err := issueRegistry(t, issuer, first, "Alice", "--author-id", "a-one"); err == nil || !exists(first) || !exists(first+recordSuffix) {
		t.Fatal("existing outputs removed", err)
	}
}

func TestRegistryAudienceSelectorsAndMetadataValidation(t *testing.T) {
	dir, issuer, path := registryFixture(t)
	for _, flags := range [][]string{{"--new-author", "--author-id", "x"}, {"--order", "кириллица"}, {"--receipt", "line\nbreak"}, {"--order", strings.Repeat("a", 65)}} {
		if err := issueRegistry(t, issuer, filepath.Join(dir, "bad.token"), "Alice", flags...); err == nil {
			t.Fatal("invalid flags accepted", flags)
		}
	}
	if err := issueRegistry(t, issuer, filepath.Join(dir, "good.token"), "Alice", "--author-id", "a-one"); err != nil {
		t.Fatal(err)
	}
	r, err := readRegistry(path, "", false)
	if err != nil {
		t.Fatal(err)
	}
	r.Audience = "foreign"
	if err = r.save(path); err != nil {
		t.Fatal(err)
	}
	if err = issueRegistry(t, issuer, filepath.Join(dir, "foreign.token"), "Bob", "--new-author"); err == nil || !strings.Contains(err.Error(), "audience") {
		t.Fatal("foreign registry accepted", err)
	}
	if _, err = captureIssuer(t, "lookup", "--registry", path, "--hash", r.Keys[0].TokenHash, "--order", "x"); err == nil {
		t.Fatal("multiple lookup selectors accepted")
	}
}

func TestLookupOldTokenMarkReserveAndPurge(t *testing.T) {
	dir, issuer, path := registryFixture(t)
	token := filepath.Join(dir, "subscriber-old.token")
	if err := issueRegistry(t, issuer, token, "Alice", "--author-id", "a-one", "--order", "42"); err != nil {
		t.Fatal(err)
	}
	r, err := readRegistry(path, "", false)
	if err != nil {
		t.Fatal(err)
	}
	hash := r.Keys[0].TokenHash
	if err = os.Remove(token + recordSuffix); err != nil {
		t.Fatal(err)
	}
	for _, selector := range [][]string{{"--token", token}, {"--hash", hash}, {"--author-id", "a-one"}, {"--nick", "AL_ICE"}, {"--order", "42"}} {
		out, err := captureIssuer(t, append([]string{"lookup", "--registry", path}, selector...)...)
		var found []lookupResult
		if err != nil || json.Unmarshal([]byte(out), &found) != nil || len(found) != 1 || found[0].AuthorID != "a-one" || found[0].Nick != "Alice" || found[0].TokenHash != hash {
			t.Fatal(out, err)
		}
		bearer, _ := os.ReadFile(token)
		if strings.Contains(out, strings.TrimSpace(string(bearer))) {
			t.Fatal("lookup disclosed bearer")
		}
	}
	for _, status := range []string{"refunded", "revoked", "issued"} {
		out, err := captureIssuer(t, "mark", "--registry", path, "--hash", hash, "--status", status, "--note", "test")
		if err != nil || status != "issued" && !strings.Contains(out, "keyserver revoke --hash "+hash) {
			t.Fatal(out, err)
		}
		r, err = readRegistry(path, "", false)
		if err != nil || r.Keys[0].Status != status || r.Keys[0].Note != "test" {
			t.Fatal(r, err)
		}
	}
	if err = run([]string{"reserve", "--registry", path, "--add", "Owner Name"}); err != nil {
		t.Fatal(err)
	}
	if err = run([]string{"reserve", "--registry", path, "--remove", "OWNER_NAME"}); err != nil {
		t.Fatal(err)
	}
	r, err = readRegistry(path, "", false)
	if err != nil || len(r.Reserved) != 0 {
		t.Fatal(r, err)
	}
	// Only registry expiry is changed: the subscriber's copy can still be
	// looked up after the operator purges local files and the nickname.
	r.Keys[0].ExpiresAt = time.Now().Add(-40 * 24 * time.Hour).UTC().Format(time.RFC3339)
	if err = r.save(path); err != nil {
		t.Fatal(err)
	}
	purgeDir := filepath.Join(dir, "empty-issued-folder")
	if err = os.Mkdir(purgeDir, 0700); err != nil {
		t.Fatal(err)
	}
	args := []string{"purge-expired", "--dir", purgeDir, "--keys", filepath.Join(filepath.Dir(issuer), "server.json"), "--registry", path}
	backupBefore, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	out, err := captureIssuer(t, append(args, "--dry-run")...)
	if err != nil || !strings.Contains(out, "would delete nickname: a-one") {
		t.Fatal(out, err)
	}
	r, _ = readRegistry(path, "", false)
	if r.Authors["a-one"].Nick != "Alice" {
		t.Fatal("dry run changed registry")
	}
	backupAfter, err := os.ReadFile(path + ".bak")
	if err != nil || string(backupBefore) != string(backupAfter) {
		t.Fatal("dry run changed backup", err)
	}
	if err = run(args); err != nil {
		t.Fatal(err)
	}
	r, err = readRegistry(path, "", false)
	if err != nil || len(r.Keys) != 1 || r.Authors["a-one"].Nick != "" || r.Authors["a-one"].NickKey != "" {
		t.Fatal(r, err)
	}
	data, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(data), "Alice") || strings.Contains(string(data), authorname.Key("Alice")) {
		t.Fatal("purged nickname remains in live registry", err)
	}
	if _, err = os.Stat(path + ".bak"); !os.IsNotExist(err) {
		t.Fatal("purge retained the old nickname backup", err)
	}
	out, err = captureIssuer(t, "lookup", "--registry", path, "--token", token)
	if err != nil || !strings.Contains(out, `"author_id": "a-one"`) || !strings.Contains(out, `"nick": ""`) {
		t.Fatal(out, err)
	}
	if _, err = captureIssuer(t, "lookup", "--registry", path, "--nick", "Alice"); err == nil {
		t.Fatal("purged nickname still searchable")
	}
}

func TestPurgeRegistryUsesEffectiveKeyEnd(t *testing.T) {
	now := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
	at := func(days int) string { return now.Add(time.Duration(days) * 24 * time.Hour).Format(time.RFC3339) }
	for _, tc := range []struct {
		name  string
		keys  []registryKey
		purge bool
	}{
		{"issued permanent", []registryKey{{Status: "issued"}}, false},
		{"issued active", []registryKey{{Status: "issued", ExpiresAt: at(10)}}, false},
		{"issued grace", []registryKey{{Status: "issued", ExpiresAt: at(-10)}}, false},
		{"issued expired", []registryKey{{Status: "issued", ExpiresAt: at(-40)}}, true},
		{"revoked before expiry", []registryKey{{Status: "revoked", StatusAt: at(-40), ExpiresAt: at(365)}}, true},
		{"refunded before expiry", []registryKey{{Status: "refunded", StatusAt: at(-40), ExpiresAt: at(365)}}, true},
		{"revoked permanent", []registryKey{{Status: "revoked", StatusAt: at(-40)}}, true},
		{"refunded permanent", []registryKey{{Status: "refunded", StatusAt: at(-40)}}, true},
		{"expiry before revocation", []registryKey{{Status: "revoked", StatusAt: at(-10), ExpiresAt: at(-40)}}, true},
		{"expiry before refund", []registryKey{{Status: "refunded", StatusAt: at(-10), ExpiresAt: at(-40)}}, true},
		{"revocation grace", []registryKey{{Status: "revoked", StatusAt: at(-10)}}, false},
		{"refund grace boundary", []registryKey{{Status: "refunded", StatusAt: at(-30)}}, false},
		{"revocation unknown", []registryKey{{Status: "revoked", ExpiresAt: at(365)}}, false},
		{"revocation invalid", []registryKey{{Status: "revoked", StatusAt: "invalid"}}, false},
		{"expiry invalid", []registryKey{{Status: "issued", ExpiresAt: "invalid"}}, false},
		{"active replacement", []registryKey{{Status: "refunded", StatusAt: at(-40)}, {Status: "issued", ExpiresAt: at(10)}}, false},
		{"permanent replacement", []registryKey{{Status: "revoked", StatusAt: at(-40)}, {Status: "issued"}}, false},
		{"all ended", []registryKey{{Status: "refunded", StatusAt: at(-40)}, {Status: "issued", ExpiresAt: at(-50)}}, true},
		{"no keys", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for n := range tc.keys {
				tc.keys[n].AuthorID = "author"
			}
			r := &keyRegistry{Authors: map[string]registryAuthor{"author": {Nick: "Alice", NickKey: "allce"}}, Keys: tc.keys}
			var out strings.Builder
			changed := r.purgeNames(DefaultPurgeGrace, now, true, &out)
			if changed != tc.purge || r.Authors["author"].Nick != "Alice" {
				t.Fatal("wrong dry-run decision or mutation", changed, r.Authors["author"])
			}
			changed = r.purgeNames(DefaultPurgeGrace, now, false, &out)
			if changed != tc.purge || (r.Authors["author"].Nick == "") != tc.purge {
				t.Fatal("wrong retention decision", changed, r.Authors["author"])
			}
			if tc.purge && (r.Authors["author"].NickKey != "" || r.Authors["author"].UpdatedAt != now.Format(time.RFC3339)) {
				t.Fatal("nickname key or timestamp not updated", r.Authors["author"])
			}
		})
	}
}

func TestRegistryOverrideLockAndReleasedAuthorRenameHint(t *testing.T) {
	dir, issuer, defaultPath := registryFixture(t)
	path := filepath.Join(dir, "offline", "custom.registry.json")
	first := filepath.Join(dir, "first.token")
	if err := issueRegistry(t, issuer, first, "Alice", "--new-author", "--registry", path); err != nil {
		t.Fatal(err)
	}
	if exists(defaultPath) {
		t.Fatal("registry override ignored")
	}
	r, err := readRegistry(path, "", false)
	if err != nil {
		t.Fatal(err)
	}
	id := r.Keys[0].AuthorID
	unlock, err := lockRegistry(path)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "locked.token")
	err = issueRegistry(t, issuer, out, "Bob", "--new-author", "--registry", path)
	unlock()
	if err == nil || exists(out) {
		t.Fatal("concurrent issue ignored registry lock", err)
	}
	// Purging a nickname must still prompt renaming public credits on renewal.
	r.Authors[id] = registryAuthor{UpdatedAt: time.Now().UTC().Format(time.RFC3339)}
	if err = r.save(path); err != nil {
		t.Fatal(err)
	}
	message, err := captureIssuer(t, "issue", "--issuer", issuer, "--registry", path, "--user", "New Alice", "--author-id", id, "--sections", "story", "--out", filepath.Join(dir, "renewed.token"))
	if err != nil || !strings.Contains(message, "Nickname changed:") {
		t.Fatal(message, err)
	}
}
