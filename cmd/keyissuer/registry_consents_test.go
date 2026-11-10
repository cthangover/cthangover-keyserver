package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIssueRegistryConsents(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flags []string
		kinds string
	}{
		{"none", nil, ""},
		{"pd", []string{"--consent-pd", "2026-11-09"}, "pd"},
		{"ads", []string{"--consent-ads", "2026-11-09"}, "ads"},
		{"both", []string{"--consent-pd", "2026-11-09", "--consent-ads", "2026-11-08"}, "ads,pd"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, issuer, path := registryFixture(t)
			flags := append([]string{}, tc.flags...)
			if tc.kinds != "" {
				flags = append(flags, "--consent-policy", "2026-11-07", "--consent-at", "2026-01-02T12:34:56.123+03:00")
			}
			out := filepath.Join(dir, "issued.token")
			if err := issueRegistry(t, issuer, out, "Alice", flags...); err != nil {
				t.Fatal(err)
			}
			r, err := readRegistry(path, "", false)
			if err != nil {
				t.Fatal(err)
			}
			var kinds []string
			for _, c := range r.Keys[0].Consents {
				kinds = append(kinds, c.Kind)
				if c.PolicyVersion != "2026-11-07" || c.GivenAt != "2026-01-02T09:34:56.123Z" || c.Source != "order" || c.WithdrawnAt != "" {
					t.Fatal(c)
				}
				if c.Kind == "pd" && c.Version != "2026-11-09" || c.Kind == "ads" && c.Version != "2026-11-09" && c.Version != "2026-11-08" {
					t.Fatal(c)
				}
			}
			if strings.Join(kinds, ",") != tc.kinds {
				t.Fatal(kinds)
			}
			data, err := os.ReadFile(path)
			if err != nil || (strings.Contains(string(data), `"consents"`) != (tc.kinds != "")) {
				t.Fatal(string(data), err)
			}
			lookup, err := captureIssuer(t, "lookup", "--registry", path, "--hash", r.Keys[0].TokenHash)
			var found []lookupResult
			if err != nil || json.Unmarshal([]byte(lookup), &found) != nil || len(found) != 1 || len(found[0].Consents) != len(kinds) {
				t.Fatal(lookup, err)
			}
			if tc.kinds != "" && !strings.Contains(lookup, `"policy_version": "2026-11-07"`) {
				t.Fatal(lookup)
			}
			record, err := os.ReadFile(out + recordSuffix)
			if err != nil || strings.Contains(string(record), "consent") {
				t.Fatal("consent leaked into registration", err)
			}
		})
	}
}

func TestIssueRejectsInvalidConsentsWithoutOutputs(t *testing.T) {
	future := time.Now().Add(time.Hour).Format(time.RFC3339)
	for _, flags := range [][]string{
		{"--consent-pd", "v1"},
		{"--consent-pd", "v1", "--consent-policy", "p1"},
		{"--consent-ads", "v1", "--consent-at", "2026-01-01T00:00:00Z"},
		{"--consent-pd", "", "--consent-policy", "p1", "--consent-at", "2026-01-01T00:00:00Z"},
		{"--consent-pd", "v1", "--consent-policy", "p1", "--consent-at", "invalid"},
		{"--consent-pd", "v1", "--consent-policy", "p1", "--consent-at", future},
		{"--consent-pd", "редакция", "--consent-policy", "p1", "--consent-at", "2026-01-01T00:00:00Z"},
		{"--consent-pd", strings.Repeat("v", 33), "--consent-policy", "p1", "--consent-at", "2026-01-01T00:00:00Z"},
		{"--consent-pd", "v1", "--consent-policy", "p\n1", "--consent-at", "2026-01-01T00:00:00Z"},
		{"--consent-pd", "v1", "--consent-policy", "p1", "--consent-at", "2026-01-01T00:00:00Z", "--consent-source", ""},
		{"--consent-pd", "v1", "--consent-policy", "p1", "--consent-at", "2026-01-01T00:00:00Z", "--consent-source", "a\tb"},
	} {
		t.Run(strings.Join(flags, " "), func(t *testing.T) {
			dir, issuer, path := registryFixture(t)
			out := filepath.Join(dir, "rejected.token")
			if err := issueRegistry(t, issuer, out, "Alice", flags...); err == nil {
				t.Fatal("invalid consent accepted")
			}
			for _, p := range []string{out, out + recordSuffix, path, path + ".bak", path + ".lock"} {
				if exists(p) {
					t.Fatal("failed issue left file", p)
				}
			}
		})
	}
}

func TestConsentTimeTolerance(t *testing.T) {
	now := time.Date(2026, 11, 10, 10, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		delta time.Duration
		valid bool
	}{
		{-time.Hour, true}, {5 * time.Minute, true}, {5*time.Minute + time.Second, false},
	} {
		_, err := consentTime(now.Add(tc.delta).Format(time.RFC3339), now)
		if (err == nil) != tc.valid {
			t.Fatal(tc, err)
		}
	}
}

func TestConsentGiveWithdrawHashAndOrder(t *testing.T) {
	dir, issuer, path := registryFixture(t)
	for _, name := range []string{"one", "two"} {
		if err := issueRegistry(t, issuer, filepath.Join(dir, name+".token"), "Alice", "--order", "42"); err != nil {
			t.Fatal(err)
		}
	}
	if err := issueRegistry(t, issuer, filepath.Join(dir, "other.token"), "Bob", "--order", "43"); err != nil {
		t.Fatal(err)
	}
	r, err := readRegistry(path, "", false)
	if err != nil {
		t.Fatal(err)
	}
	hash := r.Keys[0].TokenHash
	command := func(flags ...string) string {
		t.Helper()
		out, err := captureIssuer(t, append([]string{"consent", "--registry", path}, flags...)...)
		if err != nil {
			t.Fatal(flags, err)
		}
		if strings.Contains(out, "Alice") || strings.Contains(out, hash) {
			t.Fatal("consent printed identity", out)
		}
		return out
	}
	if out := command("--hash", hash, "--kind", "pd", "--give", "--version", "v1", "--policy", "p1", "--at", "2026-01-02T12:00:00+03:00", "--source", "email"); !strings.Contains(out, "changed: 1") {
		t.Fatal(out)
	}
	command("--hash", hash, "--kind", "pd", "--withdraw", "--at", "2026-01-03T12:00:00+03:00")
	if out := command("--order", "42", "--kind", "pd", "--give", "--version", "v2", "--policy", "p2", "--at", "2026-01-04T00:00:00Z"); !strings.Contains(out, "changed: 2") {
		t.Fatal(out)
	}
	command("--order", "42", "--kind", "ads", "--give", "--version", "ads-v1", "--policy", "p2", "--at", "2026-01-04T00:00:00Z")
	command("--order", "42", "--kind", "pd", "--withdraw", "--at", "2026-01-05T00:00:00Z")
	before := time.Now().UTC().Add(-time.Second)
	command("--order", "42", "--kind", "ads", "--withdraw")
	r, err = readRegistry(path, "", false)
	if err != nil {
		t.Fatal(err)
	}
	first, second := r.Keys[0].Consents, r.Keys[1].Consents
	if len(first) != 3 || len(second) != 2 || len(r.Keys[2].Consents) != 0 {
		t.Fatal(r.Keys)
	}
	if first[0].Source != "email" || first[0].GivenAt != "2026-01-02T09:00:00Z" || first[0].WithdrawnAt != "2026-01-03T09:00:00Z" {
		t.Fatal(first)
	}
	if first[1].Version != "v2" || second[0].WithdrawnAt != "2026-01-05T00:00:00Z" {
		t.Fatal(first, second)
	}
	at, err := time.Parse(time.RFC3339, second[1].WithdrawnAt)
	if err != nil || at.Before(before) || at.After(time.Now().UTC()) {
		t.Fatal(second, err)
	}
}

func TestConsentErrorsLeaveRegistryAndBackupUnchanged(t *testing.T) {
	dir, issuer, path := registryFixture(t)
	for _, name := range []string{"one", "two"} {
		if err := issueRegistry(t, issuer, filepath.Join(dir, name+".token"), "Alice", "--order", "42"); err != nil {
			t.Fatal(err)
		}
	}
	r, err := readRegistry(path, "", false)
	if err != nil {
		t.Fatal(err)
	}
	// The first order row is eligible for give, the second for withdraw. Both
	// group operations must fail without persisting any partial change.
	hash := r.Keys[1].TokenHash
	if err = run([]string{"consent", "--registry", path, "--hash", hash, "--kind", "pd", "--give", "--version", "v1", "--policy", "p1", "--at", "2026-01-02T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	backup, _ := os.ReadFile(path + ".bak")
	for _, flags := range [][]string{
		{"--hash", hash, "--kind", "pd", "--give", "--version", "v2", "--policy", "p2", "--at", "2026-01-03T00:00:00Z"},
		{"--hash", hash, "--kind", "ads", "--withdraw"},
		{"--hash", hash, "--kind", "pd", "--withdraw", "--at", "2026-01-01T00:00:00Z"},
		{"--order", "42", "--kind", "pd", "--give", "--version", "v2", "--policy", "p2", "--at", "2026-01-03T00:00:00Z"},
		{"--order", "42", "--kind", "pd", "--withdraw"},
		{"--hash", hash, "--order", "42", "--kind", "pd", "--withdraw"},
		{"--kind", "pd", "--withdraw"},
		{"--hash", "bad", "--kind", "pd", "--withdraw"},
		{"--order", "unknown", "--kind", "pd", "--withdraw"},
		{"--hash", hash, "--kind", "wrong", "--withdraw"},
		{"--hash", hash, "--withdraw"},
		{"--hash", hash, "--kind", "pd"},
		{"--hash", hash, "--kind", "pd", "--give", "--withdraw"},
		{"--hash", hash, "--kind", "ads", "--give", "--version", "v1", "--at", "2026-01-03T00:00:00Z"},
		{"--hash", hash, "--kind", "ads", "--give", "--version", "v1", "--policy", "p1"},
		{"--hash", hash, "--kind", "pd", "--withdraw", "--source", "email"},
		{"--hash", hash, "--kind", "pd", "--withdraw", "--at", time.Now().Add(time.Hour).Format(time.RFC3339)},
	} {
		if err = run(append([]string{"consent", "--registry", path}, flags...)); err == nil {
			t.Fatal("accepted invalid command", flags)
		}
		after, _ := os.ReadFile(path)
		bak, _ := os.ReadFile(path + ".bak")
		if string(after) != string(before) || string(bak) != string(backup) || exists(path+".lock") {
			t.Fatal("failed command changed files", flags)
		}
	}
	unlock, err := lockRegistry(path)
	if err != nil {
		t.Fatal(err)
	}
	err = run([]string{"consent", "--registry", path, "--hash", hash, "--kind", "pd", "--withdraw"})
	unlock()
	if err == nil || !strings.Contains(err.Error(), "locked") {
		t.Fatal("consent ignored lock", err)
	}
}

func TestReadRegistryConsentValidation(t *testing.T) {
	dir, issuer, path := registryFixture(t)
	if err := issueRegistry(t, issuer, filepath.Join(dir, "one.token"), "Alice"); err != nil {
		t.Fatal(err)
	}
	r, err := readRegistry(path, "", false)
	if err != nil {
		t.Fatal(err)
	}
	valid := registryConsent{Kind: "pd", Version: "v1", PolicyVersion: "p1", GivenAt: "2026-01-01T00:00:00Z", Source: "order"}
	for _, tc := range []struct {
		name string
		edit func(*registryConsent)
	}{
		{"kind", func(c *registryConsent) { c.Kind = "other" }},
		{"given time", func(c *registryConsent) { c.GivenAt = "yesterday" }},
		{"withdrawn time", func(c *registryConsent) { c.WithdrawnAt = "yesterday" }},
		{"withdrawn before given", func(c *registryConsent) { c.WithdrawnAt = "2025-12-31T23:59:59Z" }},
		{"empty version", func(c *registryConsent) { c.Version = "" }},
		{"long version", func(c *registryConsent) { c.Version = strings.Repeat("v", 33) }},
		{"non ASCII version", func(c *registryConsent) { c.Version = "редакция" }},
		{"policy control", func(c *registryConsent) { c.PolicyVersion = "p\n1" }},
		{"empty policy", func(c *registryConsent) { c.PolicyVersion = "" }},
		{"long policy", func(c *registryConsent) { c.PolicyVersion = strings.Repeat("p", 33) }},
		{"empty source", func(c *registryConsent) { c.Source = "" }},
		{"long source", func(c *registryConsent) { c.Source = strings.Repeat("s", 33) }},
		{"source control", func(c *registryConsent) { c.Source = "mail\x7f" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := valid
			tc.edit(&c)
			r.Keys[0].Consents = []registryConsent{c}
			if err := r.save(path); err != nil {
				t.Fatal(err)
			}
			if _, err := readRegistry(path, "", false); err == nil {
				t.Fatal("accepted invalid consent", c)
			}
		})
	}
	r.Keys[0].Consents = []registryConsent{valid, valid}
	if err = r.save(path); err != nil {
		t.Fatal(err)
	}
	if _, err = readRegistry(path, "", false); err == nil {
		t.Fatal("accepted duplicate active consent")
	}
	r.Keys[0].Consents[0].WithdrawnAt = valid.GivenAt
	if err = r.save(path); err != nil {
		t.Fatal(err)
	}
	if _, err = readRegistry(path, "", false); err != nil {
		t.Fatal("reacceptance rejected", err)
	}
}

func TestPurgeConsentRetentionAndDryRun(t *testing.T) {
	now := time.Date(2026, 11, 10, 10, 0, 0, 0, time.UTC)
	consent := func(withdrawn string) registryConsent {
		return registryConsent{Kind: "pd", Version: "v1", PolicyVersion: "p1", Source: "order", GivenAt: "2024-01-01T00:00:00Z", WithdrawnAt: withdrawn}
	}
	old := now.Add(-consentRetention - time.Second).Format(time.RFC3339)
	boundary := now.Add(-consentRetention).Format(time.RFC3339)
	recent := now.Add(-time.Hour).Format(time.RFC3339)
	r := &keyRegistry{Keys: []registryKey{
		{Status: "issued", Consents: []registryConsent{consent(old), consent(boundary), consent(recent), consent("")}},
		{Status: "revoked", Consents: []registryConsent{consent(old)}},
	}}
	before, _ := json.Marshal(r)
	var out strings.Builder
	if count := r.purgeConsents(now, true, &out); count != 2 || !strings.Contains(out.String(), "would delete consents: 2") {
		t.Fatal(count, out.String())
	}
	after, _ := json.Marshal(r)
	if string(before) != string(after) {
		t.Fatal("dry run changed consents")
	}
	out.Reset()
	if count := r.purgeConsents(now, false, &out); count != 2 || !strings.Contains(out.String(), "deleted consents: 2") {
		t.Fatal(count, out.String())
	}
	kept := r.Keys[0].Consents
	if len(kept) != 3 || len(r.Keys[1].Consents) != 0 || kept[0].WithdrawnAt != boundary || kept[1].WithdrawnAt != recent || kept[2].WithdrawnAt != "" {
		t.Fatal(r.Keys)
	}
}

func TestPurgeExpiredPersistsConsentOnlyCleanup(t *testing.T) {
	dir, issuer, path := registryFixture(t)
	if err := issueRegistry(t, issuer, filepath.Join(dir, "one.token"), "Alice"); err != nil {
		t.Fatal(err)
	}
	r, err := readRegistry(path, "", false)
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().Add(-366 * 24 * time.Hour)
	r.Keys[0].Consents = []registryConsent{
		{Kind: "pd", Version: "v1", PolicyVersion: "p1", Source: "order", GivenAt: old.Add(-time.Hour).Format(time.RFC3339), WithdrawnAt: old.Format(time.RFC3339)},
		{Kind: "pd", Version: "v2", PolicyVersion: "p1", Source: "email", GivenAt: old.Add(time.Hour).Format(time.RFC3339)},
	}
	if err = r.save(path); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(dir, "empty")
	if err = os.Mkdir(empty, 0700); err != nil {
		t.Fatal(err)
	}
	args := []string{"purge-expired", "--dir", empty, "--keys", filepath.Join(filepath.Dir(issuer), "server.json"), "--registry", path, "--grace-days", "0"}
	before, _ := os.ReadFile(path)
	backup, _ := os.ReadFile(path + ".bak")
	out, err := captureIssuer(t, append(args, "--dry-run")...)
	after, _ := os.ReadFile(path)
	bak, _ := os.ReadFile(path + ".bak")
	if err != nil || !strings.Contains(out, "would delete consents: 1") || string(before) != string(after) || string(backup) != string(bak) {
		t.Fatal(out, err)
	}
	out, err = captureIssuer(t, args...)
	if err != nil || !strings.Contains(out, "deleted consents: 1") {
		t.Fatal(out, err)
	}
	r, err = readRegistry(path, "", false)
	if err != nil || len(r.Keys[0].Consents) != 1 || r.Keys[0].Consents[0].Version != "v2" || exists(path+".bak") {
		t.Fatal(r, err)
	}
}
