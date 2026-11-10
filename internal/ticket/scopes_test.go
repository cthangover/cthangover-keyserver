package ticket

import (
	"strings"
	"testing"
	"time"
)

func TestSectionMasks(t *testing.T) {
	for _, tc := range []struct {
		pattern, name string
		want          bool
	}{
		{"*", "rpg.story", true}, {"rpg_*", "rpg_story", true}, {"rpg_*", "rpg_", true},
		{"rpg_*", "private_rpg", false}, {"rpg_?", "rpg_a", true}, {"rpg_?", "rpg_ab", false},
		{"a*b?c", "axxbzc", true}, {"a*b?c", "abc", false}, {"*a*a", "aaaa", true},
		{"story", "story", true}, {"story", "stories", false}, {"*", "*", false},
		{"rpg_[ab]", "rpg_a", false}, {"RPG_*", "rpg_a", false}, {"*", "../secret", false},
	} {
		if got := MatchScopes([]string{tc.pattern}, tc.name); got != tc.want {
			t.Errorf("%q / %q: %v", tc.pattern, tc.name, got)
		}
	}
	for _, scopes := range [][]string{nil, {""}, {"a", "a"}, {"[a]"}, {"a/b"}, {"a%"}, {"a\\b"}} {
		if ValidScopes(scopes) {
			t.Fatalf("invalid scopes accepted: %v", scopes)
		}
	}
	if !ValidScopes([]string{"rpg_*", "story_?", "*"}) || ValidSection("rpg_*") {
		t.Fatal("masks and concrete IDs mixed")
	}
}

func TestAdministratorAndMaskedClaimsRoundtrip(t *testing.T) {
	issuer, server, err := Generate("scope-test")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	expires := now.Add(time.Hour).Unix()
	for _, admin := range []bool{false, true} {
		token, record, err := IssueWithAccess(issuer, "Author", "stable", []string{"rpg_*", "story_?"}, admin, now, expires)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := Decode(token)
		claims, err := Open(server, record, raw, now)
		if err != nil || claims.Admin != admin || !claims.AllowsSection("rpg_story") || claims.AllowsSection("*") {
			t.Fatal(claims, err)
		}
		if claims.AllowsSection("private") != admin {
			t.Fatal("mask gained admin access", claims)
		}
	}
	if _, _, err = IssueWithAccess(issuer, "Admin", "", nil, true, now, expires); err == nil {
		t.Fatal("admin without stable identity accepted")
	}
	if _, _, err = IssueWithAccess(issuer, "Admin", AdminAuthorID, nil, true, now, 0); err == nil {
		t.Fatal("permanent administrator key accepted")
	}
	permanent := Claims{ID: strings.Repeat("a", 64), IssuedAt: now.Unix(), User: "Admin", Sections: []string{"*"}, Audience: "scope-test", AuthorID: AdminAuthorID, Admin: true}
	if permanent.Valid(now, "scope-test") {
		t.Fatal("server accepts an administrator claim without expiry")
	}
	token, record, err := Issue(issuer, "Legacy", []string{"story"}, now, 0)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := Decode(token)
	legacy, err := Open(server, record, raw, now)
	if err != nil || legacy.Admin || legacy.AuthorID != "" || legacy.AllowsSection("other") {
		t.Fatal("legacy token changed", legacy, err)
	}
}

func TestIdentifiersCannotBeDotNamesOrBorrowAdminIdentity(t *testing.T) {
	for _, id := range []string{".", "..", ".hidden", "-x", "_x"} {
		if ValidSection(id) {
			t.Errorf("%q accepted as an ID", id)
		}
	}
	if !ValidSection("0.story_x-1") || ValidScopes([]string{".*"}) || !ValidScopes([]string{"*.x"}) {
		t.Fatal("unexpected ID or mask rule")
	}
	issuer, _, err := Generate("admin-id-test")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if _, _, err = IssueForAuthor(issuer, "User", AdminAuthorID, []string{"story"}, now, 0); err == nil {
		t.Fatal("ordinary key received the administrator identity")
	}
	if _, _, err = IssueWithAccess(issuer, "Administrator", AdminAuthorID, nil, true, now, now.Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
}
