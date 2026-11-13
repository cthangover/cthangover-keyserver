package catalog

import (
	"encoding/json"
	"strings"
	"testing"
)

func authorEntry(t *testing.T, raw string) map[string]json.RawMessage {
	t.Helper()
	var entry map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &entry); err != nil {
		t.Fatal(err)
	}
	return entry
}

// The entry the game's publishing form sends must pass unchanged.
func TestGameEntryIsAccepted(t *testing.T) {
	raw := `{"id":"m","name":"Mod","author":"A","version":"1.0","description":"d","categories":["library","gameplay","weapons"],
"tags":["x"],"depends":["cthangover_game>=1"],"conflicts_with":[],"status":"beta","min_game_version":"1.0",
"locale":[{"lang":"ru","name":"Мод","description":"о"}],
"downloads":[{"version":"1.0","size_bytes":0,"archive_sha256":"a","install_sha256":"b","changelog":"c","urls":null}]}`
	if err := CheckAuthorEntry(authorEntry(t, raw)); err != nil {
		t.Fatal(err)
	}
}

func TestUnsafeOrMistypedFieldsAreRefused(t *testing.T) {
	for _, field := range []string{
		`"icon_url":"https://tracker.example/pixel.png"`,
		`"Icon_Url":"https://tracker.example/pixel.png"`,
		`"tags":"x"`, `"tags":["x",null]`, `"tags":null`, `"name":12`, `"name":null`,
		`"category":"story"`, `"categories":4`, `"categories":"weapons"`,
		`"categories":[null]`,
		`"categories":null`, `"categories":["line\nfeed"]`,
		`"locale":[null]`, `"locale":[{"lang":"en","title":"x"}]`,
		`"downloads":[{"version":"1","mirror":"https://x"}]`, `"downloads":[]`, `"downloads":[null]`,
		`"homepage":"https://x"`,
	} {
		err := CheckAuthorEntry(authorEntry(t, `{"id":"m",`+field+`}`))
		if err == nil {
			t.Errorf("accepted %s", field)
		} else if name := strings.SplitN(strings.Trim(strings.SplitN(field, ":", 2)[0], `"`), `"`, 2)[0]; !strings.Contains(err.Error(), name) {
			t.Errorf("error %q does not name field %s", err, name)
		}
	}
}

func TestEveryAuthoredStringIsACategory(t *testing.T) {
	for _, raw := range []string{`{}`, `{"categories":[]}`, `{"categories":["RPG","rpg","Weap ons! 世界"," Оружие ","_pack", "", "a/b: @ !"]}`} {
		if err := CheckAuthorEntry(authorEntry(t, raw)); err != nil {
			t.Errorf("%s: %v", raw, err)
		}
	}
	for _, name := range []string{strings.Repeat("a", 64), strings.Repeat("界", 64)} {
		raw, _ := json.Marshal(map[string]any{"categories": []string{name}})
		if err := ValidateCategories(authorEntry(t, string(raw))); err != nil {
			t.Fatal(err)
		}
	}
	names := make([]string, 32)
	for n := range names {
		names[n] = "Any category"
	}
	raw, _ := json.Marshal(map[string]any{"categories": names})
	if err := ValidateCategories(authorEntry(t, string(raw))); err != nil {
		t.Fatal(err)
	}
}

func TestCategoryJSONInputLimits(t *testing.T) {
	names := make([]string, 33)
	for n := range names {
		names[n] = "Any category"
	}
	tooMany, _ := json.Marshal(map[string]any{"categories": names})
	tooLong, _ := json.Marshal(map[string]any{"categories": []string{strings.Repeat("界", 65)}})
	for _, raw := range []string{string(tooMany), string(tooLong), `{"categories":["line\nfeed"]}`, `{"categories":["tab\there"]}`, `{"categories":["\u007f"]}`, `{"categories":["\u0085"]}`} {
		err := ValidateCategories(authorEntry(t, raw))
		if err == nil || !strings.Contains(err.Error(), "server input") {
			t.Fatalf("expected server input limit: %s, %v", raw, err)
		}
	}
}
