package authorname

import (
	"strings"
	"testing"
)

func TestKey(t *testing.T) {
	for _, pair := range [][2]string{{"ALICE", "alice"}, {"Al _- . ice", "Alice"}, {"Аlice", "alice"}, {"B0B", "bob"}, {"l1I|", "llll"}, {"a\u200bl\u0301ice", "alice"}, {"ſam", "sam"}, {"Σςσ", "σσσ"}, {"АВЕЁКМНОРСТУХІЈЅԀҺӀ", "abeekmhopctyxljsdhl"}} {
		if Key(pair[0]) != Key(pair[1]) {
			t.Errorf("Key(%q)=%q != Key(%q)=%q", pair[0], Key(pair[0]), pair[1], Key(pair[1]))
		}
	}
	if Key("23") == Key("ze") {
		t.Fatal("unexpected digit transliteration")
	}
}

func TestValidate(t *testing.T) {
	for _, name := range []string{" Alice ", "Иван Петров", "王明", "a.b_c-d", "12", strings.Repeat("я", 32), strings.Repeat("𐐀", 32)} {
		if err := Validate(name); err != nil {
			t.Errorf("Validate(%q): %v", name, err)
		}
	}
	for _, name := range []string{"", "a", "Аlice", "Aλ", "a\u200bb", "a\u0301b", "ab😀", "ab\ncd", "ab\tcd", "a  b", "_ab", "ab-", ".ab", strings.Repeat("a", 33), strings.Repeat("𐐀", 33), string([]byte{0xff, 'a'})} {
		if Validate(name) == nil {
			t.Errorf("Validate(%q) accepted", name)
		}
	}
}

func TestReserved(t *testing.T) {
	for _, name := range []string{"ADMIN", "Adm1n", "админ", "модератор", "поддержка", "владелец", "система", "cthangover", "root", "официальный"} {
		if !Reserved(Key(name)) {
			t.Errorf("%q is not reserved", name)
		}
	}
	if Reserved(Key("Alice")) {
		t.Fatal("ordinary author reserved")
	}
}
