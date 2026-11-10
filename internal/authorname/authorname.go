// Package authorname defines display-name validation and comparison for authors.
package authorname

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Validate applies only to new names. Legacy names remain comparable with Key.
func Validate(name string) error {
	name = strings.TrimSpace(name)
	if !utf8.ValidString(name) || len(name) > 128 || utf8.RuneCountInString(name) < 2 || utf8.RuneCountInString(name) > 32 {
		return errors.New("nickname must contain 2..32 Unicode characters and at most 128 UTF-8 bytes")
	}
	runes := []rune(name)
	if strings.ContainsRune(" _-.", runes[0]) || strings.ContainsRune(" _-.", runes[len(runes)-1]) {
		return errors.New("nickname must start and end with a letter or digit")
	}
	script := ""
	space := false
	for _, r := range runes {
		switch {
		case unicode.IsLetter(r):
			current := ""
			for name, table := range unicode.Scripts {
				if unicode.Is(table, r) {
					current = name
					break
				}
			}
			if current == "" || script != "" && script != current {
				return errors.New("nickname letters must belong to a single script (Latin, Cyrillic, or one other)")
			}
			script = current
		case unicode.IsDigit(r), r == '_', r == '-', r == '.':
		case r == ' ':
			if space {
				return errors.New("nickname permits only single spaces between words")
			}
		default:
			return errors.New("nickname permits only letters, digits, single spaces, underscore, hyphen and dot")
		}
		space = r == ' '
	}
	return nil
}

var lookalikes = map[rune]rune{
	'а': 'a', 'в': 'b', 'е': 'e', 'ё': 'e', 'к': 'k', 'м': 'm', 'н': 'h',
	'о': 'o', 'р': 'p', 'с': 'c', 'т': 't', 'у': 'y', 'х': 'x', 'і': 'i',
	'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'һ': 'h', 'ӏ': 'l',
}

// Key is a deterministic, intentionally lossy skeleton for arbitrary legacy
// text: fold case, drop whitespace/separators/Cf/Mn, transliterate the explicit
// Cyrillic table above, then map only 0/o and 1/i/|/l. It is not transliteration
// of all scripts or a general Unicode confusables algorithm. Selecting the
// smallest lowercase member of each SimpleFold cycle also handles long s,
// Kelvin sign and final sigma consistently without an external dependency.
func Key(name string) string {
	var out strings.Builder
	for _, r := range name {
		if unicode.IsSpace(r) || strings.ContainsRune("_-.", r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Mn, r) {
			continue
		}
		folded := unicode.ToLower(r)
		for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
			if lower := unicode.ToLower(next); lower < folded {
				folded = lower
			}
		}
		if latin, ok := lookalikes[folded]; ok {
			folded = latin
		}
		switch folded {
		case '0':
			folded = 'o'
		case '1', 'i', '|':
			folded = 'l'
		}
		out.WriteRune(folded)
	}
	return out.String()
}

var reserved = func() map[string]bool {
	m := map[string]bool{}
	for _, name := range []string{"admin", "administrator", "администратор", "админ", "администрация", "moderator", "модератор", "support", "поддержка", "owner", "владелец", "system", "система", "cthangover", "root", "official", "официальный"} {
		m[Key(name)] = true
	}
	return m
}()

// Reserved expects the comparison key returned by Key.
func Reserved(key string) bool { return reserved[key] }
