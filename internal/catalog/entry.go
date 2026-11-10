package catalog

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Author uploads are untrusted input that the server hands to every player of
// the section. The game parses a whole catalog response with typed fields and
// case-insensitive names, so one entry with a field of the wrong type (for
// example "tags": "x") or an unknown category would make the entire catalog
// unreadable for everyone. CheckAuthorEntry therefore accepts only the fields
// the game knows, with exact names and types.
//
// icon_url is deliberately not accepted from authors: the game fetches it
// directly, which would let an author log the IP address of every player who
// opens the private catalog. Operators may still set icons through
// import-catalog or the storage root.

type fieldKind int

const (
	textField fieldKind = iota
	textListField
	localeField
	categoryField
	downloadsField
	serverField
)

// authorFields lists the accepted top-level fields. serverField values are
// accepted because the game sends them, but the server replaces or removes them.
var authorFields = map[string]fieldKind{
	"id": textField, "version": textField, "name": textField, "description": textField,
	"status": textField, "min_game_version": textField, "max_game_version": textField,
	"tags": textListField, "depends": textListField, "conflicts_with": textListField,
	"locale": localeField, "category": categoryField, "downloads": downloadsField,
	"author": serverField, "author_id": serverField, "source_urls": serverField, "variant_conflict": serverField,
}

// downloadFields lists the accepted fields of the single new release.
var downloadFields = map[string]fieldKind{
	"version": textField, "archive_sha256": textField, "install_sha256": textField, "changelog": textField,
	"urls": serverField, "file_ids": serverField, "size_bytes": serverField,
}

var localeFields = map[string]bool{"lang": true, "name": true, "description": true}

// categories are the names of the game's CategoryType flags. The game reads them
// case-insensitively and combines several with commas ("Library, Gameplay").
var categories = []string{"Story", "Characters", "Gameplay", "Visual", "Audio", "UI", "Locale",
	"Library", "Engine", "Overhaul", "Tools", "Editor", "Debug", "Other"}

// CheckAuthorEntry returns an error naming the first field that the server does
// not accept from an author.
func CheckAuthorEntry(entry map[string]json.RawMessage) error {
	for name, raw := range entry {
		kind, known := authorFields[name]
		if !known {
			return fmt.Errorf("field %q is not accepted in author uploads", name)
		}
		if !validField(kind, raw) {
			return fmt.Errorf("field %q has an unsupported value", name)
		}
	}
	return nil
}

func validField(kind fieldKind, raw json.RawMessage) bool {
	switch kind {
	case textField:
		var s string
		return json.Unmarshal(raw, &s) == nil && !isNull(raw)
	case textListField:
		// Elements are checked one by one: null inside a list would decode to ""
		// here but reach the game as a null element.
		var items []json.RawMessage
		if json.Unmarshal(raw, &items) != nil || isNull(raw) {
			return false
		}
		for _, item := range items {
			if !validField(textField, item) {
				return false
			}
		}
		return true
	case localeField:
		var items []json.RawMessage
		if json.Unmarshal(raw, &items) != nil || isNull(raw) {
			return false
		}
		for _, item := range items {
			var locale map[string]json.RawMessage
			if json.Unmarshal(item, &locale) != nil || isNull(item) {
				return false
			}
			for name, value := range locale {
				if !localeFields[name] || !validField(textField, value) {
					return false
				}
			}
		}
		return true
	case categoryField:
		var s string
		if json.Unmarshal(raw, &s) != nil || isNull(raw) {
			return false
		}
		for _, part := range strings.Split(s, ",") {
			if !knownCategory(strings.TrimSpace(part)) {
				return false
			}
		}
		return true
	case downloadsField:
		var list []map[string]json.RawMessage
		if json.Unmarshal(raw, &list) != nil || len(list) != 1 || list[0] == nil {
			return false
		}
		for name, value := range list[0] {
			kind, known := downloadFields[name]
			if !known || !validField(kind, value) {
				return false
			}
		}
		return true
	case serverField:
		return true
	}
	return false
}

func knownCategory(name string) bool {
	for _, category := range categories {
		if strings.EqualFold(name, category) {
			return true
		}
	}
	return false
}

func isNull(raw json.RawMessage) bool { return strings.TrimSpace(string(raw)) == "null" }
