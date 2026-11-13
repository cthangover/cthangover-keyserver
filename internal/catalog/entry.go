package catalog

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Author uploads are untrusted input that the server hands to every player of
// the section. The game consumes typed catalog records, so a JSON type mistake
// would hide the record. CheckAuthorEntry accepts known fields with exact JSON
// types; category names themselves are arbitrary authored strings.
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
	"locale": localeField, "categories": categoryField, "downloads": downloadsField,
	"author": serverField, "author_id": serverField, "source_urls": serverField, "variant_conflict": serverField,
}

// downloadFields lists the accepted fields of the single new release.
var downloadFields = map[string]fieldKind{
	"version": textField, "archive_sha256": textField, "install_sha256": textField, "changelog": textField,
	"urls": serverField, "file_ids": serverField, "size_bytes": serverField,
}

var localeFields = map[string]bool{"lang": true, "name": true, "description": true}

// CheckAuthorEntry returns an error naming the first field that the server does
// not accept from an author.
func CheckAuthorEntry(entry map[string]json.RawMessage) error {
	for name, raw := range entry {
		kind, known := authorFields[name]
		if !known {
			return fmt.Errorf("field %q is not accepted in author uploads", name)
		}
		if kind == categoryField {
			if err := ValidateCategories(entry); err != nil {
				return err
			}
			continue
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
		return ValidateCategories(map[string]json.RawMessage{"categories": raw}) == nil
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

// ValidateCategories bounds untrusted JSON input, not the vocabulary authors
// may use. Every string is a category name, with its authored spelling intact.
func ValidateCategories(entry map[string]json.RawMessage) error {
	if _, legacy := entry["category"]; legacy {
		return fmt.Errorf("category is no longer accepted; use categories (a JSON array of strings)")
	}
	raw, exists := entry["categories"]
	if !exists {
		return nil
	}
	var items []json.RawMessage
	if json.Unmarshal(raw, &items) != nil || isNull(raw) {
		return fmt.Errorf("categories must be a JSON array of strings")
	}
	if len(items) > 32 {
		return fmt.Errorf("categories exceeds the server input limit of 32 strings")
	}
	for _, item := range items {
		var name string
		if json.Unmarshal(item, &name) != nil || isNull(item) {
			return fmt.Errorf("categories must be a JSON array of strings")
		}
		if utf8.RuneCountInString(name) > 64 {
			return fmt.Errorf("categories exceeds the server input limit of 64 characters per string")
		}
		for _, c := range name {
			if unicode.IsControl(c) {
				return fmt.Errorf("categories contains control characters, which exceed the server input policy")
			}
		}
	}
	return nil
}

func isNull(raw json.RawMessage) bool { return strings.TrimSpace(string(raw)) == "null" }
