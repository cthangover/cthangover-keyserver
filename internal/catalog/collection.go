package catalog

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"strings"
)

// MaxCollectionBytes bounds covers, locale files and the collection document;
// referenced mods are never uploaded inside a collection package.
const MaxCollectionBytes int64 = 16 << 20

// CheckAuthorCollection validates the client DTO without accepting remote cover
// URLs or arbitrary fields that could poison a whole typed catalog response.
func CheckAuthorCollection(entry map[string]json.RawMessage) error {
	fields := map[string]fieldKind{"id": textField, "version": textField, "name": textField, "description": textField, "author": serverField, "author_id": serverField, "source_urls": serverField, "downloads": downloadsField, "locale": localeField, "tags": textListField, "provides": textListField, "requires": textListField}
	for key, raw := range entry {
		if kind, ok := fields[key]; ok {
			if !validField(kind, raw) {
				return fmt.Errorf("invalid collection field %s", key)
			}
			continue
		}
		switch key {
		case "kind":
			var value string
			if json.Unmarshal(raw, &value) != nil || (value != "Game" && value != "Frontend" && value != "Component" && value != "Toolset") {
				return fmt.Errorf("invalid collection kind")
			}
		case "cover":
			var value string
			if json.Unmarshal(raw, &value) != nil || !fs.ValidPath(value) || strings.ContainsAny(value, `\:`) || value == "." {
				return fmt.Errorf("cover must be a package path")
			}
		case "settings":
			var values map[string]json.RawMessage
			if json.Unmarshal(raw, &values) != nil || values == nil {
				return fmt.Errorf("invalid settings")
			}
			for _, value := range values {
				if !validField(textField, value) {
					return fmt.Errorf("invalid setting value")
				}
			}
		case "entry":
			if !collectionObject(raw, map[string]fieldKind{"scene": textField}, false) {
				return fmt.Errorf("invalid entry scene")
			}
		case "mechanics", "includes":
			var list []json.RawMessage
			if json.Unmarshal(raw, &list) != nil || list == nil {
				return fmt.Errorf("invalid collection list")
			}
			for _, item := range list {
				var fields map[string]fieldKind
				if key == "mechanics" {
					fields = map[string]fieldKind{"id": textField, "name": textField, "description": textField, "role": textField, "mods": textListField, "locale": localeField}
				} else {
					fields = map[string]fieldKind{"ref": textField, "role": textField, "label": textField, "note": textField}
				}
				if !collectionObject(item, fields, true) {
					return fmt.Errorf("invalid %s item", key)
				}
			}
		default:
			return fmt.Errorf("collection field %q is not accepted", key)
		}
	}
	return nil
}

func collectionObject(raw json.RawMessage, fields map[string]fieldKind, flags bool) bool {
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || object == nil {
		return false
	}
	for key, value := range object {
		if flags && (key == "optional" || key == "selected") {
			var flag bool
			if json.Unmarshal(value, &flag) != nil || isNull(value) {
				return false
			}
			continue
		}
		kind, ok := fields[key]
		if !ok || !validField(kind, value) {
			return false
		}
	}
	return true
}
