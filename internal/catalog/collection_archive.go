package catalog

import (
	"archive/zip"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"reflect"
	"strings"
)

// CheckCollectionArchive binds the presentation package to its catalog DTO and
// rejects traversal, duplicate names, scripts and embedded mod archives.
func CheckCollectionArchive(reader io.ReaderAt, size int64, expected map[string]json.RawMessage) error {
	archive, err := zip.NewReader(reader, size)
	if err != nil {
		return errors.New("collection requires a ZIP package")
	}
	var cover string
	_ = json.Unmarshal(expected["cover"], &cover)
	seen := map[string]bool{}
	var document map[string]json.RawMessage
	var total uint64
	for _, file := range archive.File {
		name := file.Name
		if !fs.ValidPath(name) || name == "." || strings.ContainsAny(name, `\:`) || seen[strings.ToLower(name)] || file.Mode()&fs.ModeSymlink != 0 {
			return errors.New("invalid collection package path")
		}
		seen[strings.ToLower(name)] = true
		if name != "collection.json" && name != cover && !strings.HasPrefix(name, "locale/") {
			return errors.New("collection contains unrelated files")
		}
		if file.UncompressedSize64 > 64<<20 || total > 64<<20-file.UncompressedSize64 {
			return errors.New("collection expands beyond limit")
		}
		total += file.UncompressedSize64
		stream, e := file.Open()
		if e != nil {
			return e
		}
		raw, e := io.ReadAll(io.LimitReader(stream, 64<<20+1))
		stream.Close()
		if e != nil {
			return e
		}
		if name == "collection.json" {
			if json.Unmarshal(raw, &document) != nil || document == nil {
				return errors.New("invalid collection document")
			}
		}
	}
	if document == nil || cover != "" && !seen[strings.ToLower(cover)] {
		return errors.New("collection document or cover missing")
	}
	if err = CheckAuthorCollection(document); err != nil {
		return err
	}
	for _, key := range []string{"id", "version", "name", "description", "kind", "cover", "mechanics", "includes", "entry", "settings", "locale", "tags", "provides", "requires"} {
		var a, b any
		if raw, ok := document[key]; ok {
			if json.Unmarshal(raw, &a) != nil {
				return errors.New("invalid package metadata")
			}
		}
		if raw, ok := expected[key]; ok {
			if json.Unmarshal(raw, &b) != nil {
				return errors.New("invalid catalog metadata")
			}
		}
		if !reflect.DeepEqual(a, b) {
			return errors.New("package metadata differs from catalog")
		}
	}
	return nil
}
