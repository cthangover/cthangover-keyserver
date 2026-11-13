// Package catalog validates owner-supplied catalog sections for local import.
package catalog

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"

	"cthangover/keyserver/internal/ticket"
)

// MaxArchiveBytes limits one mod archive everywhere it enters the server: local
// import, author upload and storage-root snapshots. The client reads the same
// value from GET /v1/publishing before packaging.
const MaxArchiveBytes int64 = 200 << 20

type Section struct {
	ID          string            `json:"id"`
	Mods        []json.RawMessage `json:"mods"`
	Collections []json.RawMessage `json:"collections"`
}
type Source struct {
	Sections []Section `json:"sections"`
	Files    []File    `json:"files"`
}
type File struct {
	ID     string `json:"id"`
	Path   string `json:"path"`
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"-"`
}
type Bundle struct {
	Entries  []Entry
	Files    []File
	Sections []string
}
type Entry struct {
	Section, Kind, ID string
	Data              []byte
}
type Meta struct {
	Version       int    `json:"version"`
	LinksExpireAt string `json:"links_expire_at,omitempty"`
}
type Catalog struct {
	Meta        Meta              `json:"catalog"`
	Mods        []json.RawMessage `json:"mods"`
	Collections []json.RawMessage `json:"collections"`
}

func Empty() Catalog { return Catalog{Meta{Version: 1}, []json.RawMessage{}, []json.RawMessage{}} }

// Parse requires duplicate entries in different sections to have identical
// content. Unioning sections must never choose an arbitrary conflicting build.
func Parse(raw []byte) (Bundle, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var source Source
	if err := d.Decode(&source); err != nil {
		return Bundle{}, errors.New("invalid catalog source JSON")
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return Bundle{}, errors.New("trailing catalog data")
	}
	files := map[string]File{}
	for n, f := range source.Files {
		if !ticket.ValidSection(f.ID) || !fs.ValidPath(f.Path) || strings.ContainsAny(f.Path, `\:`) || len(f.SHA256) != 64 {
			return Bundle{}, errors.New("invalid file ID, relative path, or SHA-256")
		}
		if _, err := hex.DecodeString(f.SHA256); err != nil {
			return Bundle{}, errors.New("invalid file SHA-256")
		}
		f.SHA256 = strings.ToLower(f.SHA256)
		if f.Name == "" {
			f.Name = path.Base(f.Path)
		}
		if f.Name != path.Base(f.Name) || len(f.Name) > 128 || strings.ContainsAny(f.Name, "\\\r\n\x00") {
			return Bundle{}, errors.New("invalid download filename")
		}
		if _, ok := files[f.ID]; ok {
			return Bundle{}, errors.New("duplicate file ID")
		}
		files[f.ID] = f
		source.Files[n] = f
	}
	sections := map[string]bool{}
	identities := map[string][]byte{}
	var entries []Entry
	for _, section := range source.Sections {
		if !ticket.ValidSection(section.ID) || sections[section.ID] {
			return Bundle{}, errors.New("invalid or duplicate section ID")
		}
		sections[section.ID] = true
		local := map[string]bool{}
		for _, group := range []struct {
			kind  string
			items []json.RawMessage
		}{{"mod", section.Mods}, {"collection", section.Collections}} {
			for _, raw := range group.items {
				var object map[string]json.RawMessage
				if err := json.Unmarshal(raw, &object); err != nil || object == nil {
					return Bundle{}, errors.New("catalog entry must be an object")
				}
				if group.kind == "mod" {
					if err := ValidateCategories(object); err != nil {
						return Bundle{}, err
					}
				}
				var id string
				if err := json.Unmarshal(object["id"], &id); err != nil || !ticket.ValidSection(id) {
					return Bundle{}, errors.New("invalid catalog entry ID")
				}
				key := group.kind + ":" + id
				if local[key] {
					return Bundle{}, fmt.Errorf("duplicate entry in section %s", section.ID)
				}
				local[key] = true
				if err := validateDownloads(object, files); err != nil {
					return Bundle{}, err
				}
				// Canonicalize object keys and insignificant whitespace before
				// comparing copies. Keep all engine-specific entry properties.
				// Decode with UseNumber to preserve integer sizes exactly.
				decoder := json.NewDecoder(bytes.NewReader(raw))
				decoder.UseNumber()
				var obj any
				if err := decoder.Decode(&obj); err != nil {
					return Bundle{}, err
				}
				canonical, err := json.Marshal(obj)
				if err != nil {
					return Bundle{}, err
				}
				if previous, ok := identities[key]; ok && !bytes.Equal(previous, canonical) {
					return Bundle{}, fmt.Errorf("conflicting copies of %s", key)
				}
				identities[key] = canonical
				entries = append(entries, Entry{section.ID, group.kind, id, canonical})
			}
		}
	}
	if len(source.Sections) > 1000 || len(entries) > 20000 || len(source.Files) > 10000 {
		return Bundle{}, errors.New("catalog source exceeds configured limits")
	}
	sectionIDs := make([]string, 0, len(source.Sections))
	for _, section := range source.Sections {
		sectionIDs = append(sectionIDs, section.ID)
	}
	return Bundle{Entries: entries, Files: source.Files, Sections: sectionIDs}, nil
}

// VerifyFiles runs only during the owner's local import, not per download.
func VerifyFiles(rootPath string, bundle *Bundle) error {
	if len(bundle.Files) == 0 {
		return nil
	}
	root, err := os.OpenRoot(rootPath)
	if err != nil {
		return err
	}
	defer root.Close()
	for n, f := range bundle.Files {
		file, err := root.Open(f.Path)
		if err != nil {
			return err
		}
		stat, err := file.Stat()
		if err != nil {
			file.Close()
			return err
		}
		if !stat.Mode().IsRegular() {
			file.Close()
			return errors.New("archive must be a regular file")
		}
		if stat.Size() > MaxArchiveBytes {
			file.Close()
			return fmt.Errorf("archive exceeds 200 MiB: %s", f.ID)
		}
		h := sha256.New()
		size, err := io.Copy(h, file)
		after, statErr := file.Stat()
		file.Close()
		if err != nil {
			return err
		}
		if statErr != nil {
			return statErr
		}
		if stat.Size() != size || after.Size() != size || !after.ModTime().Equal(stat.ModTime()) {
			return errors.New("archive changed during import")
		}
		if hex.EncodeToString(h.Sum(nil)) != f.SHA256 {
			return fmt.Errorf("archive SHA-256 mismatch: %s", f.ID)
		}
		bundle.Files[n].Size = size
	}
	return nil
}

func validateDownloads(object map[string]json.RawMessage, files map[string]File) error {
	if _, ok := object["downloads"]; !ok {
		return nil
	}
	var downloads []map[string]json.RawMessage
	if err := json.Unmarshal(object["downloads"], &downloads); err != nil {
		return errors.New("invalid downloads array")
	}
	for _, d := range downloads {
		if _, ok := d["urls"]; ok {
			return errors.New("static download URLs are prohibited; use file_ids")
		}
		var ids []string
		if err := json.Unmarshal(d["file_ids"], &ids); err != nil || len(ids) == 0 || len(ids) > 8 {
			return errors.New("each download requires 1..8 file_ids")
		}
		var hash string
		for _, id := range ids {
			f, ok := files[id]
			if !ok {
				return errors.New("download refers to unknown file")
			}
			if hash != "" && hash != f.SHA256 {
				return errors.New("mirrors must contain identical bytes")
			}
			hash = f.SHA256
		}
		if v, ok := d["archive_sha256"]; ok {
			var provided string
			if err := json.Unmarshal(v, &provided); err != nil || !strings.EqualFold(provided, hash) {
				return errors.New("download SHA-256 differs from file SHA-256")
			}
		}
	}
	return nil
}
