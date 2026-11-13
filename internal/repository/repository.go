// Package repository indexes an administrative section/mod/version directory.
// It snapshots releases into a separate immutable archive root. It never serves
// mutable WinSCP paths, follows external symlinks, executes mod code or needs keys.
package repository

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"cthangover/keyserver/internal/catalog"
	"cthangover/keyserver/internal/store"
	"cthangover/keyserver/internal/ticket"
)

const maxArchive = catalog.MaxArchiveBytes
const maxContent int64 = 1 << 30

type Repository struct {
	source   *os.Root
	archives *os.Root
	store    *store.Store
	mu       sync.Mutex
	prepared map[string]preparedRelease
	observed map[string]string
}

type sourceFile struct {
	Path     string
	Size     int64
	Modified int64
}

func New(directory, archiveDirectory string, archives *os.Root, s *store.Store) (*Repository, error) {
	if err := os.MkdirAll(directory, 0700); err != nil {
		return nil, err
	}
	sourcePath, err := filepath.Abs(directory)
	if err != nil {
		return nil, err
	}
	sourcePath, err = filepath.EvalSymlinks(sourcePath)
	if err != nil {
		return nil, err
	}
	archivePath, err := filepath.Abs(archiveDirectory)
	if err != nil {
		return nil, err
	}
	archivePath, err = filepath.EvalSymlinks(archivePath)
	if err != nil {
		return nil, err
	}
	for _, pair := range [][2]string{{sourcePath, archivePath}, {archivePath, sourcePath}} {
		rel, e := filepath.Rel(pair[0], pair[1])
		if e != nil {
			return nil, e
		}
		if rel == "." || rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return nil, errors.New("storage-root and files-root must be separate directories")
		}
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, err
	}
	if err = archives.Mkdir("snapshots", 0700); err != nil && !os.IsExist(err) {
		root.Close()
		return nil, err
	}
	return &Repository{source: root, archives: archives, store: s, observed: map[string]string{}, prepared: map[string]preparedRelease{}}, nil
}
func (r *Repository) Close() error { return r.source.Close() }

func readDir(root *os.Root, path string) ([]os.DirEntry, error) {
	f, err := root.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	entries, err := f.ReadDir(-1)
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	return entries, err
}
func (r *Repository) readJSON(path string, object any) error {
	f, err := r.source.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 256<<10+1))
	if err != nil {
		return err
	}
	if len(data) > 256<<10 {
		return errors.New("release metadata exceeds 256 KiB")
	}
	return json.Unmarshal(data, object)
}
func (r *Repository) files(path string) ([]sourceFile, error) {
	var result []sourceFile
	entries, err := readDir(r.source, path)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".filepart") {
			continue
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil, errors.New("symlinks are not mod content")
		}
		relative := path + "/" + name
		if entry.IsDir() {
			nested, e := r.files(relative)
			if e != nil {
				return nil, e
			}
			result = append(result, nested...)
		} else {
			info, e := entry.Info()
			if e != nil {
				return nil, e
			}
			if !info.Mode().IsRegular() {
				return nil, errors.New("release files must be regular")
			}
			result = append(result, sourceFile{relative, info.Size(), info.ModTime().UnixNano()})
		}
		if len(result) > 20000 {
			return nil, errors.New("release exceeds 20000 files")
		}
	}
	return result, nil
}

// Scan retains the previous catalog for incomplete or changing mods. Files must
// be identical in two scans, or have an explicit .ready marker. Administrators
// should upload into a hidden staging folder and rename it when finished.
func (r *Repository) Scan(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	sections, err := readDir(r.source, ".")
	if err != nil {
		return err
	}
	bundle := catalog.Bundle{}
	keep := map[string]bool{}
	var problems []error
	modSections := map[string]string{}
	for _, section := range sections {
		if !section.IsDir() || section.Type()&os.ModeSymlink != 0 || !storageName(section.Name()) {
			continue
		}
		sectionID := section.Name()
		bundle.Sections = append(bundle.Sections, sectionID)
		mods, e := readDir(r.source, sectionID)
		if e != nil {
			return e
		}
		for _, mod := range mods {
			if !mod.IsDir() || mod.Type()&os.ModeSymlink != 0 || !storageName(mod.Name()) {
				continue
			}
			id := mod.Name()
			key := sectionID + "/" + id
			keep[key] = true
			if previous, ok := modSections[id]; ok {
				problems = append(problems, fmt.Errorf("mod %s appears in both %s and %s", id, previous, sectionID))
				kept := bundle.Entries[:0]
				for _, e := range bundle.Entries {
					if e.ID != id {
						kept = append(kept, e)
					}
				}
				bundle.Entries = kept
				continue
			}
			modSections[id] = sectionID
			if err = ctx.Err(); err != nil {
				return err
			}
			entry, files, ready, e := r.buildMod(ctx, sectionID, id)
			if e != nil {
				problems = append(problems, fmt.Errorf("storage %s: %w", key, e))
				continue
			}
			if !ready {
				continue
			}
			bundle.Entries = append(bundle.Entries, entry)
			bundle.Files = append(bundle.Files, files...)
		}
	}
	conflicts, err := r.store.ReconcileRepository(ctx, bundle, keep)
	if err != nil {
		return err
	}
	return errors.Join(append(problems, conflicts...)...)
}

func (r *Repository) buildMod(ctx context.Context, section, id string) (catalog.Entry, []catalog.File, bool, error) {
	path := section + "/" + id
	versions, err := readDir(r.source, path)
	if err != nil {
		return catalog.Entry{}, nil, false, err
	}
	var owner struct {
		AuthorID string `json:"author_id"`
	}
	if err = r.readJSON(path+"/.owner.json", &owner); err != nil && !os.IsNotExist(err) {
		return catalog.Entry{}, nil, false, err
	}
	if owner.AuthorID != "" && !ticket.ValidSection(owner.AuthorID) {
		return catalog.Entry{}, nil, false, errors.New("invalid author_id in .owner.json")
	}
	type release struct {
		version string
		entry   map[string]json.RawMessage
		file    catalog.File
	}
	var releases []release
	pending := false
	for _, version := range versions {
		if !version.IsDir() || version.Type()&os.ModeSymlink != 0 || !validVersion(version.Name()) {
			continue
		}
		relative := path + "/" + version.Name()
		files, e := r.files(relative)
		if e != nil {
			return catalog.Entry{}, nil, false, e
		}
		// Include sidecar and owner changes even though dotfiles never enter a package.
		signature, _ := json.Marshal(files)
		for _, metadata := range []string{relative + "/.release.json", path + "/.owner.json"} {
			if f, e := r.source.Open(metadata); e == nil {
				stat, se := f.Stat()
				f.Close()
				if se != nil {
					return catalog.Entry{}, nil, false, se
				}
				signature = append(signature, []byte(fmt.Sprintf("%s:%d:%d", metadata, stat.Size(), stat.ModTime().UnixNano()))...)
			}
		}
		stamp := sha256.Sum256(signature)
		stampText := hex.EncodeToString(stamp[:])
		previous := r.observed[relative]
		r.observed[relative] = stampText
		marker, e := r.source.Open(relative + "/.ready")
		ready := e == nil
		if ready {
			marker.Close()
		}
		if previous != stampText && !ready {
			pending = true
			continue
		}
		var object map[string]json.RawMessage
		var file catalog.File
		if cached, ok := r.prepared[relative]; ok && cached.stamp == stampText {
			object = cloneObject(cached.entry)
			file = cached.file
		} else {
			object, file, e = r.buildRelease(ctx, relative, id, version.Name(), files)
			if e != nil {
				return catalog.Entry{}, nil, false, e
			}
			r.prepared[relative] = preparedRelease{stampText, cloneObject(object), file}
		}
		releases = append(releases, release{version.Name(), object, file})
	}
	if pending {
		return catalog.Entry{}, nil, false, nil
	}
	sort.SliceStable(releases, func(i, j int) bool { return store.CompareVersions(releases[i].version, releases[j].version) > 0 })
	object := map[string]json.RawMessage{}
	downloads := []json.RawMessage{}
	var archiveFiles []catalog.File
	if len(releases) > 0 {
		object = releases[0].entry
	}
	for _, release := range releases {
		downloads = append(downloads, release.entry["_download"])
		archiveFiles = append(archiveFiles, release.file)
	}
	delete(object, "_download")
	object["id"], _ = json.Marshal(id)
	object["downloads"], _ = json.Marshal(downloads)
	if owner.AuthorID != "" {
		object["author_id"], _ = json.Marshal(owner.AuthorID)
	}
	data, err := json.Marshal(object)
	return catalog.Entry{Section: section, Kind: "mod", ID: id, Data: data}, archiveFiles, true, err
}

func validVersion(s string) bool {
	if len(s) == 0 || len(s) > 64 || !(s[0] >= '0' && s[0] <= '9' || s[0] >= 'a' && s[0] <= 'z' || s[0] >= 'A' && s[0] <= 'Z') {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || strings.ContainsRune(".-+", c)) {
			return false
		}
	}
	return true
}

// CreateSection mirrors the persistent empty-section registry for WinSCP.
func (r *Repository) CreateSection(id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !storageName(id) {
		return ticket.ErrInvalid
	}
	err := r.source.Mkdir(id, 0700)
	if os.IsExist(err) {
		return nil
	}
	return err
}

// Publish mirrors only a committed, authorized HTTP upload. The scanner never
// sees rejected uploads. An immutable archive is written first; its small sidecar
// is atomically replaced last, so it is the version's filesystem commit point.
func (r *Repository) Publish(ctx context.Context, section, id, version string, file catalog.File, data []byte) error {
	return r.PublishEntity(ctx, "mod", section, id, version, file, data)
}

// PublishEntity atomically mirrors a collection separately from mod inventory.
func (r *Repository) PublishEntity(ctx context.Context, kind, section, id, version string, file catalog.File, data []byte) error {
	if kind != "mod" && kind != "collection" {
		return errors.New("invalid entity kind")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !storageName(section) || !storageName(id) || !validVersion(version) {
		return errors.New("invalid repository destination")
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(data, &object); err != nil {
		return err
	}
	// Preserve the server's authoritative author metadata, not the uploader's claim.
	current, err := r.store.Catalog(ctx, []string{section})
	if err != nil {
		return err
	}
	entries := current.Mods
	if kind == "collection" {
		entries = current.Collections
	}
	for _, raw := range entries {
		var entry map[string]json.RawMessage
		if json.Unmarshal(raw, &entry) != nil {
			continue
		}
		var storedID string
		_ = json.Unmarshal(entry["id"], &storedID)
		if storedID == id {
			for _, field := range []string{"author", "author_id"} {
				if value, ok := entry[field]; ok {
					object[field] = value
				} else {
					delete(object, field)
				}
			}
			break
		}
	}
	base := section
	if kind == "collection" {
		base += "/.collections"
	}
	directory := base + "/" + id + "/" + version
	for _, path := range []string{section, base, base + "/" + id, directory} {
		if err = r.source.Mkdir(path, 0700); err != nil && !os.IsExist(err) {
			return err
		}
	}
	extension := filepath.Ext(file.Name)
	archiveName := file.SHA256 + extension
	path := directory + "/" + archiveName
	input, err := r.archives.Open(file.Path)
	if err != nil {
		return err
	}
	defer input.Close()
	if err = r.writeAtomic(path, input, false); err != nil {
		return err
	}
	object["archive"], _ = json.Marshal(archiveName)
	encoded, err := json.Marshal(object)
	if err != nil {
		return err
	}
	if err = r.writeAtomic(directory+"/.release.json", strings.NewReader(string(encoded)), true); err != nil {
		return err
	}
	return r.writeAtomic(directory+"/.ready", strings.NewReader(""), true)
}
func (r *Repository) writeAtomic(path string, input io.Reader, replace bool) error {
	temporary := path + ".filepart"
	output, err := r.source.OpenFile(temporary, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer r.source.Remove(temporary)
	_, err = io.Copy(output, input)
	if err == nil {
		err = output.Sync()
	}
	closeErr := output.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if !replace {
		if existing, e := r.source.Open(path); e == nil {
			existing.Close()
			return nil
		}
	}
	return r.source.Rename(temporary, path)
}

// Valid IDs never start with a dot, so hidden staging folders are never indexed.
func storageName(s string) bool { return ticket.ValidSection(s) }
