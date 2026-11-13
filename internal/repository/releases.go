package repository

import (
	"archive/zip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf16"

	"cthangover/keyserver/internal/catalog"
)

type preparedRelease struct {
	stamp string
	entry map[string]json.RawMessage
	file  catalog.File
}

func cloneObject(input map[string]json.RawMessage) map[string]json.RawMessage {
	output := map[string]json.RawMessage{}
	for k, v := range input {
		output[k] = v
	}
	return output
}

func (r *Repository) buildRelease(ctx context.Context, directory, id, version string, files []sourceFile) (map[string]json.RawMessage, catalog.File, error) {
	metadata := map[string]json.RawMessage{}
	if err := r.readJSON(directory+"/.release.json", &metadata); err != nil && !os.IsNotExist(err) {
		return nil, catalog.File{}, err
	}
	var archiveName string
	_ = json.Unmarshal(metadata["archive"], &archiveName)
	hasManifest := false
	for _, file := range files {
		if file.Path == directory+"/manifest.json" {
			hasManifest = true
		}
	}
	if archiveName == "" && !hasManifest {
		for _, file := range files {
			relative := strings.TrimPrefix(file.Path, directory+"/")
			ext := strings.ToLower(filepath.Ext(relative))
			if !strings.Contains(relative, "/") && (ext == ".zip" || ext == ".7z") {
				if archiveName != "" {
					return nil, catalog.File{}, errors.New("several archives: select one with archive in .release.json")
				}
				archiveName = relative
			}
		}
	}
	extension := ".zip"
	if archiveName != "" {
		if filepath.Base(archiveName) != archiveName || strings.ContainsAny(archiveName, "\\/:") {
			return nil, catalog.File{}, errors.New("invalid archive name")
		}
		extension = strings.ToLower(filepath.Ext(archiveName))
		if extension != ".zip" && extension != ".7z" {
			return nil, catalog.File{}, errors.New("expected ZIP or 7z")
		}
	}
	if archiveName == "" && !hasManifest {
		return nil, catalog.File{}, errors.New("version needs manifest.json or a ZIP/7z archive")
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, catalog.File{}, err
	}
	temporary := "snapshots/." + hex.EncodeToString(nonce) + ".tmp"
	output, err := r.archives.OpenFile(temporary, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return nil, catalog.File{}, err
	}
	defer output.Close()
	defer r.archives.Remove(temporary)
	sum := sha256.New()
	writer := io.MultiWriter(output, sum)
	if archiveName != "" {
		var selected *sourceFile
		for n := range files {
			if files[n].Path == directory+"/"+archiveName {
				selected = &files[n]
				break
			}
		}
		if selected == nil {
			return nil, catalog.File{}, errors.New("selected archive not found")
		}
		if selected.Size > maxArchive {
			return nil, catalog.File{}, errors.New("archive exceeds 200 MiB")
		}
		if _, err = r.copySource(ctx, *selected, writer); err != nil {
			return nil, catalog.File{}, err
		}
	} else {
		zw := zip.NewWriter(writer)
		var total int64
		for _, file := range files {
			if err = ctx.Err(); err != nil {
				zw.Close()
				return nil, catalog.File{}, err
			}
			total += file.Size
			if total > maxContent {
				zw.Close()
				return nil, catalog.File{}, errors.New("mod content exceeds 1 GiB")
			}
			relative := strings.TrimPrefix(file.Path, directory+"/")
			header := &zip.FileHeader{Name: relative, Method: zip.Deflate, Modified: time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)}
			header.SetMode(0644)
			entry, e := zw.CreateHeader(header)
			if e != nil {
				zw.Close()
				return nil, catalog.File{}, e
			}
			if _, e = r.copySource(ctx, file, entry); e != nil {
				zw.Close()
				return nil, catalog.File{}, e
			}
		}
		if err = zw.Close(); err != nil {
			return nil, catalog.File{}, err
		}
	}
	if err = output.Sync(); err != nil {
		return nil, catalog.File{}, err
	}
	stat, err := output.Stat()
	if err != nil {
		return nil, catalog.File{}, err
	}
	if stat.Size() > maxArchive {
		return nil, catalog.File{}, errors.New("archive exceeds 200 MiB")
	}
	contentHash := hex.EncodeToString(sum.Sum(nil))
	manifest := map[string]json.RawMessage{}
	installHash := ""
	if extension == ".zip" {
		manifest, installHash, err = inspectZip(output, stat.Size())
		if err != nil {
			return nil, catalog.File{}, err
		}
	} else {
		signature := make([]byte, 6)
		if _, err = output.ReadAt(signature, 0); err != nil || hex.EncodeToString(signature) != "377abcaf271c" {
			return nil, catalog.File{}, errors.New("invalid 7z signature")
		}
	}
	// Validate both inputs independently so an override cannot hide a malformed
	// package manifest from the release operator.
	for n, source := range []map[string]json.RawMessage{manifest, metadata} {
		if err := catalog.ValidateCategories(source); err != nil {
			label := "manifest.json"
			if n == 1 {
				label = ".release.json"
			}
			return nil, catalog.File{}, fmt.Errorf("%s: %w", label, err)
		}
	}
	object := map[string]json.RawMessage{}
	for n, source := range []map[string]json.RawMessage{manifest, metadata} {
		for _, field := range []string{"id", "version", "name", "author", "author_id", "description", "categories", "tags", "locale", "depends", "conflicts_with", "icon_url", "status", "min_game_version", "max_game_version"} {
			// Ownership is an administrative decision (.owner.json, .release.json
			// written by the server, assign-author). The package manifest is
			// written by whoever built the archive and must never claim a mod.
			if field == "author_id" && n == 0 {
				continue
			}
			if value, ok := source[field]; ok {
				object[field] = value
			}
		}
	}
	for field, wanted := range map[string]string{"id": id, "version": version} {
		var actual string
		if value, ok := object[field]; ok {
			if json.Unmarshal(value, &actual) != nil || actual != "" && actual != wanted {
				return nil, catalog.File{}, fmt.Errorf("%s differs from directory name", field)
			}
		}
		object[field], _ = json.Marshal(wanted)
	}
	if _, ok := object["name"]; !ok {
		object["name"], _ = json.Marshal(id)
	}
	var providedHash string
	_ = json.Unmarshal(metadata["install_sha256"], &providedHash)
	if providedHash == "" {
		var downloads []map[string]json.RawMessage
		_ = json.Unmarshal(metadata["downloads"], &downloads)
		for _, download := range downloads {
			var v string
			_ = json.Unmarshal(download["version"], &v)
			if v == version {
				_ = json.Unmarshal(download["install_sha256"], &providedHash)
			}
		}
	}
	if providedHash != "" {
		decoded, e := hex.DecodeString(providedHash)
		if e != nil || len(decoded) != 32 {
			return nil, catalog.File{}, errors.New("invalid install_sha256")
		}
		installHash = strings.ToLower(providedHash)
	}
	fileDigest := sha256.Sum256([]byte(extension + "/" + contentHash))
	fileID := hex.EncodeToString(fileDigest[:])
	path := "snapshots/" + contentHash + extension
	if err = output.Close(); err != nil {
		return nil, catalog.File{}, err
	}
	existing, e := r.archives.Open(path)
	if e == nil {
		existing.Close()
	} else if os.IsNotExist(e) {
		if err = r.archives.Rename(temporary, path); err != nil {
			return nil, catalog.File{}, err
		}
	} else {
		return nil, catalog.File{}, e
	}
	download := map[string]any{"version": version, "file_ids": []string{fileID}, "archive_sha256": contentHash, "size_bytes": stat.Size()}
	if installHash != "" {
		download["install_sha256"] = installHash
	}
	object["_download"], _ = json.Marshal(download)
	return object, catalog.File{ID: fileID, Path: path, Name: contentHash + extension, SHA256: contentHash, Size: stat.Size()}, nil
}

func (r *Repository) copySource(ctx context.Context, file sourceFile, output io.Writer) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	input, err := r.source.Open(file.Path)
	if err != nil {
		return 0, err
	}
	defer input.Close()
	before, err := input.Stat()
	if err != nil {
		return 0, err
	}
	if !before.Mode().IsRegular() || before.Size() != file.Size || before.ModTime().UnixNano() != file.Modified {
		return 0, errors.New("file changed before snapshot")
	}
	count, err := io.Copy(output, io.LimitReader(input, file.Size+1))
	if err != nil {
		return count, err
	}
	after, err := input.Stat()
	if err != nil {
		return count, err
	}
	if count != file.Size || after.Size() != file.Size || after.ModTime().UnixNano() != file.Modified {
		return count, errors.New("file changed during snapshot")
	}
	return count, ctx.Err()
}

// Hash each logical path + bytes, then concatenate binary hashes in the same
// ordinal-ignore-case UTF-16 path order as the game's InstallContentHasher.
func inspectZip(file *os.File, size int64) (map[string]json.RawMessage, string, error) {
	archive, err := zip.NewReader(file, size)
	if err != nil {
		return nil, "", err
	}
	manifest := map[string]json.RawMessage{}
	hashes := map[string][]byte{}
	names := []string{}
	seen := map[string]bool{}
	var total uint64
	if len(archive.File) > 20000 {
		return nil, "", errors.New("ZIP exceeds 20000 entries")
	}
	encrypted := false
	for _, entry := range archive.File {
		if entry.FileInfo().IsDir() {
			continue
		}
		if !fs.ValidPath(entry.Name) || strings.ContainsAny(entry.Name, "\\:") || entry.Mode()&os.ModeSymlink != 0 {
			return nil, "", errors.New("unsafe ZIP entry")
		}
		lower := strings.ToUpper(entry.Name)
		if seen[lower] {
			return nil, "", errors.New("case-ambiguous ZIP entries")
		}
		seen[lower] = true
		if entry.Flags&1 != 0 {
			encrypted = true
			continue
		}
		total += entry.UncompressedSize64
		if total > uint64(maxContent) {
			return nil, "", errors.New("ZIP content exceeds 1 GiB")
		}
		hidden := false
		for _, part := range strings.Split(entry.Name, "/") {
			if strings.HasPrefix(part, ".") {
				hidden = true
			}
		}
		if hidden {
			continue
		}
		input, e := entry.Open()
		if e != nil {
			return nil, "", e
		}
		digest := sha256.New()
		digest.Write([]byte(entry.Name))
		var metadata []byte
		if entry.Name == "manifest.json" {
			metadata, e = io.ReadAll(io.LimitReader(input, 256<<10+1))
			if e == nil && len(metadata) > 256<<10 {
				e = errors.New("manifest exceeds 256 KiB")
			}
			if e == nil {
				e = json.Unmarshal(metadata, &manifest)
			}
			if e == nil {
				_, e = digest.Write(metadata)
			}
		} else {
			_, e = io.Copy(digest, io.LimitReader(input, maxContent+1))
		}
		input.Close()
		if e != nil {
			return nil, "", e
		}
		hashes[entry.Name] = digest.Sum(nil)
		names = append(names, entry.Name)
	}
	if encrypted {
		return manifest, "", nil
	}
	// Wrapper ZIPs remain downloadable, with optional metadata; a root manifest
	// is necessary to calculate the engine's logical install hash correctly.
	if len(manifest) == 0 {
		return manifest, "", nil
	}
	sort.Slice(names, func(i, j int) bool { return ordinalLess(names[i], names[j]) })
	var aggregate hash.Hash = sha256.New()
	for _, name := range names {
		aggregate.Write(hashes[name])
	}
	return manifest, hex.EncodeToString(aggregate.Sum(nil)), nil
}
func ordinalLess(a, b string) bool {
	left, right := utf16.Encode([]rune(strings.ToUpper(a))), utf16.Encode([]rune(strings.ToUpper(b)))
	for i := 0; i < len(left) && i < len(right); i++ {
		if left[i] != right[i] {
			return left[i] < right[i]
		}
	}
	return len(left) < len(right)
}
