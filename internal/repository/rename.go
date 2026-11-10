package repository

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"cthangover/keyserver/internal/store"
)

// RenameAuthor updates every version's sidecar, which overrides manifest
// credits during import. Immutable archives and their hashes never change.
// Run this local administration command with the storage scanner stopped.
func RenameAuthor(ctx context.Context, st *store.Store, directory, id, name string, dry bool) ([]string, error) {
	var root *os.Root
	defer func() {
		if root != nil {
			root.Close()
		}
	}()
	return st.RenameAuthor(ctx, id, strings.TrimSpace(name), dry, func(mods []string) (func() error, error) {
		// Authors without mods need no storage directory. Keep the root open
		// until the database commit or filesystem undo has finished.
		var err error
		root, err = os.OpenRoot(directory)
		if err != nil {
			return nil, err
		}
		r := &Repository{source: root}
		owned := map[string]bool{}
		for _, mod := range mods {
			owned[mod] = true
		}
		type change struct {
			path string
			old  []byte
			data []byte
		}
		var changes []change
		sections, err := readDir(root, ".")
		if err != nil {
			return nil, err
		}
		for _, section := range sections {
			if !section.IsDir() || section.Type()&os.ModeSymlink != 0 || !storageName(section.Name()) {
				continue
			}
			entries, err := readDir(root, section.Name())
			if err != nil {
				return nil, err
			}
			for _, mod := range entries {
				if !owned[mod.Name()] || !mod.IsDir() || mod.Type()&os.ModeSymlink != 0 {
					continue
				}
				base := section.Name() + "/" + mod.Name()
				var owner struct {
					AuthorID string `json:"author_id"`
				}
				if err = r.readJSON(base+"/.owner.json", &owner); err != nil && !os.IsNotExist(err) {
					return nil, err
				}
				if owner.AuthorID != "" && owner.AuthorID != id {
					return nil, fmt.Errorf("storage %s has a different owner", base)
				}
				versions, err := readDir(root, base)
				if err != nil {
					return nil, err
				}
				for _, version := range versions {
					if !version.IsDir() || version.Type()&os.ModeSymlink != 0 || !validVersion(version.Name()) {
						continue
					}
					path := base + "/" + version.Name() + "/.release.json"
					object := map[string]json.RawMessage{}
					if err = r.readJSON(path, &object); err != nil && !os.IsNotExist(err) {
						return nil, err
					}
					if object == nil {
						return nil, fmt.Errorf("storage %s: expected JSON object", path)
					}
					var releaseOwner string
					_ = json.Unmarshal(object["author_id"], &releaseOwner)
					if releaseOwner != "" && releaseOwner != id {
						return nil, fmt.Errorf("storage %s has a different owner", path)
					}
					// Preserve the exact old bytes for rollback, including the
					// absence of a sidecar for source folders and imported ZIPs.
					var old []byte
					if err == nil {
						f, e := root.Open(path)
						if e != nil {
							return nil, e
						}
						old, e = io.ReadAll(io.LimitReader(f, 256<<10+1))
						f.Close()
						if e != nil {
							return nil, e
						}
					}
					object["author"], _ = json.Marshal(strings.TrimSpace(name))
					object["author_id"], _ = json.Marshal(id)
					data, err := json.Marshal(object)
					if err != nil {
						return nil, err
					}
					changes = append(changes, change{path, old, data})
				}
			}
		}
		applied := 0
		undo := func() error {
			var problems []error
			for n := applied - 1; n >= 0; n-- {
				c := changes[n]
				if c.old == nil {
					problems = append(problems, root.Remove(c.path))
				} else {
					problems = append(problems, r.writeAtomic(c.path, strings.NewReader(string(c.old)), true))
				}
			}
			return errors.Join(problems...)
		}
		if !dry {
			for _, c := range changes {
				if err = ctx.Err(); err == nil {
					err = r.writeAtomic(c.path, strings.NewReader(string(c.data)), true)
				}
				if err != nil {
					return nil, errors.Join(err, undo())
				}
				applied++
			}
		}
		return undo, nil
	})
}
