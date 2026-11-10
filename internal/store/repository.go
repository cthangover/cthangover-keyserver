package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"cthangover/keyserver/internal/catalog"
	"cthangover/keyserver/internal/ticket"
)

// ReconcileRepository applies a complete administrative filesystem inventory.
// Fingerprints prevent unchanged disk releases from overwriting a later HTTP
// update. Removed disk releases are withdrawn only when their immutable file ID
// still belongs to that inventory; HTTP versions and old download grants survive.
//
// A disk mod whose ID already belongs to an author is merged only when its
// folder names that same author (.owner.json or the server-written
// .release.json). Otherwise an author who reserved the ID first would inherit
// the administrator's package, its sections and its future updates. Such mods
// are skipped and returned as problems; the rest of the inventory is applied.
func (s *Store) ReconcileRepository(ctx context.Context, bundle catalog.Bundle, keep map[string]bool) ([]error, error) {
	var problems []error
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	presentSections := map[string]bool{}
	for _, section := range bundle.Sections {
		presentSections[section] = true
		if _, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO repository_sections(id) VALUES(?)`, section); err != nil {
			return nil, err
		}
		if _, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO catalog_sections(id) VALUES(?)`, section); err != nil {
			return nil, err
		}
	}
	desired := map[string]catalog.Entry{}
	for _, entry := range bundle.Entries {
		desired[entry.Section+"/"+entry.ID] = entry
	}
	rows, err := tx.QueryContext(ctx, `SELECT section,id FROM repository_entries`)
	if err != nil {
		return nil, err
	}
	var removed []catalog.Entry
	for rows.Next() {
		var section, id string
		if err = rows.Scan(&section, &id); err != nil {
			rows.Close()
			return nil, err
		}
		key := section + "/" + id
		if _, ok := desired[key]; !ok && !keep[key] {
			removed = append(removed, catalog.Entry{Section: section, Kind: "mod", ID: id, Data: []byte(`{"downloads":[]}`)})
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	for _, entry := range removed {
		desired[entry.Section+"/"+entry.ID] = entry
	}
	for _, file := range bundle.Files {
		var old catalog.File
		err = tx.QueryRowContext(ctx, `SELECT path,name,sha256,size FROM catalog_files WHERE id=?`, file.ID).Scan(&old.Path, &old.Name, &old.SHA256, &old.Size)
		if err == nil {
			if old.Path != file.Path || old.Name != file.Name || old.SHA256 != file.SHA256 || old.Size != file.Size {
				return nil, errors.New("repository file identity conflict")
			}
		} else if errors.Is(err, sql.ErrNoRows) {
			if _, err = tx.ExecContext(ctx, `INSERT INTO catalog_files(id,path,name,sha256,size) VALUES(?,?,?,?,?)`, file.ID, file.Path, file.Name, file.SHA256, file.Size); err != nil {
				return nil, err
			}
		} else {
			return nil, err
		}
	}
	for _, entry := range desired {
		sum := sha256.Sum256(entry.Data)
		fingerprint := hex.EncodeToString(sum[:])
		var previousSource []byte
		var previousFingerprint string
		err = tx.QueryRowContext(ctx, `SELECT fingerprint,data FROM repository_entries WHERE section=? AND id=?`, entry.Section, entry.ID).Scan(&previousFingerprint, &previousSource)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		if previousFingerprint == fingerprint {
			continue
		}
		var fresh map[string]json.RawMessage
		if err = json.Unmarshal(entry.Data, &fresh); err != nil {
			return nil, err
		}
		var existing []byte
		err = tx.QueryRowContext(ctx, `SELECT data FROM catalog_entries WHERE kind='mod' AND id=? ORDER BY section LIMIT 1`, entry.ID).Scan(&existing)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		var current map[string]json.RawMessage
		if len(existing) > 0 {
			if err = json.Unmarshal(existing, &current); err != nil {
				return nil, err
			}
		}
		var requestedOwner string
		_ = json.Unmarshal(fresh["author_id"], &requestedOwner)
		if len(releaseList(fresh)) != 0 {
			var registered string
			err = tx.QueryRowContext(ctx, `SELECT author_id FROM mod_owners WHERE id=?`, entry.ID).Scan(&registered)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return nil, err
			}
			if registered != "" && registered != requestedOwner {
				// The fingerprint is not stored, so the conflict is reported on
				// every scan until the administrator renames or assigns the mod.
				problems = append(problems, fmt.Errorf("storage %s/%s: mod ID belongs to author %q; put .owner.json with this author_id to merge, or rename the mod", entry.Section, entry.ID, registered))
				continue
			}
		}
		incoming := releaseList(fresh)
		managed := map[string]bool{}
		var oldSource map[string]json.RawMessage
		if len(previousSource) > 0 {
			if err = json.Unmarshal(previousSource, &oldSource); err != nil {
				return nil, err
			}
			for _, release := range releaseList(oldSource) {
				for _, id := range releaseIDs(release) {
					managed[id] = true
				}
			}
		}
		versions := map[string]bool{}
		for _, release := range incoming {
			versions[releaseVersion(release)] = true
		}
		for _, release := range releaseList(current) {
			owned := false
			for _, id := range releaseIDs(release) {
				if managed[id] {
					owned = true
				}
			}
			if !owned && !versions[releaseVersion(release)] {
				incoming = append(incoming, release)
			}
		}
		sort.SliceStable(incoming, func(i, j int) bool {
			return CompareVersions(releaseVersion(incoming[i]), releaseVersion(incoming[j])) > 0
		})
		if len(incoming) == 0 {
			if _, err = tx.ExecContext(ctx, `DELETE FROM catalog_entries WHERE section=? AND kind='mod' AND id=?`, entry.Section, entry.ID); err != nil {
				return nil, err
			}
		} else {
			if len(incoming) > 128 {
				return nil, errors.New("repository mod exceeds 128 releases")
			}
			if requestedOwner != "" && !ticket.ValidSection(requestedOwner) {
				return nil, errors.New("invalid repository author_id")
			}
			if _, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO mod_owners(id,author_id) VALUES(?,?)`, entry.ID, requestedOwner); err != nil {
				return nil, err
			}
			if requestedOwner != "" {
				if _, err = tx.ExecContext(ctx, `UPDATE mod_owners SET author_id=? WHERE id=? AND author_id=''`, requestedOwner, entry.ID); err != nil {
					return nil, err
				}
			}
			var owner string
			if err = tx.QueryRowContext(ctx, `SELECT author_id FROM mod_owners WHERE id=?`, entry.ID).Scan(&owner); err != nil {
				return nil, err
			}
			if len(releaseList(fresh)) == 0 {
				fresh = current
			}
			if fresh == nil {
				fresh = map[string]json.RawMessage{}
			}
			fresh["id"], _ = json.Marshal(entry.ID)
			fresh["author_id"], _ = json.Marshal(owner)
			if owner != "" && len(existing) > 0 {
				if author, ok := current["author"]; ok {
					fresh["author"] = author
				}
			}
			fresh["version"], _ = json.Marshal(releaseVersion(incoming[0]))
			fresh["downloads"], _ = json.Marshal(incoming)
			data, marshalErr := json.Marshal(fresh)
			if marshalErr != nil {
				return nil, marshalErr
			}
			if _, err = tx.ExecContext(ctx, `UPDATE catalog_entries SET data=? WHERE kind='mod' AND id=?`, data, entry.ID); err != nil {
				return nil, err
			}
			if _, err = tx.ExecContext(ctx, `INSERT INTO catalog_entries(section,kind,id,data) VALUES(?,'mod',?,?) ON CONFLICT(section,kind,id) DO UPDATE SET data=excluded.data`, entry.Section, entry.ID, data); err != nil {
				return nil, err
			}
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO repository_entries(section,id,fingerprint,data) VALUES(?,?,?,?) ON CONFLICT(section,id) DO UPDATE SET fingerprint=excluded.fingerprint,data=excluded.data`, entry.Section, entry.ID, fingerprint, entry.Data); err != nil {
			return nil, err
		}
	}
	sectionRows, err := tx.QueryContext(ctx, `SELECT id FROM repository_sections`)
	if err != nil {
		return nil, err
	}
	var removedSections []string
	for sectionRows.Next() {
		var id string
		if err = sectionRows.Scan(&id); err != nil {
			sectionRows.Close()
			return nil, err
		}
		if !presentSections[id] {
			removedSections = append(removedSections, id)
		}
	}
	err = sectionRows.Err()
	sectionRows.Close()
	if err != nil {
		return nil, err
	}
	for _, id := range removedSections {
		if _, err = tx.ExecContext(ctx, `DELETE FROM catalog_sections WHERE id=? AND NOT EXISTS(SELECT 1 FROM catalog_entries WHERE section=?)`, id, id); err != nil {
			return nil, err
		}
		if _, err = tx.ExecContext(ctx, `DELETE FROM repository_sections WHERE id=?`, id); err != nil {
			return nil, err
		}
	}
	return problems, tx.Commit()
}

func releaseList(object map[string]json.RawMessage) []map[string]json.RawMessage {
	var list []map[string]json.RawMessage
	_ = json.Unmarshal(object["downloads"], &list)
	return list
}
func releaseIDs(release map[string]json.RawMessage) []string {
	var ids []string
	_ = json.Unmarshal(release["file_ids"], &ids)
	return ids
}
func releaseVersion(release map[string]json.RawMessage) string {
	var version string
	_ = json.Unmarshal(release["version"], &version)
	return version
}

// CompareVersions follows the engine's numeric, zero-padded segment ordering.
func CompareVersions(a, b string) int {
	left, right := strings.Split(a, "."), strings.Split(b, ".")
	n := len(left)
	if len(right) > n {
		n = len(right)
	}
	for i := 0; i < n; i++ {
		x, y := "0", "0"
		if i < len(left) {
			x = left[i]
		}
		if i < len(right) {
			y = right[i]
		}
		xi, xe := strconv.ParseInt(x, 10, 64)
		yi, ye := strconv.ParseInt(y, 10, 64)
		if xe == nil && ye == nil {
			if xi < yi {
				return -1
			}
			if xi > yi {
				return 1
			}
		} else {
			if c := strings.Compare(x, y); c != 0 {
				return c
			}
		}
	}
	return 0
}
