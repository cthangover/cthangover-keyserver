package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"cthangover/keyserver/internal/catalog"
	"cthangover/keyserver/internal/ticket"
)

var ErrAuthorName = errors.New("author nickname is already used by another author; ask the catalog owner for a different nickname")
var ErrOwnership = errors.New("mod ID is reserved for another author or section")
var ErrRevoked = errors.New("publishing key is no longer active")
var ErrModLimit = errors.New("author mod limit reached")

// MaxModsPerAuthor bounds how many mod IDs one author_id may own. Ownership is
// permanent, so without the bound one key could reserve IDs without limit and
// fill the disk with releases. Administrator keys are exempt: they manage
// the catalog on the owner's behalf.
const MaxModsPerAuthor = 100

// AssignAuthor is local administration only: an imported mod cannot be claimed
// by copying its public author credit. Existing ownership cannot be reassigned.
func (s *Store) AssignAuthor(ctx context.Context, id, authorID string) error {
	if !ticket.ValidSection(id) || !ticket.ValidSection(authorID) {
		return ticket.ErrInvalid
	}
	result, err := s.db.ExecContext(ctx, `UPDATE mod_owners SET author_id=? WHERE id=? AND author_id=''`, authorID, id)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrOwnership
	}
	return nil
}

// Publish takes SQLite's write lock before checking ownership and revocation.
// Thus simultaneous first uploads cannot both acquire an ID, and an old key
// cannot commit an upload after the administrator's revocation has committed.
// File bytes already reside at a new immutable path, never an existing path.
// The upload session is marked committed (result) in the same transaction, so
// a completion retried after a lost response cannot publish twice.
func (s *Store) Publish(ctx context.Context, claims ticket.Claims, tokenHash, section, id string, data []byte, file catalog.File, uploadID string, result []byte, now time.Time, consentVersion ...string) error {
	return s.PublishEntity(ctx, "mod", claims, tokenHash, section, id, data, file, uploadID, result, now, consentVersion...)
}

// PublishEntity commits an independently owned mod or collection release.
func (s *Store) PublishEntity(ctx context.Context, kind string, claims ticket.Claims, tokenHash, section, id string, data []byte, file catalog.File, uploadID string, result []byte, now time.Time, consentVersion ...string) error {
	table := ownerTable(kind)
	if table == "" {
		return ErrOwnership
	}
	if claims.AuthorID == "" || !claims.Valid(now, claims.Audience) {
		return ErrRevoked
	}
	if !claims.AllowsSection(section) || !ticket.ValidSection(id) {
		return ErrOwnership
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// The INSERT is the first statement so the transaction holds the write
	// lock before the quota count: concurrent first uploads cannot overshoot.
	claimed, err := tx.ExecContext(ctx, fmt.Sprintf(`INSERT OR IGNORE INTO %s(id,author_id) VALUES(?,?)`, table), id, claims.AuthorID)
	if err != nil {
		return err
	}
	inserted, err := claimed.RowsAffected()
	if err != nil {
		return err
	}
	if inserted == 1 && !claims.Admin {
		var owned int
		if err = tx.QueryRowContext(ctx, fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE author_id=?`, table), claims.AuthorID).Scan(&owned); err != nil {
			return err
		}
		if owned > MaxModsPerAuthor {
			return ErrModLimit
		}
	}
	var active int
	if err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM tickets WHERE token_hash=? AND revoked_at IS NULL`, tokenHash).Scan(&active); err != nil {
		return err
	}
	if active != 1 {
		return ErrRevoked
	}
	if !claims.Admin && len(consentVersion) > 0 && consentVersion[0] != "" {
		if err = checkAuthorConsent(ctx, tx, claims.AuthorID, consentVersion[0]); err != nil {
			return err
		}
	}
	var owner string
	if err = tx.QueryRowContext(ctx, fmt.Sprintf(`SELECT author_id FROM %s WHERE id=?`, table), id).Scan(&owner); err != nil {
		return err
	}
	if owner != claims.AuthorID && !claims.Admin {
		return ErrOwnership
	}
	if !(claims.Admin && owner != claims.AuthorID) {
		if err = checkAuthorName(ctx, tx, claims.AuthorID, claims.User); err != nil {
			return err
		}
	}
	var previous []byte
	err = tx.QueryRowContext(ctx, fmt.Sprintf(`SELECT data FROM catalog_entries WHERE kind='%s' AND id=? AND section=?`, kind), id, section).Scan(&previous)
	if errors.Is(err, sql.ErrNoRows) {
		var elsewhere int
		if err = tx.QueryRowContext(ctx, fmt.Sprintf(`SELECT COUNT(*) FROM catalog_entries WHERE kind='%s' AND id=?`, kind), id).Scan(&elsewhere); err != nil {
			return err
		}
		if elsewhere != 0 {
			if !claims.Admin {
				return ErrOwnership
			}
			if err = tx.QueryRowContext(ctx, fmt.Sprintf(`SELECT data FROM catalog_entries WHERE kind='%s' AND id=? ORDER BY section LIMIT 1`, kind), id).Scan(&previous); err != nil {
				return err
			}
		}
	} else if err != nil {
		return err
	}
	// Retain older releases with their immutable file IDs; replacing the current
	// version is allowed for the owner and does not invalidate issued links.
	var object map[string]json.RawMessage
	if err = json.Unmarshal(data, &object); err != nil {
		return err
	}
	var fresh []map[string]json.RawMessage
	if err = json.Unmarshal(object["downloads"], &fresh); err != nil || len(fresh) != 1 {
		return errors.New("one new release required")
	}
	if len(previous) != 0 {
		var old struct {
			Downloads []map[string]json.RawMessage `json:"downloads"`
		}
		if err = json.Unmarshal(previous, &old); err != nil {
			return err
		}
		var freshVersion string
		if err = json.Unmarshal(fresh[0]["version"], &freshVersion); err != nil {
			return err
		}
		for _, release := range old.Downloads {
			var oldVersion string
			if err = json.Unmarshal(release["version"], &oldVersion); err != nil {
				return err
			}
			if oldVersion != freshVersion {
				fresh = append(fresh, release)
			}
		}
	}
	if len(fresh) > 128 {
		return errors.New("release history limit reached")
	}
	if claims.Admin && owner != claims.AuthorID {
		// Administrative updates preserve authorship, including reserved legacy
		// mods. Full access does not transfer ownership to the administrator.
		var oldObject map[string]json.RawMessage
		if len(previous) != 0 {
			if err = json.Unmarshal(previous, &oldObject); err != nil {
				return err
			}
		}
		object["author_id"], _ = json.Marshal(owner)
		if author, ok := oldObject["author"]; ok {
			object["author"] = author
		} else {
			delete(object, "author")
		}
	}
	object["downloads"], err = json.Marshal(fresh)
	if err != nil {
		return err
	}
	data, err = json.Marshal(object)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO catalog_sections(id) VALUES(?)`, section); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO catalog_files(id,path,name,sha256,size) VALUES(?,?,?,?,?)`, file.ID, file.Path, file.Name, file.SHA256, file.Size); err != nil {
		return err
	}
	// Copies imported into several sections remain identical, as required by
	// catalog.Parse. An update never adds visibility in a new section.
	if _, err = tx.ExecContext(ctx, fmt.Sprintf(`UPDATE catalog_entries SET data=? WHERE kind='%s' AND id=?`, kind), data, id); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, fmt.Sprintf(`INSERT INTO catalog_entries(section,kind,id,data) VALUES(?,'%s',?,?) ON CONFLICT(section,kind,id) DO UPDATE SET data=excluded.data`, kind), section, id, data); err != nil {
		return err
	}
	marked, err := tx.ExecContext(ctx, `UPDATE upload_sessions SET result=? WHERE id=? AND result IS NULL`, result, uploadID)
	if err != nil {
		return err
	}
	if n, err := marked.RowsAffected(); err != nil || n != 1 {
		return errors.Join(err, ErrUploadNotFound)
	}
	return tx.Commit()
}

// ownerTable only returns fixed SQL identifiers.
func ownerTable(kind string) string {
	switch kind {
	case "mod":
		return "mod_owners"
	case "collection":
		return "collection_owners"
	}
	return ""
}
