package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"cthangover/keyserver/internal/authorname"
	"cthangover/keyserver/internal/ticket"
)

type authorNameQuery interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

// mod_owners, rather than untrusted JSON, is the source of identity. Empty
// owners (administrative imports) also reserve their displayed names. The
// check is global: a hidden section must not permit name impersonation.
func checkAuthorName(ctx context.Context, q authorNameQuery, authorID, name string) error {
	rows, err := q.QueryContext(ctx, `SELECT e.data FROM catalog_entries e LEFT JOIN mod_owners o ON o.id=e.id LEFT JOIN collection_owners c ON c.id=e.id WHERE COALESCE(CASE WHEN e.kind='mod' THEN o.author_id ELSE c.author_id END,'')<>?`, authorID)
	if err != nil {
		return err
	}
	defer rows.Close()
	key := authorname.Key(name)
	for rows.Next() {
		var data []byte
		var object struct {
			Author string `json:"author"`
		}
		if err = rows.Scan(&data); err != nil {
			return err
		}
		if err = json.Unmarshal(data, &object); err != nil {
			return err
		}
		if authorname.Key(object.Author) == key {
			return ErrAuthorName
		}
	}
	return rows.Err()
}

// RenameAuthor changes catalog and reconciliation metadata under SQLite's
// write lock. persist updates filesystem sources before commit, returning an
// undo action for any database failure. A process crash still requires rerunning
// the local command: filesystem and SQLite cannot share an atomic commit.
// Dry runs validate and enumerate without taking a write lock or writing files.
func (s *Store) RenameAuthor(ctx context.Context, id, name string, dry bool, persist func([]string) (func() error, error)) (mods []string, err error) {
	name = strings.TrimSpace(name)
	if !ticket.ValidSection(id) {
		return nil, errors.New("valid --author-id required")
	}
	if err = authorname.Validate(name); err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if !dry {
		// Even an author without mods needs serialization against publication.
		if _, err = tx.ExecContext(ctx, `UPDATE mod_owners SET author_id=author_id WHERE author_id=?`, id); err != nil {
			return nil, err
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT id FROM mod_owners WHERE author_id=? ORDER BY id`, id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var mod string
		if err = rows.Scan(&mod); err != nil {
			rows.Close()
			return nil, err
		}
		mods = append(mods, mod)
	}
	if err = errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	if len(mods) == 0 {
		return mods, nil
	}
	if err = checkAuthorName(ctx, tx, id, name); err != nil {
		return nil, err
	}
	var undo func() error
	if persist != nil {
		undo, err = persist(mods)
		if err != nil {
			return nil, err
		}
	}
	if dry {
		return mods, nil
	}
	defer func() {
		if err != nil && undo != nil {
			err = errors.Join(err, undo())
		}
	}()
	// Reconciliation's cached source must change too, or a later removal or
	// import could resurrect the old credit from repository_entries.data.
	for _, table := range []string{"catalog_entries", "repository_entries"} {
		query := `SELECT section,id,data FROM ` + table + ` WHERE id IN (SELECT id FROM mod_owners WHERE author_id=?)`
		if table == "catalog_entries" {
			query += ` AND kind='mod'`
		}
		rows, err = tx.QueryContext(ctx, query, id)
		if err != nil {
			return nil, err
		}
		type change struct {
			section, mod string
			data         []byte
		}
		var changes []change
		for rows.Next() {
			var c change
			if err = rows.Scan(&c.section, &c.mod, &c.data); err != nil {
				rows.Close()
				return nil, err
			}
			var object map[string]json.RawMessage
			if err = json.Unmarshal(c.data, &object); err != nil {
				rows.Close()
				return nil, err
			}
			object["author"], _ = json.Marshal(name)
			c.data, err = json.Marshal(object)
			if err != nil {
				rows.Close()
				return nil, err
			}
			changes = append(changes, c)
		}
		if err = errors.Join(rows.Err(), rows.Close()); err != nil {
			return nil, err
		}
		for _, c := range changes {
			if table == "catalog_entries" {
				_, err = tx.ExecContext(ctx, `UPDATE catalog_entries SET data=? WHERE section=? AND kind='mod' AND id=?`, c.data, c.section, c.mod)
			} else {
				sum := sha256.Sum256(c.data)
				_, err = tx.ExecContext(ctx, `UPDATE repository_entries SET data=?,fingerprint=? WHERE section=? AND id=?`, c.data, hex.EncodeToString(sum[:]), c.section, c.mod)
			}
			if err != nil {
				return nil, err
			}
		}
	}
	err = tx.Commit()
	return mods, err
}
