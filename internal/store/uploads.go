package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"cthangover/keyserver/internal/ticket"
)

// Upload is one resumable publishing transfer. Its bytes live in the files root
// at uploads/<FileID>.archive and the received offset is that file's length, so
// neither a dropped connection nor a server restart loses what reached the disk.
type Upload struct {
	ID, AuthorID, TokenHash, Section, ModID, Version, Kind string
	Entry                                                  []byte
	FileID, Extension, SHA256                              string
	Size                                                   int64
	// Result is the stored 201 response once committed; a repeated completion
	// after a lost response returns it instead of publishing twice.
	Result []byte
}

// MaxUploadsPerAuthor bounds unfinished sessions (and so disk use) per author.
// Opening one more drops the least recently active session instead of
// refusing: an abandoned transfer never blocks a new one.
const MaxUploadsPerAuthor = 4

// UploadIdle is how long a session survives without any received byte.
const UploadIdle = 24 * time.Hour

var ErrUploadNotFound = errors.New("upload session not found")

// OpenUpload resumes the author's unfinished session for the same release bytes
// (section, mod, version, hash and size), or creates u. The file IDs of dropped
// sessions are returned so the caller removes their bytes.
func (s *Store) OpenUpload(ctx context.Context, u Upload, now time.Time) (Upload, []string, error) {
	if u.Kind == "" {
		u.Kind = "mod"
	}
	if ownerTable(u.Kind) == "" {
		return Upload{}, nil, ErrOwnership
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Upload{}, nil, err
	}
	defer tx.Rollback()
	var id, fileID string
	err = tx.QueryRowContext(ctx, `SELECT id,file_id FROM upload_sessions WHERE author_id=? AND section=? AND mod_id=? AND version=? AND sha256=? AND size=? AND extension=? AND kind=? AND result IS NULL`,
		u.AuthorID, u.Section, u.ModID, u.Version, u.SHA256, u.Size, u.Extension, u.Kind).Scan(&id, &fileID)
	if err == nil {
		u.ID, u.FileID = id, fileID
		if _, err = tx.ExecContext(ctx, `UPDATE upload_sessions SET token_hash=?,entry=?,updated_ms=? WHERE id=?`, u.TokenHash, u.Entry, now.UnixMilli(), id); err != nil {
			return Upload{}, nil, err
		}
		return u, nil, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Upload{}, nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT id,file_id FROM upload_sessions WHERE author_id=? AND result IS NULL ORDER BY updated_ms DESC LIMIT -1 OFFSET ?`, u.AuthorID, MaxUploadsPerAuthor-1)
	if err != nil {
		return Upload{}, nil, err
	}
	var dropped, droppedFiles []string
	for rows.Next() {
		if err = rows.Scan(&id, &fileID); err != nil {
			rows.Close()
			return Upload{}, nil, err
		}
		dropped, droppedFiles = append(dropped, id), append(droppedFiles, fileID)
	}
	if err = errors.Join(rows.Err(), rows.Close()); err != nil {
		return Upload{}, nil, err
	}
	for _, id = range dropped {
		if _, err = tx.ExecContext(ctx, `DELETE FROM upload_sessions WHERE id=?`, id); err != nil {
			return Upload{}, nil, err
		}
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO upload_sessions(id,author_id,token_hash,section,mod_id,version,entry,file_id,extension,sha256,size,updated_ms,kind) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		u.ID, u.AuthorID, u.TokenHash, u.Section, u.ModID, u.Version, u.Entry, u.FileID, u.Extension, u.SHA256, u.Size, now.UnixMilli(), u.Kind); err != nil {
		return Upload{}, nil, err
	}
	return u, droppedFiles, tx.Commit()
}

// Upload returns the session only to the author who opened it.
func (s *Store) Upload(ctx context.Context, id, authorID string) (Upload, bool, error) {
	u := Upload{ID: id}
	err := s.db.QueryRowContext(ctx, `SELECT author_id,token_hash,section,mod_id,version,entry,file_id,extension,sha256,size,result,kind FROM upload_sessions WHERE id=? AND author_id=?`, id, authorID).
		Scan(&u.AuthorID, &u.TokenHash, &u.Section, &u.ModID, &u.Version, &u.Entry, &u.FileID, &u.Extension, &u.SHA256, &u.Size, &u.Result, &u.Kind)
	if errors.Is(err, sql.ErrNoRows) {
		return Upload{}, false, nil
	}
	return u, err == nil, err
}

// TouchUpload records progress; idle expiry counts from the last received byte.
func (s *Store) TouchUpload(ctx context.Context, id string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE upload_sessions SET updated_ms=? WHERE id=?`, now.UnixMilli(), id)
	return err
}

// SetUploadResult replaces the stored completion response.
func (s *Store) SetUploadResult(ctx context.Context, id string, result []byte) error {
	_, err := s.db.ExecContext(ctx, `UPDATE upload_sessions SET result=? WHERE id=?`, result, id)
	return err
}

// DropUpload forgets a session that can never be committed.
func (s *Store) DropUpload(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM upload_sessions WHERE id=?`, id)
	return err
}

// ExpireUploads forgets sessions idle longer than UploadIdle. It returns the
// file IDs of unfinished ones; committed files belong to the catalog and stay.
func (s *Store) ExpireUploads(ctx context.Context, now time.Time) ([]string, error) {
	limit := now.Add(-UploadIdle).UnixMilli()
	rows, err := s.db.QueryContext(ctx, `DELETE FROM upload_sessions WHERE updated_ms<? RETURNING file_id,result IS NULL`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var files []string
	for rows.Next() {
		var fileID string
		var unfinished bool
		if err = rows.Scan(&fileID, &unfinished); err != nil {
			return nil, err
		}
		if unfinished {
			files = append(files, fileID)
		}
	}
	return files, rows.Err()
}

// CheckPublish is the read-only preflight of Publish. It refuses a transfer that
// could never be committed before the author spends hours sending 200 MiB;
// Publish repeats every check under the write lock.
func (s *Store) CheckPublish(ctx context.Context, claims ticket.Claims, tokenHash, section, id string, now time.Time) error {
	return s.CheckPublishEntity(ctx, "mod", claims, tokenHash, section, id, now)
}

// CheckPublishEntity checks the quota and ownership of the selected entity kind.
func (s *Store) CheckPublishEntity(ctx context.Context, kind string, claims ticket.Claims, tokenHash, section, id string, now time.Time) error {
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
	var active int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM tickets WHERE token_hash=? AND revoked_at IS NULL`, tokenHash).Scan(&active); err != nil {
		return err
	}
	if active != 1 {
		return ErrRevoked
	}
	var owner string
	err := s.db.QueryRowContext(ctx, fmt.Sprintf(`SELECT author_id FROM %s WHERE id=?`, table), id).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		if err = checkAuthorName(ctx, s.db, claims.AuthorID, claims.User); err != nil {
			return err
		}
		if claims.Admin {
			return nil
		}
		var owned int
		if err = s.db.QueryRowContext(ctx, fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE author_id=?`, table), claims.AuthorID).Scan(&owned); err != nil {
			return err
		}
		if owned >= MaxModsPerAuthor {
			return ErrModLimit
		}
		return nil
	}
	if err != nil {
		return err
	}
	if claims.Admin && owner != claims.AuthorID {
		return nil
	}
	if err = checkAuthorName(ctx, s.db, claims.AuthorID, claims.User); err != nil {
		return err
	}
	if claims.Admin {
		return nil
	}
	if owner != claims.AuthorID {
		return ErrOwnership
	}
	var here, anywhere int
	if err = s.db.QueryRowContext(ctx, fmt.Sprintf(`SELECT COUNT(*) FILTER (WHERE section=?),COUNT(*) FROM catalog_entries WHERE kind='%s' AND id=?`, kind), section, id).Scan(&here, &anywhere); err != nil {
		return err
	}
	if here == 0 && anywhere != 0 {
		return ErrOwnership
	}
	return nil
}
