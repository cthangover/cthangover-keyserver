// Package store owns persistent access decisions. Catalog imports and limiter
// updates are transactional; expired rows never authorize access while waiting
// for the periodic cleanup. This database must live on a local filesystem.
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha512"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"cthangover/keyserver/internal/catalog"
	"cthangover/keyserver/internal/ticket"
	_ "modernc.org/sqlite"
)

type Store struct{ db *sql.DB }

func Open(path string) (*Store, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err = os.MkdirAll(filepath.Dir(abs), 0700); err != nil {
		return nil, err
	}
	// Create with restrictive permissions before SQLite creates any data.
	f, err := os.OpenFile(abs, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = f.Close(); err != nil {
		return nil, err
	}
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "synchronous(FULL)")
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(abs)+"?"+q.Encode())
	if err != nil {
		return nil, err
	}
	// Serialize this handle's operations. Separate administrative CLI processes
	// still coordinate through SQLite's WAL and transaction write locks.
	db.SetMaxOpenConns(1)
	var schemaVersion int
	if err = db.QueryRow("PRAGMA user_version").Scan(&schemaVersion); err != nil {
		db.Close()
		return nil, err
	}
	if schemaVersion > 7 {
		db.Close()
		return nil, errors.New("database schema is newer than this server")
	}
	s := &Store{db}
	_, err = db.Exec(`
CREATE TABLE IF NOT EXISTS tickets (
 token_hash TEXT PRIMARY KEY CHECK(length(token_hash)=128),
 record_json BLOB NOT NULL,
 revoked_at INTEGER,
 imported_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS ip_limits (
 ip TEXT PRIMARY KEY,
 banned_until INTEGER NOT NULL DEFAULT 0,
 touched_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS attempts (
 ip TEXT NOT NULL, at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS attempts_ip_time ON attempts(ip,at_ms);
CREATE INDEX IF NOT EXISTS attempts_time ON attempts(at_ms);
CREATE TABLE IF NOT EXISTS catalog_entries (
 section TEXT NOT NULL, kind TEXT NOT NULL, id TEXT NOT NULL, data BLOB NOT NULL,
 PRIMARY KEY(section,kind,id)
);
CREATE TABLE IF NOT EXISTS catalog_files (
 id TEXT PRIMARY KEY, path TEXT NOT NULL, name TEXT NOT NULL,
 sha256 TEXT NOT NULL, size INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS catalog_files_path ON catalog_files(path);
CREATE TABLE IF NOT EXISTS download_grants (
 hash TEXT PRIMARY KEY, token_hash TEXT NOT NULL, file_id TEXT NOT NULL,
 expires_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS grants_expiry ON download_grants(expires_ms);
CREATE INDEX IF NOT EXISTS grants_token ON download_grants(token_hash,expires_ms);
CREATE TABLE IF NOT EXISTS mod_owners (
 id TEXT PRIMARY KEY, author_id TEXT NOT NULL
);
INSERT OR IGNORE INTO mod_owners(id,author_id) SELECT DISTINCT id,'' FROM catalog_entries WHERE kind='mod';
CREATE TABLE IF NOT EXISTS catalog_sections (id TEXT PRIMARY KEY);
INSERT OR IGNORE INTO catalog_sections(id) SELECT DISTINCT section FROM catalog_entries;
CREATE TABLE IF NOT EXISTS repository_sections (id TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS repository_entries (
 section TEXT NOT NULL,id TEXT NOT NULL,fingerprint TEXT NOT NULL,data BLOB NOT NULL,
 PRIMARY KEY(section,id)
);
CREATE TABLE IF NOT EXISTS upload_sessions (
 id TEXT PRIMARY KEY, author_id TEXT NOT NULL, token_hash TEXT NOT NULL,
 section TEXT NOT NULL, mod_id TEXT NOT NULL, version TEXT NOT NULL, entry BLOB NOT NULL,
 file_id TEXT NOT NULL, extension TEXT NOT NULL, sha256 TEXT NOT NULL, size INTEGER NOT NULL,
 updated_ms INTEGER NOT NULL, result BLOB
);
CREATE INDEX IF NOT EXISTS upload_sessions_author ON upload_sessions(author_id,updated_ms);
CREATE TABLE IF NOT EXISTS author_consents (
 author_id TEXT NOT NULL, version TEXT NOT NULL, author_name TEXT NOT NULL,
 accepted_at TEXT NOT NULL, withdrawn_at TEXT,
 PRIMARY KEY(author_id,version)
);
CREATE TABLE IF NOT EXISTS author_consent_history (
 id INTEGER PRIMARY KEY, author_id TEXT NOT NULL, version TEXT NOT NULL,
 author_name TEXT NOT NULL, accepted_at TEXT NOT NULL, withdrawn_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS collection_owners (id TEXT PRIMARY KEY, author_id TEXT NOT NULL);
INSERT OR IGNORE INTO collection_owners(id,author_id) SELECT DISTINCT id,'' FROM catalog_entries WHERE kind='collection';
`)
	if err != nil {
		db.Close()
		return nil, err
	}
	if schemaVersion < 7 {
		tx, migrationErr := db.Begin()
		if migrationErr != nil {
			db.Close()
			return nil, migrationErr
		}
		var columns int
		migrationErr = tx.QueryRow("SELECT COUNT(*) FROM pragma_table_info('upload_sessions') WHERE name='kind'").Scan(&columns)
		if migrationErr == nil && columns == 0 {
			_, migrationErr = tx.Exec("ALTER TABLE upload_sessions ADD COLUMN kind TEXT NOT NULL DEFAULT 'mod'")
		}
		if migrationErr == nil {
			_, migrationErr = tx.Exec("PRAGMA user_version=7")
		}
		if migrationErr == nil {
			migrationErr = tx.Commit()
		} else {
			_ = tx.Rollback()
		}
		if migrationErr != nil {
			db.Close()
			return nil, migrationErr
		}
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

// ReplaceCatalog is a local administrative operation, never an HTTP endpoint.
// A transaction keeps readers from seeing a partially imported catalog.
func (s *Store) ReplaceCatalog(ctx context.Context, bundle catalog.Bundle) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, file := range bundle.Files {
		// Old grants still open their registered path after a catalog update.
		// A fresh ID must not let an operator repoint those grants to new bytes.
		// Keep this history even after an entry disappears from the catalog.
		var conflicts int
		if err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM catalog_files WHERE path=? AND (sha256<>? OR size<>?)`, file.Path, file.SHA256, file.Size).Scan(&conflicts); err != nil {
			return err
		}
		if conflicts != 0 {
			return errors.New("archive paths are immutable; use a new path for new bytes")
		}
		var previous catalog.File
		err = tx.QueryRowContext(ctx, `SELECT path,name,sha256,size FROM catalog_files WHERE id=?`, file.ID).Scan(&previous.Path, &previous.Name, &previous.SHA256, &previous.Size)
		if err == nil {
			if previous.Path != file.Path || previous.Name != file.Name || previous.SHA256 != file.SHA256 || previous.Size != file.Size {
				return errors.New("file IDs are immutable; use a new ID for a new archive")
			}
		} else if errors.Is(err, sql.ErrNoRows) {
			if _, err = tx.ExecContext(ctx, `INSERT INTO catalog_files(id,path,name,sha256,size) VALUES(?,?,?,?,?)`, file.ID, file.Path, file.Name, file.SHA256, file.Size); err != nil {
				return err
			}
		} else {
			return err
		}
	}
	// Author uploads survive administrative refreshes. Imported IDs are reserved
	// even after removal, so another publisher cannot claim a legacy mod.
	for _, e := range bundle.Entries {
		table := ownerTable(e.Kind)
		if table == "" {
			continue
		}
		var owner string
		err = tx.QueryRowContext(ctx, `SELECT author_id FROM `+table+` WHERE id=?`, e.ID).Scan(&owner)
		if err == nil && owner != "" {
			return errors.New("catalog import conflicts with an author-owned mod")
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if _, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO `+table+`(id,author_id) VALUES(?,'')`, e.ID); err != nil {
			return err
		}
	}
	// The import replaces only what it manages: author uploads and mods indexed
	// from storage-root stay. The scanner skips unchanged folders by fingerprint,
	// so a deleted storage entry would otherwise never come back.
	if _, err = tx.ExecContext(ctx, `DELETE FROM catalog_entries WHERE NOT ((kind='mod' AND id IN (SELECT id FROM mod_owners WHERE author_id<>'')) OR (kind='collection' AND id IN (SELECT id FROM collection_owners WHERE author_id<>'')))
 AND NOT (kind='mod' AND EXISTS (SELECT 1 FROM repository_entries r WHERE r.section=catalog_entries.section AND r.id=catalog_entries.id))`); err != nil {
		return err
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO catalog_entries(section,kind,id,data) VALUES(?,?,?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, section := range bundle.Sections {
		if !ticket.ValidSection(section) {
			return ticket.ErrInvalid
		}
		if _, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO catalog_sections(id) VALUES(?)`, section); err != nil {
			return err
		}
	}
	for _, e := range bundle.Entries {
		if e.Kind == "mod" {
			// Remaining rows are author uploads or storage-root mods. Every copy of
			// a mod shares one data blob, so a second source would be overwritten.
			var kept int
			if err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM catalog_entries WHERE kind='mod' AND id=?`, e.ID).Scan(&kept); err != nil {
				return err
			}
			if kept != 0 {
				return fmt.Errorf("catalog import conflicts with storage-root mod %s", e.ID)
			}
		}
		if _, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO catalog_sections(id) VALUES(?)`, e.Section); err != nil {
			return err
		}
		if _, err = stmt.ExecContext(ctx, e.Section, e.Kind, e.ID, e.Data); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// PersonalCatalog issues fresh, per-ticket, per-file bearer grants. The grant
// table stores hashes only. Removed files remain registered for old links until
// their expiry; an existing file ID can never silently point to new bytes.
func (s *Store) PersonalCatalog(ctx context.Context, sections []string, tokenHash string, expires time.Time, base string) (catalog.Catalog, error) {
	result, err := s.Catalog(ctx, sections)
	if err != nil {
		return catalog.Empty(), err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return catalog.Empty(), err
	}
	defer tx.Rollback()
	links := map[string]string{}
	for _, group := range [][]json.RawMessage{result.Mods, result.Collections} {
		for n, raw := range group {
			var object map[string]json.RawMessage
			if err = json.Unmarshal(raw, &object); err != nil {
				return catalog.Empty(), err
			}
			if _, ok := object["downloads"]; !ok {
				continue
			}
			var downloads []map[string]json.RawMessage
			if err = json.Unmarshal(object["downloads"], &downloads); err != nil {
				return catalog.Empty(), err
			}
			for _, download := range downloads {
				var ids []string
				if err = json.Unmarshal(download["file_ids"], &ids); err != nil || len(ids) == 0 {
					return catalog.Empty(), errors.New("invalid stored file references")
				}
				urls := make([]string, 0, len(ids))
				for _, id := range ids {
					var hash string
					var size int64
					if err = tx.QueryRowContext(ctx, `SELECT sha256,size FROM catalog_files WHERE id=?`, id).Scan(&hash, &size); err != nil {
						return catalog.Empty(), err
					}
					link, exists := links[id]
					if !exists {
						if len(links) >= 512 {
							return catalog.Empty(), errors.New("too many download links in one catalog")
						}
						secret := make([]byte, 32)
						if _, err = rand.Read(secret); err != nil {
							return catalog.Empty(), err
						}
						encoded := base64.RawURLEncoding.EncodeToString(secret)
						link = base + "/v1/download/" + encoded
						links[id] = link
						if _, err = tx.ExecContext(ctx, `INSERT INTO download_grants(hash,token_hash,file_id,expires_ms) VALUES(?,?,?,?)`, GrantHash(encoded), tokenHash, id, expires.UnixMilli()); err != nil {
							return catalog.Empty(), err
						}
					}
					urls = append(urls, link)
					download["archive_sha256"], _ = json.Marshal(hash)
					download["size_bytes"], _ = json.Marshal(size)
				}
				delete(download, "file_ids")
				download["urls"], _ = json.Marshal(urls)
			}
			object["downloads"], err = json.Marshal(downloads)
			if err != nil {
				return catalog.Empty(), err
			}
			group[n], err = json.Marshal(object)
			if err != nil {
				return catalog.Empty(), err
			}
		}
	}
	// Bound the grants of one token: every refresh mints new links, and a
	// legitimate client only uses the newest ones. Older links beyond the bound
	// stop working early instead of growing the table at the request rate.
	if _, err = tx.ExecContext(ctx, `DELETE FROM download_grants WHERE token_hash=? AND hash IN
 (SELECT hash FROM download_grants WHERE token_hash=? ORDER BY expires_ms DESC, rowid DESC LIMIT -1 OFFSET ?)`, tokenHash, tokenHash, MaxGrantsPerToken); err != nil {
		return catalog.Empty(), err
	}
	if err = tx.Commit(); err != nil {
		return catalog.Empty(), err
	}
	if len(links) > 0 {
		result.Meta.LinksExpireAt = expires.UTC().Format(time.RFC3339)
	}
	return result, nil
}

// MaxGrantsPerToken keeps four full catalogs (512 links each) of one token.
const MaxGrantsPerToken = 2048

func GrantHash(secret string) string {
	h := sha512.Sum512([]byte(secret))
	return hex.EncodeToString(h[:])
}

type Download struct {
	File    catalog.File
	Record  ticket.Record
	Expires time.Time
}

func (s *Store) Download(ctx context.Context, secret string, now time.Time) (Download, bool, error) {
	if len(secret) != 43 {
		return Download{}, false, nil
	}
	if raw, err := base64.RawURLEncoding.Strict().DecodeString(secret); err != nil || len(raw) != 32 {
		return Download{}, false, nil
	}
	var d Download
	var record []byte
	var expires int64
	err := s.db.QueryRowContext(ctx, `SELECT f.id,f.path,f.name,f.sha256,f.size,t.record_json,g.expires_ms
 FROM download_grants g JOIN catalog_files f ON f.id=g.file_id JOIN tickets t ON t.token_hash=g.token_hash
 WHERE g.hash=? AND g.expires_ms>? AND t.revoked_at IS NULL`, GrantHash(secret), now.UnixMilli()).Scan(&d.File.ID, &d.File.Path, &d.File.Name, &d.File.SHA256, &d.File.Size, &record, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return Download{}, false, nil
	}
	if err != nil {
		return Download{}, false, err
	}
	if err = json.Unmarshal(record, &d.Record); err != nil {
		return Download{}, false, err
	}
	d.Expires = time.UnixMilli(expires)
	return d, true, nil
}

func (s *Store) Ban(ctx context.Context, ip string, now time.Time) (time.Time, bool, error) {
	var until int64
	err := s.db.QueryRowContext(ctx, `SELECT banned_until FROM ip_limits WHERE ip=?`, ip).Scan(&until)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	return time.UnixMilli(until), until > now.UnixMilli(), nil
}

func (s *Store) Catalog(ctx context.Context, sections []string) (catalog.Catalog, error) {
	result := catalog.Empty()
	if !ticket.ValidScopes(sections) {
		return result, ticket.ErrInvalid
	}
	args := make([]any, len(sections))
	for n, s := range sections {
		args[n] = s
	}
	predicates := make([]string, len(sections))
	for n := range predicates {
		predicates[n] = "section GLOB ?"
	}
	rows, err := s.db.QueryContext(ctx, `SELECT kind,id,data FROM catalog_entries WHERE (`+strings.Join(predicates, " OR ")+`) ORDER BY kind,id`, args...)
	if err != nil {
		return result, err
	}
	defer rows.Close()
	seen := map[string]bool{}
	for rows.Next() {
		var kind, id string
		var data []byte
		if err = rows.Scan(&kind, &id, &data); err != nil {
			return catalog.Empty(), err
		}
		identity := kind + ":" + id
		if seen[identity] {
			continue
		}
		seen[identity] = true
		if !json.Valid(data) {
			return catalog.Empty(), errors.New("invalid catalog record in database")
		}
		if kind == "mod" {
			result.Mods = append(result.Mods, json.RawMessage(data))
		} else if kind == "collection" {
			result.Collections = append(result.Collections, json.RawMessage(data))
		} else {
			return catalog.Empty(), errors.New("invalid catalog record kind")
		}
	}
	return result, rows.Err()
}

// Import never clears a revocation: reimporting an old record must not undo it.
func (s *Store) Import(ctx context.Context, r ticket.Record) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO tickets(token_hash,record_json,imported_at) VALUES(?,?,?) ON CONFLICT(token_hash) DO NOTHING`, r.TokenHash, b, time.Now().Unix())
	return err
}

func (s *Store) Record(ctx context.Context, hash string) (ticket.Record, bool, error) {
	var raw []byte
	var revoked sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT record_json,revoked_at FROM tickets WHERE token_hash=?`, hash).Scan(&raw, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return ticket.Record{}, false, nil
	}
	if err != nil {
		return ticket.Record{}, false, err
	}
	if revoked.Valid {
		return ticket.Record{}, false, nil
	}
	var r ticket.Record
	err = json.Unmarshal(raw, &r)
	return r, err == nil, err
}

func (s *Store) Revoke(ctx context.Context, hash string, now time.Time) error {
	r, err := s.db.ExecContext(ctx, `UPDATE tickets SET revoked_at=COALESCE(revoked_at,?) WHERE token_hash=?`, now.Unix(), hash)
	if err != nil {
		return err
	}
	n, err := r.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return errors.New("ticket not registered")
	}
	return nil
}

// LimitKey names the source that IP bans and per-IP limits count. IPv4 counts
// per address. IPv6 counts per /64: one subscriber line usually receives a whole
// /64, so per-address counting could be bypassed by rotating addresses and would
// grow the limiter tables without bound.
func LimitKey(ip netip.Addr) string {
	ip = ip.Unmap()
	if ip.Is4() {
		return ip.String()
	}
	return netip.PrefixFrom(ip, 64).Masked().String()
}

func (s *Store) Unban(ctx context.Context, ip string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `DELETE FROM ip_limits WHERE ip=?`, ip); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM attempts WHERE ip=?`, ip); err != nil {
		return err
	}
	return tx.Commit()
}

// Allow implements a sliding 60-second window, counting requests (not distinct
// values). The 101st request sets a seven-day ban, without extending existing
// bans. The first statement takes the SQLite write lock before reading counts.
func (s *Store) Allow(ctx context.Context, ip string, now time.Time) (bool, time.Time, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, time.Time{}, err
	}
	defer tx.Rollback()
	ms := now.UnixMilli()
	_, err = tx.ExecContext(ctx, `INSERT INTO ip_limits(ip,touched_at) VALUES(?,?) ON CONFLICT(ip) DO UPDATE SET touched_at=excluded.touched_at`, ip, ms)
	if err != nil {
		return false, time.Time{}, err
	}
	var until int64
	if err = tx.QueryRowContext(ctx, `SELECT banned_until FROM ip_limits WHERE ip=?`, ip).Scan(&until); err != nil {
		return false, time.Time{}, err
	}
	if until > ms {
		return false, time.UnixMilli(until), tx.Commit()
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM attempts WHERE ip=? AND at_ms<=?`, ip, ms-60000); err != nil {
		return false, time.Time{}, err
	}
	var n int
	if err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM attempts WHERE ip=?`, ip).Scan(&n); err != nil {
		return false, time.Time{}, err
	}
	if n >= 100 {
		until = now.Add(7 * 24 * time.Hour).UnixMilli()
		if _, err = tx.ExecContext(ctx, `UPDATE ip_limits SET banned_until=? WHERE ip=?`, until, ip); err != nil {
			return false, time.Time{}, err
		}
		if _, err = tx.ExecContext(ctx, `DELETE FROM attempts WHERE ip=?`, ip); err != nil {
			return false, time.Time{}, err
		}
		return false, time.UnixMilli(until), tx.Commit()
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO attempts(ip,at_ms) VALUES(?,?)`, ip, ms); err != nil {
		return false, time.Time{}, err
	}
	return true, time.Time{}, tx.Commit()
}

func (s *Store) Cleanup(ctx context.Context, now time.Time) error {
	cutoff := now.Add(-365 * 24 * time.Hour).UTC().Format(time.RFC3339)
	for _, table := range []string{"author_consents", "author_consent_history"} {
		if _, err := s.db.ExecContext(ctx, `DELETE FROM `+table+` WHERE withdrawn_at IS NOT NULL AND withdrawn_at<=?`, cutoff); err != nil {
			return fmt.Errorf("author consent cleanup: %w", err)
		}
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM download_grants WHERE expires_ms<=?`, now.UnixMilli()); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM attempts WHERE at_ms<=?`, now.Add(-time.Minute).UnixMilli()); err != nil {
		return fmt.Errorf("attempt cleanup: %w", err)
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM ip_limits WHERE touched_at<? AND banned_until<=?`, now.Add(-7*24*time.Hour).UnixMilli(), now.UnixMilli())
	return err
}
