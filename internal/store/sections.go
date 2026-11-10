package store

import (
	"context"
	"time"

	"cthangover/keyserver/internal/ticket"
)

// Sections resolves masks against the persistent section registry and includes
// literal grants for legacy catalogs whose first mod has not been uploaded yet.
func (s *Store) Sections(ctx context.Context, claims ticket.Claims) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM catalog_sections UNION SELECT section FROM catalog_entries ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	result := []string{}
	seen := map[string]bool{}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		if claims.AllowsSection(id) {
			result = append(result, id)
			seen[id] = true
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	for _, scope := range claims.Sections {
		if ticket.ValidSection(scope) && !seen[scope] {
			result = append(result, scope)
			seen[scope] = true
		}
	}
	return result, nil
}

// CreateSection also supports empty sections. Taking the write lock before the
// current revocation check gives creation the same authorization boundary as a
// publishing commit. Only the protected admin claim grants this endpoint.
func (s *Store) CreateSection(ctx context.Context, claims ticket.Claims, hash, id string, now time.Time) (bool, error) {
	if !claims.Admin || !claims.Valid(now, claims.Audience) || !ticket.ValidSection(id) {
		return false, ErrRevoked
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO catalog_sections(id) VALUES(?)`, id)
	if err != nil {
		return false, err
	}
	var active int
	if err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM tickets WHERE token_hash=? AND revoked_at IS NULL`, hash).Scan(&active); err != nil {
		return false, err
	}
	if active != 1 {
		return false, ErrRevoked
	}
	count, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	if err = tx.Commit(); err != nil {
		return false, err
	}
	return count == 1, nil
}
