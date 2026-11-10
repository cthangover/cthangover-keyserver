package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"cthangover/keyserver/internal/ticket"
)

var ErrAuthorConsent = errors.New("author consent required")

// AuthorConsentAccepted checks the current receipt, without keeping an IP address.
// The version identifies the complete, immutable text and scope of the consent.
func (s *Store) AuthorConsentAccepted(ctx context.Context, authorID, version string) (bool, error) {
	var accepted int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM author_consents WHERE author_id=? AND version=? AND withdrawn_at IS NULL`, authorID, version).Scan(&accepted)
	return accepted == 1, err
}

// AcceptAuthorConsent preserves the original name/time on retries. A fresh consent
// after withdrawal archives the previous receipt for its full retention period.
// The write transaction also rechecks the key, including concurrent revocation.
func (s *Store) AcceptAuthorConsent(ctx context.Context, claims ticket.Claims, tokenHash, version string, now time.Time) error {
	if claims.AuthorID == "" || version == "" || !claims.Valid(now, claims.Audience) {
		return ticket.ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `INSERT INTO author_consent_history(author_id,version,author_name,accepted_at,withdrawn_at)
 SELECT author_id,version,author_name,accepted_at,withdrawn_at FROM author_consents WHERE author_id=? AND version=? AND withdrawn_at IS NOT NULL`, claims.AuthorID, version)
	if err != nil {
		return err
	}
	var active int
	if err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM tickets WHERE token_hash=? AND revoked_at IS NULL`, tokenHash).Scan(&active); err != nil {
		return err
	}
	if active != 1 {
		return ErrRevoked
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO author_consents(author_id,version,author_name,accepted_at) VALUES(?,?,?,?)
 ON CONFLICT(author_id,version) DO UPDATE SET author_name=excluded.author_name,accepted_at=excluded.accepted_at,withdrawn_at=NULL WHERE author_consents.withdrawn_at IS NOT NULL`, claims.AuthorID, version, claims.User, now.UTC().Format(time.RFC3339))
	if err != nil {
		return err
	}
	return tx.Commit()
}

// WithdrawAuthorConsent is local administration with the service stopped. It
// withdraws every active version, preserving the first withdrawal time on retries.
// It never revokes the key or changes catalog/download access.
func (s *Store) WithdrawAuthorConsent(ctx context.Context, authorID string, now time.Time) error {
	if !ticket.ValidSection(authorID) {
		return ticket.ErrInvalid
	}
	result, err := s.db.ExecContext(ctx, `UPDATE author_consents SET withdrawn_at=COALESCE(withdrawn_at,?) WHERE author_id=?`, now.UTC().Format(time.RFC3339), authorID)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return errors.New("author consent not found")
	}
	return nil
}

// checkAuthorConsent runs under Publish's write lock, so a withdrawal committed
// while an archive was being hashed cannot be followed by a publication.
func checkAuthorConsent(ctx context.Context, tx *sql.Tx, authorID, version string) error {
	var active int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM author_consents WHERE author_id=? AND version=? AND withdrawn_at IS NULL`, authorID, version).Scan(&active); err != nil {
		return err
	}
	if active != 1 {
		return ErrAuthorConsent
	}
	return nil
}
