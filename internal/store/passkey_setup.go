// The setup code with which a person adds a verified passkey.

package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// passkeySetupSchema adds the table of passkey setup codes. Like
// totpSetupSchema it is not part of the baseline: it is made at every open,
// and a release from before it ignores it. A row is one person's code, of
// which only the hash is stored.
const passkeySetupSchema = `
CREATE TABLE IF NOT EXISTS passkey_setup_codes (
	email      TEXT PRIMARY KEY,
	code_hash  TEXT NOT NULL,
	created_by TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL
);
`

// ErrPasskeySetupCodeGone is returned by CreateVerifiedPasskey when the
// setup code is no longer the person's current, unexpired code: it was
// spent, replaced, withdrawn or has expired. No passkey is stored.
var ErrPasskeySetupCodeGone = errors.New("the passkey setup code is no longer current")

// PasskeySetupCode is a one-time code an administrator issues for one
// person, with which that person adds a verified passkey. Only its hash is
// stored.
type PasskeySetupCode struct {
	Email     string
	CodeHash  string
	CreatedBy string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// PasskeySetupStore holds the passkey setup codes.
type PasskeySetupStore interface {
	// SavePasskeySetupCode stores a setup code, replacing any earlier code
	// for the same address, and deletes expired codes.
	SavePasskeySetupCode(ctx context.Context, c PasskeySetupCode) error
	// GetPasskeySetupCode returns the setup code for an address, expired
	// or not.
	GetPasskeySetupCode(ctx context.Context, email string) (PasskeySetupCode, bool, error)
	// DeletePasskeySetupCode withdraws an address's setup code, if any.
	DeletePasskeySetupCode(ctx context.Context, email string) error
	// CreateVerifiedPasskey stores p as a verified passkey and spends the
	// setup code with hash codeHash, in one transaction. The code must
	// still be the current, unexpired code of p's own address, or
	// ErrPasskeySetupCodeGone is returned and nothing is stored: one code
	// makes at most one verified passkey, and only for the person it was
	// issued for.
	CreateVerifiedPasskey(ctx context.Context, p Passkey, codeHash string, now time.Time) (int64, error)
}

// SavePasskeySetupCode stores a setup code, replacing any earlier code for
// the same address, and deletes expired codes.
func (s *SQLite) SavePasskeySetupCode(ctx context.Context, c PasskeySetupCode) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM passkey_setup_codes WHERE expires_at <= ?`, c.CreatedAt.Unix()); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO passkey_setup_codes (email, code_hash, created_by, created_at, expires_at) VALUES (?, ?, ?, ?, ?)
ON CONFLICT(email) DO UPDATE SET code_hash = excluded.code_hash, created_by = excluded.created_by,
	created_at = excluded.created_at, expires_at = excluded.expires_at`,
		c.Email, c.CodeHash, c.CreatedBy, c.CreatedAt.Unix(), c.ExpiresAt.Unix())
	return err
}

// GetPasskeySetupCode returns the setup code for an address, expired or not.
func (s *SQLite) GetPasskeySetupCode(ctx context.Context, email string) (PasskeySetupCode, bool, error) {
	var c PasskeySetupCode
	var created, expires int64
	err := s.db.QueryRowContext(ctx, `SELECT email, code_hash, created_by, created_at, expires_at FROM passkey_setup_codes WHERE email = ?`, email).
		Scan(&c.Email, &c.CodeHash, &c.CreatedBy, &created, &expires)
	if err == sql.ErrNoRows {
		return PasskeySetupCode{}, false, nil
	}
	if err != nil {
		return PasskeySetupCode{}, false, err
	}
	c.CreatedAt, c.ExpiresAt = time.Unix(created, 0), time.Unix(expires, 0)
	return c, true, nil
}

// DeletePasskeySetupCode withdraws an address's setup code, if any.
func (s *SQLite) DeletePasskeySetupCode(ctx context.Context, email string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM passkey_setup_codes WHERE email = ?`, email)
	return err
}

// CreateVerifiedPasskey stores p as verified and spends its setup code, in
// one transaction (see PasskeySetupStore).
func (s *SQLite) CreateVerifiedPasskey(ctx context.Context, p Passkey, codeHash string, now time.Time) (int64, error) {
	if codeHash == "" {
		return 0, ErrPasskeySetupCodeGone
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `DELETE FROM passkey_setup_codes WHERE email = ? AND code_hash = ? AND expires_at > ?`, p.Email, codeHash, now.Unix())
	if err != nil {
		return 0, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return 0, err
	} else if n != 1 {
		return 0, ErrPasskeySetupCodeGone
	}
	p.Verified = true
	id, err := insertPasskey(ctx, tx, p)
	if err != nil {
		return 0, err
	}
	return id, tx.Commit()
}
