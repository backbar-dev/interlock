// The standing of an address: in good standing, or with its access
// suspended (design-docs/proposals/standing.md).

package store

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"github.com/backbar-dev/interlock/internal/authz"
)

// suspensionSchema adds the table of suspensions. Like passkeySetupSchema it
// is not part of the baseline: it is made at every open, and a release from
// before it ignores it. A row is one address whose access is suspended, and
// it is the whole of the state: it has no end date, and no sweep removes it.
const suspensionSchema = `
CREATE TABLE IF NOT EXISTS suspensions (
	email        TEXT PRIMARY KEY,
	suspended_by TEXT NOT NULL,
	suspended_at INTEGER NOT NULL
);
`

// Suspension is an address whose access is suspended, who suspended it and
// when.
type Suspension struct {
	Email, By string
	At        time.Time
}

// StandingStore holds the suspensions. The address a caller passes is the
// one it has normalised (trimmed, with any +tag removed); the store folds
// its case, as the role assignments do.
type StandingStore interface {
	// SuspendAccess suspends an address's access. Suspending an address that
	// is suspended already changes nothing but who and when. Any address can
	// be suspended, whether or not the store holds anything for it.
	SuspendAccess(ctx context.Context, email, by string, at time.Time) error
	// RestoreAccess lifts a suspension. Restoring an address in good standing
	// changes nothing and is no error.
	RestoreAccess(ctx context.Context, email string) error
	// Suspended reports whether an address's access is suspended.
	Suspended(ctx context.Context, email string) (bool, error)
	// ListSuspended returns every suspension, oldest first.
	ListSuspended(ctx context.Context) ([]Suspension, error)
}

// SuspendAccess suspends an address's access (see StandingStore).
func (s *SQLite) SuspendAccess(ctx context.Context, email, by string, at time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	email = strings.ToLower(email)
	// The suspension covers all +tags at this address, including after
	// access is restored. Do not revive a pairing issued before the stop.
	if err := pruneStaffSetups(ctx, tx, func(addr string) bool { return authz.BaseAddress(addr) != email }); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `
INSERT INTO suspensions (email, suspended_by, suspended_at) VALUES (?, ?, ?)
ON CONFLICT(email) DO UPDATE SET suspended_by = excluded.suspended_by, suspended_at = excluded.suspended_at`,
		email, by, at.Unix())
	if err != nil {
		return err
	}
	return tx.Commit()
}

// RestoreAccess lifts a suspension (see StandingStore).
func (s *SQLite) RestoreAccess(ctx context.Context, email string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM suspensions WHERE email = ?`, strings.ToLower(email))
	return err
}

// Suspended reports whether an address's access is suspended.
func (s *SQLite) Suspended(ctx context.Context, email string) (bool, error) {
	var one int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM suspensions WHERE email = ?`, strings.ToLower(email)).Scan(&one)
	if err == sql.ErrNoRows {
		return false, nil
	}
	return err == nil, err
}

// ListSuspended returns every suspension, oldest first.
func (s *SQLite) ListSuspended(ctx context.Context) ([]Suspension, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT email, suspended_by, suspended_at FROM suspensions ORDER BY suspended_at, email`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Suspension
	for rows.Next() {
		var x Suspension
		var at int64
		if err := rows.Scan(&x.Email, &x.By, &at); err != nil {
			return nil, err
		}
		x.At = time.Unix(at, 0)
		out = append(out, x)
	}
	return out, rows.Err()
}
