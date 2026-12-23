package store

import (
	"context"
	"time"
)

// restoreNoticeSchema holds the emails that tell the administrators of a
// restore, each until it has been sent. Like restoreGuardSchema it is made at
// every open, and a release from before it ignores it.
const restoreNoticeSchema = `
CREATE TABLE IF NOT EXISTS restore_notices (
	id        INTEGER PRIMARY KEY AUTOINCREMENT,
	address   TEXT NOT NULL UNIQUE,
	subject   TEXT NOT NULL,
	text      TEXT NOT NULL,
	html      TEXT NOT NULL,
	queued_at INTEGER NOT NULL,
	tries     INTEGER NOT NULL DEFAULT 0,
	next_at   INTEGER NOT NULL,
	failed    INTEGER NOT NULL DEFAULT 0,
	stopped   INTEGER NOT NULL DEFAULT 0,
	unconfirmed INTEGER NOT NULL DEFAULT 0
);
`

// RestoreNotice is one administrator's email about a restore, not yet sent.
type RestoreNotice struct {
	ID                           int64
	Address, Subject, Text, HTML string
	QueuedAt                     time.Time
	// Tries counts the attempts to send it, and NextAt is when the next is
	// due.
	Tries  int
	NextAt time.Time
	// Failed is set once an attempt has failed, and Stopped once no more
	// will be made.
	Failed, Stopped bool
	// Unconfirmed counts the attempts after which the mail server may have
	// the message, because it had been given and no answer came.
	Unconfirmed int
}

// RestoreNoticeStore holds the emails about the latest restore.
type RestoreNoticeStore interface {
	// QueueRestoreNotices replaces every notice held with ns, to be sent from
	// at on. Any held already belong to an earlier restore, and a restored
	// database cannot say whether they were sent after its backup was taken.
	QueueRestoreNotices(ctx context.Context, ns []RestoreNotice, at time.Time) error
	// RestoreNotices returns every notice not yet sent, in order.
	RestoreNotices(ctx context.Context) ([]RestoreNotice, error)
	// ClaimRestoreNotice counts an attempt and puts the next one at next,
	// before the attempt is made.
	ClaimRestoreNotice(ctx context.Context, id int64, next time.Time) error
	// FailRestoreNotice records that an attempt failed and puts the next one
	// at next, with unconfirmed that
	// the mail server may have the message, and with stop that no more
	// attempts will be made.
	FailRestoreNotice(ctx context.Context, id int64, next time.Time, unconfirmed, stop bool) error
	// DropRestoreNotice deletes a notice, once it has been sent or is no
	// longer wanted.
	DropRestoreNotice(ctx context.Context, id int64) error
}

// QueueRestoreNotices replaces the notices held (see RestoreNoticeStore).
func (s *SQLite) QueueRestoreNotices(ctx context.Context, ns []RestoreNotice, at time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	if _, err := tx.ExecContext(ctx, `DELETE FROM restore_notices`); err != nil {
		return err
	}
	for _, n := range ns {
		// An address listed twice in ADMIN_EMAILS is sent one email.
		if _, err := tx.ExecContext(ctx, `INSERT INTO restore_notices (address, subject, text, html, queued_at, next_at)
			VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(address) DO NOTHING`,
			n.Address, n.Subject, n.Text, n.HTML, at.Unix(), at.Unix()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// RestoreNotices returns every notice held (see RestoreNoticeStore).
func (s *SQLite) RestoreNotices(ctx context.Context) ([]RestoreNotice, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, address, subject, text, html, queued_at, tries, next_at, failed, stopped, unconfirmed FROM restore_notices ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RestoreNotice
	for rows.Next() {
		var n RestoreNotice
		var queued, next int64
		if err := rows.Scan(&n.ID, &n.Address, &n.Subject, &n.Text, &n.HTML, &queued, &n.Tries, &next, &n.Failed, &n.Stopped, &n.Unconfirmed); err != nil {
			return nil, err
		}
		n.QueuedAt, n.NextAt = time.Unix(queued, 0), time.Unix(next, 0)
		out = append(out, n)
	}
	return out, rows.Err()
}

// ClaimRestoreNotice counts an attempt (see RestoreNoticeStore).
func (s *SQLite) ClaimRestoreNotice(ctx context.Context, id int64, next time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE restore_notices SET tries = tries + 1, next_at = ? WHERE id = ?`, next.Unix(), id)
	return err
}

// FailRestoreNotice records a failed attempt (see RestoreNoticeStore).
func (s *SQLite) FailRestoreNotice(ctx context.Context, id int64, next time.Time, unconfirmed, stop bool) error {
	_, err := s.db.ExecContext(ctx, `UPDATE restore_notices SET failed = 1, next_at = ?, unconfirmed = unconfirmed + ?, stopped = MAX(stopped, ?) WHERE id = ?`, next.Unix(), unconfirmed, stop, id)
	return err
}

// DropRestoreNotice deletes a notice (see RestoreNoticeStore).
func (s *SQLite) DropRestoreNotice(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM restore_notices WHERE id = ?`, id)
	return err
}
