package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// Session is one signed-in session. The cookie carries a random token; only
// its SHA-256 hash is stored, so a copy of the database holds no usable
// session.
type Session struct {
	ID     int64
	Hash   []byte
	Email  string
	Kind   string
	Groups string
	// TOTP and Step record the admin second step: whether it was passed in
	// this session, and when it was last passed (Unix seconds).
	TOTP bool
	Step int64
	// StaffStep belongs only to this signed-in session. It never confers
	// administrator access, even if the person later becomes an admin.
	StaffStep int64
	// Passkey is the passkey the person signed in with, and Card the
	// break-glass card whose scan granted the session; zero otherwise.
	Passkey int64
	Card    int64
	// PasskeyVerified records that Passkey was added with an
	// administrator's setup code. It is set when the session is created,
	// from the passkey's own row, and no renewal changes it.
	PasskeyVerified bool
	// SignedIn is when the person signed in; Renewed is when the session's
	// groups were last worked out. TTL is the lifetime each renewal grants.
	SignedIn time.Time
	Renewed  time.Time
	TTL      time.Duration
	Expires  time.Time
	LastSeen time.Time
	// Device is a short summary of the browser, such as "Safari on iPhone".
	Device string
}

// SessionStore holds the signed-in sessions.
type SessionStore interface {
	// CreateSession stores a new session and returns its ID.
	CreateSession(ctx context.Context, s Session) (int64, error)
	// UpdateSession saves a renewal: the kind, groups, admin step, renewal
	// time, lifetime and expiry of session s.ID.
	UpdateSession(ctx context.Context, s Session) error
	// TouchSession records when a session was last seen.
	TouchSession(ctx context.Context, id int64, at time.Time) error
	// DeleteSessions deletes these sessions and records any sign-out
	// marks together. A rotation leaves its own token unmarked.
	DeleteSessions(ctx context.Context, ids []int64, ended ...EndedSession) error
	// ListSessions returns every session that has not expired at now.
	ListSessions(ctx context.Context, now time.Time) ([]Session, error)
	// ListEndedSessions returns the records of ended sessions that would
	// not yet have expired at now, by token hash.
	ListEndedSessions(ctx context.Context, now time.Time) (map[string]EndedSession, error)
	// DeleteExpiredSessions deletes the sessions, the records of converted
	// cookies and the records of ended sessions that have expired at now.
	DeleteExpiredSessions(ctx context.Context, now time.Time) error
	// CreateSessionAddress stores an app address's token for a session,
	// deleting the tokens in replaced in the same transaction
	// (session_addresses.go).
	CreateSessionAddress(ctx context.Context, a SessionAddress, replaced [][]byte) error
	// DeleteSessionAddresses deletes the address tokens with these hashes.
	DeleteSessionAddresses(ctx context.Context, hashes [][]byte) error
	// ListSessionAddresses returns the address tokens of every session that
	// has not expired at now.
	ListSessionAddresses(ctx context.Context, now time.Time) ([]SessionAddress, error)
}

const sessionSchema = `
CREATE TABLE IF NOT EXISTS sessions (
	id           INTEGER PRIMARY KEY AUTOINCREMENT,
	hash         BLOB NOT NULL UNIQUE,
	email        TEXT NOT NULL,
	kind         TEXT NOT NULL DEFAULT '',
	groups       TEXT NOT NULL DEFAULT '',
	totp         INTEGER NOT NULL DEFAULT 0,
	step         INTEGER NOT NULL DEFAULT 0,
	passkey_id   INTEGER NOT NULL DEFAULT 0,
	card_id      INTEGER NOT NULL DEFAULT 0,
	signed_in_at INTEGER NOT NULL,
	renewed_at   INTEGER NOT NULL,
	ttl          INTEGER NOT NULL,
	expires_at   INTEGER NOT NULL,
	last_seen_at INTEGER NOT NULL,
	device       TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);
DROP TABLE IF EXISTS migrated_sessions;`

// ctxExecer is a database or a transaction.
type ctxExecer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func insertSession(ctx context.Context, db ctxExecer, x Session) (int64, error) {
	res, err := db.ExecContext(ctx, `INSERT INTO sessions
		(hash, email, kind, groups, totp, step, passkey_id, card_id, signed_in_at, renewed_at, ttl, expires_at, last_seen_at, device, passkey_verified, staff_step)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		x.Hash, x.Email, x.Kind, x.Groups, boolInt(x.TOTP), x.Step, x.Passkey, x.Card,
		x.SignedIn.Unix(), x.Renewed.Unix(), int64(x.TTL.Seconds()), x.Expires.Unix(), x.LastSeen.Unix(), x.Device,
		boolInt(x.PasskeyVerified && x.Passkey != 0), x.StaffStep)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// CreateSession stores a new session and returns its ID.
func (s *SQLite) CreateSession(ctx context.Context, x Session) (int64, error) {
	return insertSession(ctx, s.db, x)
}

// UpdateSession saves a renewal of session x.ID.
func (s *SQLite) UpdateSession(ctx context.Context, x Session) error {
	_, err := s.db.ExecContext(ctx, `UPDATE sessions SET kind = ?, groups = ?, totp = ?, step = ?, renewed_at = ?, ttl = ?, expires_at = ? WHERE id = ?`,
		x.Kind, x.Groups, boolInt(x.TOTP), x.Step, x.Renewed.Unix(), int64(x.TTL.Seconds()), x.Expires.Unix(), x.ID)
	return err
}

// TouchSession records when a session was last seen.
func (s *SQLite) TouchSession(ctx context.Context, id int64, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE sessions SET last_seen_at = ? WHERE id = ?`, at.Unix(), id)
	return err
}

// DeleteSessions commits the sign-out marks only if deletion succeeds.
func (s *SQLite) DeleteSessions(ctx context.Context, ids []int64, ended ...EndedSession) error {
	if len(ids) == 0 {
		return nil
	}
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	query := `DELETE FROM sessions WHERE id IN (?` + strings.Repeat(",?", len(ids)-1) + `)`
	if len(ended) == 0 {
		_, err := s.db.ExecContext(ctx, query, args...)
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	if err := recordEndings(ctx, tx, ended); err != nil {
		return fmt.Errorf("%w: %w", ErrEndRecord, err)
	}
	if _, err := tx.ExecContext(ctx, query, args...); err != nil {
		return err
	}
	return tx.Commit()
}

// ListSessions returns every session that has not expired at now.
func (s *SQLite) ListSessions(ctx context.Context, now time.Time) ([]Session, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, hash, email, kind, groups, totp, step, passkey_id, card_id,
		signed_in_at, renewed_at, ttl, expires_at, last_seen_at, device, passkey_verified, staff_step
		FROM sessions WHERE expires_at > ? ORDER BY id`, now.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Session
	for rows.Next() {
		var x Session
		var totp, verified int
		var signedIn, renewed, ttl, expires, seen int64
		if err := rows.Scan(&x.ID, &x.Hash, &x.Email, &x.Kind, &x.Groups, &totp, &x.Step, &x.Passkey, &x.Card,
			&signedIn, &renewed, &ttl, &expires, &seen, &x.Device, &verified, &x.StaffStep); err != nil {
			return nil, err
		}
		x.TOTP = totp != 0
		// Verified only with a passkey: a row that claims it without one
		// reads as not verified.
		x.PasskeyVerified = verified != 0 && x.Passkey != 0
		x.SignedIn, x.Renewed, x.Expires, x.LastSeen = time.Unix(signedIn, 0), time.Unix(renewed, 0), time.Unix(expires, 0), time.Unix(seen, 0)
		x.TTL = time.Duration(ttl) * time.Second
		out = append(out, x)
	}
	return out, rows.Err()
}

// DeleteExpiredSessions deletes expired sessions and ended-session records.
func (s *SQLite) DeleteExpiredSessions(ctx context.Context, now time.Time) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, now.Unix()); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM ended_sessions WHERE until <= ?`, now.Unix())
	return err
}
