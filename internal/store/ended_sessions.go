package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// EndedSession records that a session was ended, by its person, by an
// administrator or by the removal of the passkey or card behind it, rather
// than left to expire. Only the hash of its token is kept, until the time the
// session would have expired, so that a browser that still carries the cookie
// can be told its session was ended (the sign-out mark the sites read).
type EndedSession struct {
	Hash  []byte
	At    time.Time
	Until time.Time
}

// endedSessionSchema is a table added after the baseline, made at every open
// like totpSetupSchema. A release from before it ignores it.
const endedSessionSchema = `
CREATE TABLE IF NOT EXISTS ended_sessions (
	hash     BLOB PRIMARY KEY,
	ended_at INTEGER NOT NULL,
	until    INTEGER NOT NULL
);`

// ErrEndRecord distinguishes an unavailable sign-out mark from a failed
// deletion. The caller may still end the sessions without the advisory mark.
var ErrEndRecord = errors.New("record ended sessions")

func recordEndings(ctx context.Context, tx *sql.Tx, xs []EndedSession) error {
	for _, x := range xs {
		if _, err := tx.ExecContext(ctx, `INSERT INTO ended_sessions (hash, ended_at, until) VALUES (?, ?, ?)
			ON CONFLICT(hash) DO UPDATE SET ended_at = MAX(ended_at, excluded.ended_at), until = MAX(until, excluded.until)`, x.Hash, x.At.Unix(), x.Until.Unix()); err != nil {
			return err
		}
	}
	return nil
}

// ListEndedSessions returns the records of ended sessions that would not yet
// have expired at now, by token hash.
func (s *SQLite) ListEndedSessions(ctx context.Context, now time.Time) (map[string]EndedSession, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT hash, ended_at, until FROM ended_sessions WHERE until > ?`, now.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]EndedSession{}
	for rows.Next() {
		var x EndedSession
		var at, until int64
		if err := rows.Scan(&x.Hash, &at, &until); err != nil {
			return nil, err
		}
		x.At, x.Until = time.Unix(at, 0), time.Unix(until, 0)
		out[string(x.Hash)] = x
	}
	return out, rows.Err()
}
