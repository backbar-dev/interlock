package store

import (
	"context"
	"strings"
	"time"
)

// SessionAddress is an app address's own cookie for a session (A10.3). Each
// app address holds a host-only cookie with a token of its own, which names
// the one server-side session behind every address: ending the session ends
// every address's cookie with it. Only the token's SHA-256 hash is stored,
// with the host the token was issued for, so a token is refused on any
// other address.
type SessionAddress struct {
	Hash      []byte
	SessionID int64
	Host      string
	Created   time.Time
}

// sessionAddressSchema is a table added after the baseline, made at every
// open like endedSessionSchema. A row goes with its session: deleting the
// session deletes its addresses (foreign_keys is on for every connection).
const sessionAddressSchema = `
CREATE TABLE IF NOT EXISTS session_addresses (
	hash       BLOB PRIMARY KEY,
	session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
	host       TEXT NOT NULL,
	created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_session_addresses_session ON session_addresses(session_id);`

// CreateSessionAddress stores an address's token for a session, and deletes
// the tokens in replaced (the browser's earlier token at the same address),
// in one transaction.
func (s *SQLite) CreateSessionAddress(ctx context.Context, a SessionAddress, replaced [][]byte) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	if err := deleteAddresses(ctx, tx, replaced); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO session_addresses (hash, session_id, host, created_at) VALUES (?, ?, ?, ?)`,
		a.Hash, a.SessionID, a.Host, a.Created.Unix()); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteSessionAddresses deletes the address tokens with these hashes.
func (s *SQLite) DeleteSessionAddresses(ctx context.Context, hashes [][]byte) error {
	return deleteAddresses(ctx, s.db, hashes)
}

func deleteAddresses(ctx context.Context, db ctxExecer, hashes [][]byte) error {
	if len(hashes) == 0 {
		return nil
	}
	args := make([]any, len(hashes))
	for i, h := range hashes {
		args[i] = h
	}
	_, err := db.ExecContext(ctx, `DELETE FROM session_addresses WHERE hash IN (?`+strings.Repeat(",?", len(hashes)-1)+`)`, args...)
	return err
}

// ListSessionAddresses returns the address tokens of every session that has
// not expired at now.
func (s *SQLite) ListSessionAddresses(ctx context.Context, now time.Time) ([]SessionAddress, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT a.hash, a.session_id, a.host, a.created_at
		FROM session_addresses a JOIN sessions s ON s.id = a.session_id
		WHERE s.expires_at > ? ORDER BY a.session_id`, now.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SessionAddress
	for rows.Next() {
		var a SessionAddress
		var created int64
		if err := rows.Scan(&a.Hash, &a.SessionID, &a.Host, &created); err != nil {
			return nil, err
		}
		a.Created = time.Unix(created, 0)
		out = append(out, a)
	}
	return out, rows.Err()
}
