package store

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"
)

// restoreGuardSchema holds the database's half of the restore guard
// (internal/restoreguard): one row, the lineage and generation the gateway
// last wrote, which the guard compares with the copy it keeps outside the
// backups. Like totpSetupSchema it is made at every open, so an earlier
// release started on the same database ignores it.
const restoreGuardSchema = `
CREATE TABLE IF NOT EXISTS restore_guard (
	id          INTEGER PRIMARY KEY CHECK (id = 1),
	lineage     TEXT NOT NULL,
	generation  INTEGER NOT NULL,
	at          INTEGER NOT NULL,
	marked      INTEGER NOT NULL DEFAULT 0,
	restored_at INTEGER NOT NULL DEFAULT 0,
	incomplete_since INTEGER NOT NULL DEFAULT 0,
	incomplete_gen   INTEGER NOT NULL DEFAULT 0
);
-- The removals a restore called for that could not be made, each as the guard
-- wrote it, until one of its later tries makes it.
CREATE TABLE IF NOT EXISTS restore_owed (
	id    INTEGER PRIMARY KEY AUTOINCREMENT,
	entry TEXT NOT NULL
);
-- The gaps in the record of removals that an administrator has accepted for
-- this database.
CREATE TABLE IF NOT EXISTS restore_accepted (
	name TEXT PRIMARY KEY,
	at   INTEGER NOT NULL
);
`

// RestoreGuardRow is the restore guard's row.
type RestoreGuardRow struct {
	Lineage string
	Gen     int64
	// At is when Gen was written. In a restored database it is within a
	// minute of when the backup was taken.
	At time.Time
	// Marked is set by -after-restore: the next start treats the database
	// as restored.
	Marked bool
	// RestoredAt is when the gateway last handled a restore.
	RestoredAt time.Time
	// IncompleteSince is when a removal was first made that the ledger
	// could not record, and IncompleteGen the generation of the latest; a
	// restore of a database at or before that generation has a partial
	// record. Zero: none.
	IncompleteSince time.Time
	IncompleteGen   int64
}

func readRestoreGuard(ctx context.Context, db *sql.DB) (RestoreGuardRow, bool, error) {
	var r RestoreGuardRow
	var at, restored, inc int64
	var marked int
	err := db.QueryRowContext(ctx, `SELECT lineage, generation, at, marked, restored_at, incomplete_since, incomplete_gen FROM restore_guard WHERE id = 1`).
		Scan(&r.Lineage, &r.Gen, &at, &marked, &restored, &inc, &r.IncompleteGen)
	if errors.Is(err, sql.ErrNoRows) {
		return RestoreGuardRow{}, false, nil
	}
	if err != nil {
		return RestoreGuardRow{}, false, err
	}
	r.At, r.Marked, r.RestoredAt, r.IncompleteSince = timeOrZero(at), marked != 0, timeOrZero(restored), timeOrZero(inc)
	return r, true, nil
}

// RestoreGuard returns the restore guard's row, if there is one.
func (s *SQLite) RestoreGuard(ctx context.Context) (RestoreGuardRow, bool, error) {
	return readRestoreGuard(ctx, s.db)
}

// SwapRestoreGuard writes next only if the row is still old (nil: there is
// no row), and reports whether it did. A database replaced since old was read
// therefore keeps its row, for the guard to find.
func (s *SQLite) SwapRestoreGuard(ctx context.Context, old *RestoreGuardRow, next RestoreGuardRow) (bool, error) {
	marked := 0
	if next.Marked {
		marked = 1
	}
	var res sql.Result
	var err error
	if old == nil {
		res, err = s.db.ExecContext(ctx,
			`INSERT INTO restore_guard (id, lineage, generation, at, marked, restored_at) VALUES (1, ?, ?, ?, ?, ?)
			 ON CONFLICT(id) DO NOTHING`,
			next.Lineage, next.Gen, unixOrZero(next.At), marked, unixOrZero(next.RestoredAt))
	} else {
		was := 0
		if old.Marked {
			was = 1
		}
		res, err = s.db.ExecContext(ctx,
			`UPDATE restore_guard SET lineage = ?, generation = ?, at = ?, marked = ?, restored_at = ?
			 WHERE id = 1 AND lineage = ? AND generation = ? AND marked = ?`,
			next.Lineage, next.Gen, unixOrZero(next.At), marked, unixOrZero(next.RestoredAt),
			old.Lineage, old.Gen, was)
	}
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// MarkRestored marks the database as restored, for -after-restore: the next
// start, or the running gateway's next check, treats it as restored.
func (s *SQLite) MarkRestored(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO restore_guard (id, lineage, generation, at, marked) VALUES (1, '', 0, 0, 1)
		 ON CONFLICT(id) DO UPDATE SET marked = 1`)
	return err
}

// ClearIncomplete takes off MarkIncomplete's mark.
func (s *SQLite) ClearIncomplete(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `UPDATE restore_guard SET incomplete_since = 0, incomplete_gen = 0`)
	return err
}

// MarkIncomplete records that a removal was made at gen that the ledger
// could not record: the first time is kept, and the latest generation.
func (s *SQLite) MarkIncomplete(ctx context.Context, at time.Time, gen int64) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO restore_guard (id, lineage, generation, at, incomplete_since, incomplete_gen) VALUES (1, '', 0, 0, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET
		   incomplete_since = CASE WHEN incomplete_since = 0 THEN excluded.incomplete_since ELSE incomplete_since END,
		   incomplete_gen = MAX(incomplete_gen, excluded.incomplete_gen)`, at.Unix(), gen)
	return err
}

// AcceptGaps records that an administrator accepted the gaps in the record of
// removals with these names, for this database.
func (s *SQLite) AcceptGaps(ctx context.Context, names []string, at time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	for _, name := range names {
		if _, err := tx.ExecContext(ctx, `INSERT INTO restore_accepted (name, at) VALUES (?, ?) ON CONFLICT(name) DO NOTHING`, name, at.Unix()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// AcceptedGaps names the gaps accepted for this database.
func (s *SQLite) AcceptedGaps(ctx context.Context) (map[string]bool, error) {
	return acceptedGaps(ctx, s.db)
}

func acceptedGaps(ctx context.Context, db *sql.DB) (map[string]bool, error) {
	rows, err := db.QueryContext(ctx, `SELECT name FROM restore_accepted`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out[name] = true
	}
	return out, rows.Err()
}

// OwedRemovals returns the removals a restore called for that have not been
// made, in the order they were recorded.
func (s *SQLite) OwedRemovals(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT entry FROM restore_owed ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var e string
		if err := rows.Scan(&e); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// SetOwedRemovals replaces the owed removals.
func (s *SQLite) SetOwedRemovals(ctx context.Context, owed []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	if _, err := tx.ExecContext(ctx, `DELETE FROM restore_owed`); err != nil {
		return err
	}
	for _, e := range owed {
		if _, err := tx.ExecContext(ctx, `INSERT INTO restore_owed (entry) VALUES (?)`, e); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Created reports whether this open made the database: it had no tables.
func (s *SQLite) Created() bool { return s.created }

// Voided counts what VoidOutstanding made unusable.
type Voided struct {
	Codes       int // emailed sign-in codes
	SetupCodes  int // authenticator and passkey setup codes, and setups under way
	Invitations int // open invitations withdrawn
}

// VoidOutstanding makes every outstanding one-time thing the database holds
// unusable, in one transaction: it deletes every emailed code and its
// attempt counts, every authenticator setup code and setup under way, and
// withdraws every open invitation. It is the restore guard's response to a
// restore, which may have revived any of them after use.
func (s *SQLite) VoidOutstanding(ctx context.Context, now time.Time) (Voided, error) {
	var v Voided
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return v, err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	count := func(q string, args ...any) (int, error) {
		res, err := tx.ExecContext(ctx, q, args...)
		if err != nil {
			return 0, err
		}
		n, err := res.RowsAffected()
		return int(n), err
	}
	if v.Codes, err = count(`DELETE FROM codes`); err != nil {
		return v, err
	}
	if _, err = count(`DELETE FROM code_attempts`); err != nil {
		return v, err
	}
	a, err := count(`DELETE FROM totp_setup_codes`)
	if err != nil {
		return v, err
	}
	b, err := count(`DELETE FROM totp_pending`)
	if err != nil {
		return v, err
	}
	// A restored passkey setup code may be one that was spent or withdrawn
	// after the backup was taken.
	c, err := count(`DELETE FROM passkey_setup_codes`)
	if err != nil {
		return v, err
	}
	v.SetupCodes = a + b + c
	if v.Invitations, err = count(`UPDATE invitations SET withdrawn_at = ? WHERE accepted_at = 0 AND withdrawn_at = 0`, now.Unix()); err != nil {
		return v, err
	}
	return v, tx.Commit()
}

// RevocationCheck is what CheckRevocations found.
type RevocationCheck struct {
	Row    RestoreGuardRow
	HasRow bool
	// PasskeysPresent counts the credential IDs asked about that the
	// database still holds; CardsActive the card token hashes that are
	// still active.
	PasskeysPresent int
	CardsActive     int
	// GrantsHeld counts the removed grants that the database holds and that
	// were not given again after their removal, and Owed the removals a
	// restore called for that have not been made.
	GrantsHeld int
	Owed       int
	// Accepted names the gaps accepted for this database (AcceptGaps).
	Accepted map[string]bool
}

// RemovedGrantKind says what a RemovedGrant took away.
type RemovedGrantKind int

// The kinds, and their arguments.
const (
	RemovedMember        RemovedGrantKind = iota // list, address
	RemovedPasskeysOf                            // address: every passkey added before
	RemovedGroup                                 // name
	RemovedInclude                               // group, included group
	RemovedDomain                                // group, domain
	RemovedReader                                // app, group
	RemovedRole                                  // app, role, kind, holder
	RemovedRoleUntil                             // app, role, kind, holder, the end it was given (Unix seconds)
	RemovedStanding                              // address suspended
	RemovedAuthenticator                         // address; Same tells the secret
)

// RemovedGrant is a removal recorded outside the database, to be looked for
// in it: Same is set for an authenticator, and reports whether a stored
// secret is the one removed.
type RemovedGrant struct {
	Kind RemovedGrantKind
	Args []string
	At   int64 // when it was removed, in Unix seconds
	Same func(sealed string) bool
}

// HoldsRemoved reports whether the database holds what g took away, and has
// not been given it again since.
func (s *SQLite) HoldsRemoved(ctx context.Context, g RemovedGrant) (bool, error) {
	return g.held(ctx, s.db)
}

// held reports whether the database holds what g took away. A row given
// after the removal is a new grant; one given in the same second cannot be
// told apart from the old, and counts as held.
func (g RemovedGrant) held(ctx context.Context, db *sql.DB) (bool, error) {
	a := g.Args
	count := func(q string, args ...any) (bool, error) {
		var n int
		err := db.QueryRowContext(ctx, q, args...).Scan(&n)
		return n > 0, err
	}
	switch g.Kind {
	case RemovedMember:
		return count(`SELECT COUNT(*) FROM group_members WHERE group_name = ? COLLATE NOCASE AND email = ? AND created_at <= ?`, canonGroup(a[0]), a[1], g.At)
	case RemovedPasskeysOf:
		return count(`SELECT COUNT(*) FROM passkeys WHERE email = ? AND created_at <= ?`, a[0], g.At)
	case RemovedGroup:
		return count(`SELECT COUNT(*) FROM groups WHERE name = ? COLLATE NOCASE AND created_at <= ?`, canonGroup(a[0]), g.At)
	case RemovedInclude:
		return count(`SELECT COUNT(*) FROM group_includes WHERE group_name = ? COLLATE NOCASE AND included = ? COLLATE NOCASE AND created_at <= ?`, canonGroup(a[0]), canonGroup(a[1]), g.At)
	case RemovedDomain:
		return count(`SELECT COUNT(*) FROM group_domains WHERE group_name = ? COLLATE NOCASE AND domain = ? AND created_at <= ?`, canonGroup(a[0]), a[1], g.At)
	case RemovedReader:
		return count(`SELECT COUNT(*) FROM member_reader_approvals WHERE app = ? AND group_name = ? COLLATE NOCASE AND approved_at <= ?`, a[0], canonGroup(a[1]), g.At)
	case RemovedRole, RemovedRoleUntil:
		q := `SELECT COUNT(*) FROM role_assignments WHERE app = ? AND role = ? AND kind = ? AND created_at <= ? AND ref = ?`
		ref := strings.ToLower(strings.TrimSpace(a[3]))
		switch a[2] {
		case AssignPerson:
		case AssignList, AssignDomainGroup:
			q, ref = q+` COLLATE NOCASE`, canonGroup(a[3])
		default:
			ref = a[3]
		}
		args := []any{a[0], a[1], a[2], g.At, ref}
		if g.Kind == RemovedRoleUntil {
			until, err := strconv.ParseInt(a[4], 10, 64)
			if err != nil {
				return true, nil
			}
			q += ` AND (until = 0 OR until > ?)`
			args = append(args, until)
		}
		return count(q, args...)
	case RemovedStanding:
		suspended, err := count(`SELECT COUNT(*) FROM suspensions WHERE email = ?`, strings.ToLower(a[0]))
		if err != nil || suspended {
			return false, err
		}
		lifted, err := count(`SELECT COUNT(*) FROM admin_events WHERE action = ? AND target = ? AND created_at >= ?`, AdminActionAccessRestore, a[0], g.At)
		return !lifted, err
	case RemovedAuthenticator:
		var sealed string
		err := db.QueryRowContext(ctx, `SELECT secret FROM totp_secrets WHERE email = ?`, a[0]).Scan(&sealed)
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return err == nil && g.Same(sealed), err
	}
	return true, nil
}

// CheckRevocations opens the database at path read-only, as CheckSchema
// does, and reads the restore guard's row and whether each of the removed
// passkeys (by credential ID) and withdrawn or replaced card tokens (by
// hash) is still there, whether each of grants is held, and how many removals
// are owed. It never writes the database. A database from before the restore
// guard has no row.
func CheckRevocations(path string, credentialIDs [][]byte, cardHashes []string, grants []RemovedGrant) (RevocationCheck, error) {
	var out RevocationCheck
	db, err := openReadOnly(path)
	if err != nil {
		return out, err
	}
	defer db.Close()
	ctx := context.Background()
	out.Row, out.HasRow, err = readRestoreGuard(ctx, db)
	if err != nil && !strings.Contains(err.Error(), "no such table") {
		return out, err
	}
	for _, id := range credentialIDs {
		var n int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM passkeys WHERE credential_id = ?`, id).Scan(&n); err != nil {
			return out, err
		}
		if n > 0 {
			out.PasskeysPresent++
		}
	}
	for _, h := range cardHashes {
		var n int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM break_glass_codes WHERE token_hash = ? AND status = ?`, h, BreakGlassActive).Scan(&n); err != nil {
			return out, err
		}
		if n > 0 {
			out.CardsActive++
		}
	}
	for _, g := range grants {
		held, err := g.held(ctx, db)
		if err != nil && !strings.Contains(err.Error(), "no such table") {
			return out, err
		}
		if held {
			out.GrantsHeld++
		}
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM restore_owed`).Scan(&out.Owed); err != nil && !strings.Contains(err.Error(), "no such table") {
		return out, err
	}
	out.Accepted, err = acceptedGaps(ctx, db)
	if err != nil && !strings.Contains(err.Error(), "no such table") {
		return out, err
	}
	return out, nil
}
