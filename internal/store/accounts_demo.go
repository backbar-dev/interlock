//go:build demo

// The demonstration's two shared accounts. Only a demonstration build
// compiles this file.

package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// demoRetiredSchema drops the tables of the demonstration's earlier
// sign-in, through visits, personas and handoffs from the Front desk, which
// has been retired. Their rows named only throwaway addresses at
// demo.example.invalid, and nothing reads them any more.
const demoRetiredSchema = `
DROP TABLE IF EXISTS demo_handoffs;
DROP TABLE IF EXISTS demo_personas;
DROP TABLE IF EXISTS demo_tombstones;
DROP TABLE IF EXISTS demo_workspaces; -- retired-term-ok
DELETE FROM role_assignments WHERE kind = 'person' AND ref LIKE '%@demo.example.invalid';`

// demoTables drops the retired demonstration tables, in the schema's
// transaction, at every start.
func demoTables(tx schemaTx) error {
	_, err := tx.Exec(demoRetiredSchema)
	return err
}

// SetDemoAccountRoles makes the role assignments of the given addresses
// exactly grants, in one transaction: every person assignment of each
// address is deleted, then each grant is written as a person assignment
// with no end. Every grant must name one of the addresses.
func (s *SQLite) SetDemoAccountRoles(ctx context.Context, addresses []string, grants []RoleAssignment, now time.Time) error {
	known := map[string]bool{}
	for _, a := range addresses {
		known[a] = true
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	for _, a := range addresses {
		if _, err := tx.ExecContext(ctx, `DELETE FROM role_assignments WHERE kind = ? AND ref = ? COLLATE NOCASE`, AssignPerson, a); err != nil {
			return err
		}
	}
	for _, g := range grants {
		if g.Kind != AssignPerson || !known[g.Ref] {
			return errors.New("a shared account's grant must be a person assignment of one of the accounts")
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO role_assignments (app, role, kind, ref, until, how, created_by, created_at) VALUES (?, ?, ?, ?, 0, ?, ?, ?) ON CONFLICT DO NOTHING`,
			g.App, g.Role, g.Kind, g.Ref, AssignedByAdmin, "demo", now.Unix()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DemoCodeHash is the hash of the code stored for address, if one is
// stored and live at now, so that the code page shows only the message
// that carries it.
func (s *SQLite) DemoCodeHash(ctx context.Context, address string, now time.Time) (string, bool, error) {
	var h string
	err := s.db.QueryRowContext(ctx, `SELECT code_hash FROM codes WHERE email = ? AND expires_at > ?`, address, now.Unix()).Scan(&h)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return h, true, nil
}
