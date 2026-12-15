//go:build demo

package store

import (
	"context"
	"testing"
	"time"
)

// Opening a demonstration database drops the retired tables of the sign-in
// through the Front desk, and the role assignments of its personas.
func TestDemoRetiredTablesAreDropped(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	for _, q := range []string{
		`CREATE TABLE demo_workspaces (id TEXT PRIMARY KEY)`, // retired-term-ok
		`CREATE TABLE demo_personas (uid TEXT PRIMARY KEY)`,
		`CREATE TABLE demo_tombstones (address TEXT PRIMARY KEY)`,
		`CREATE TABLE demo_handoffs (hash BLOB PRIMARY KEY)`,
		`INSERT INTO role_assignments (app, role, kind, ref, until, how, created_by, created_at) VALUES ('club', 'user', 'person', 'alex.morgan.abcdefghij@demo.example.invalid', 9, 'admin', 'demo', 1)`,
		`INSERT INTO role_assignments (app, role, kind, ref, until, how, created_by, created_at) VALUES ('club', 'user', 'person', 'someone@example.org', 0, 'admin', 'x', 1)`,
	} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := demoTables(tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name IN ('demo_workspaces', 'demo_personas', 'demo_tombstones', 'demo_handoffs')`).Scan(&n); err != nil || n != 0 { // retired-term-ok
		t.Errorf("retired tables left: %d %v", n, err)
	}
	as, err := s.ListRoleAssignments(ctx, "club")
	if err != nil || len(as) != 1 || as[0].Ref != "someone@example.org" {
		t.Errorf("role assignments after the drop: %+v %v", as, err)
	}
}

// The shared accounts' roles are replaced as a whole, and only for them.
func TestSetDemoAccountRoles(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	accounts := []string{"admin@example.com", "member@example.com"}
	now := time.Unix(1_800_000_000, 0)
	first := []RoleAssignment{
		{App: "club", Role: "admin", Kind: AssignPerson, Ref: "admin@example.com"},
		{App: "club", Role: "user", Kind: AssignPerson, Ref: "member@example.com"},
		{App: "club", Role: "user", Kind: AssignPerson, Ref: "member@example.com"},
	}
	if err := s.SetDemoAccountRoles(ctx, accounts, first, now); err != nil {
		t.Fatal(err)
	}
	second := []RoleAssignment{{App: "club", Role: "user", Kind: AssignPerson, Ref: "admin@example.com"}}
	if err := s.SetDemoAccountRoles(ctx, accounts, second, now); err != nil {
		t.Fatal(err)
	}
	as, err := s.ListRoleAssignments(ctx, "club")
	if err != nil || len(as) != 1 || as[0].Ref != "admin@example.com" || as[0].Role != "user" || !as[0].Until.IsZero() {
		t.Fatalf("after the second set: %+v %v", as, err)
	}
	for _, bad := range []RoleAssignment{
		{App: "club", Role: "user", Kind: AssignPerson, Ref: "someone@example.org"},
		{App: "club", Role: "user", Kind: AssignDomainGroup, Ref: "example-staff"},
	} {
		if err := s.SetDemoAccountRoles(ctx, accounts, []RoleAssignment{bad}, now); err == nil {
			t.Errorf("a grant %+v was written", bad)
		}
	}
	if as, _ := s.ListRoleAssignments(ctx, "club"); len(as) != 1 {
		t.Errorf("a refused set changed the roles: %+v", as)
	}
}
