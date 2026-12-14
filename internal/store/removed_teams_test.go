package store

import (
	"bytes"
	"context"
	"database/sql"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// teamSchemaBefore is the team tables as the release before the removal
// made them, with the old workspace tables a still earlier release left // retired-term-ok
// beside them, and the sessions column of each name.
const teamSchemaBefore = `
CREATE TABLE IF NOT EXISTS teams (app TEXT NOT NULL, id TEXT NOT NULL, name TEXT NOT NULL, created_by TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL, retired_at INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (app, id));
CREATE TABLE IF NOT EXISTS team_members (app TEXT NOT NULL, team TEXT NOT NULL, email TEXT NOT NULL, until INTEGER NOT NULL DEFAULT 0,
	created_by TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, PRIMARY KEY (app, team, email),
	FOREIGN KEY (app, team) REFERENCES teams(app, id));
CREATE TABLE IF NOT EXISTS team_roles (app TEXT NOT NULL, team TEXT NOT NULL, email TEXT NOT NULL, role TEXT NOT NULL,
	created_by TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, PRIMARY KEY (app, team, email, role),
	FOREIGN KEY (app, team, email) REFERENCES team_members(app, team, email) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS team_choices (session_id INTEGER NOT NULL, app TEXT NOT NULL, team TEXT NOT NULL,
	PRIMARY KEY (session_id, app), FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS team_use (app TEXT NOT NULL, team TEXT NOT NULL, email TEXT NOT NULL, last_used INTEGER NOT NULL,
	PRIMARY KEY (app, team, email));
CREATE TABLE IF NOT EXISTS team_unused_notices (app TEXT NOT NULL, team TEXT NOT NULL, email TEXT NOT NULL, role TEXT NOT NULL,
	basis INTEGER NOT NULL, sent_at INTEGER NOT NULL, PRIMARY KEY (app, team, email, role, basis));
CREATE TABLE IF NOT EXISTS workspaces (app TEXT NOT NULL, id TEXT NOT NULL, name TEXT NOT NULL, created_at INTEGER NOT NULL, -- retired-term-ok
	PRIMARY KEY (app, id));
ALTER TABLE sessions ADD COLUMN team TEXT NOT NULL DEFAULT '';
ALTER TABLE sessions ADD COLUMN tenant TEXT NOT NULL DEFAULT '';` // retired-term-ok

func countTableRows(t *testing.T, db *sql.DB, table string) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n); err != nil {
		t.Fatalf("counting %s: %v", table, err)
	}
	return n
}

// A database from the release before teams were removed opens: every team
// table and both sessions columns are dropped, and nothing else is lost. The
// sessions, with every other value they hold, a group and its member, a role
// assignment and an audit row are all still there, and a second open changes
// nothing.
func TestOpenDropsTheTeamTablesAndKeepsEverythingElse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.db")
	s, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0)
	x := sessionAt("kept", now.Add(time.Hour))
	x.Kind, x.Groups, x.Device = "member", "user,ward", "Safari on iPhone"
	sid, err := s.CreateSession(ctx, x)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreateGroup(ctx, "ward", "Ward"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddGroupMembers(ctx, "ward", []string{"amy@example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := s.ApplyRoleChanges(ctx, []RoleAssignment{{App: "ledger", Role: "user", Kind: AssignPerson, Ref: "amy@example.com", How: AssignedByAdmin}}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordAdminEvent(ctx, AdminEvent{Actor: "boss@example.com", Action: "team_create", Target: "ledger:north", Detail: "North", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	// An app whose only team was retired leaves only its audit.
	if err := s.RecordAdminEvent(ctx, AdminEvent{Actor: "boss@example.com", Action: "team_retire", Target: "archive:old", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(teamSchemaBefore); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO teams (app, id, name, created_at) VALUES ('ledger', 'north', 'North', 1)`,
		`INSERT INTO team_members (app, team, email, created_at) VALUES ('ledger', 'north', 'amy@example.com', 1)`,
		`INSERT INTO team_roles (app, team, email, role, created_at) VALUES ('ledger', 'north', 'amy@example.com', 'user', 1)`,
		`INSERT INTO team_use (app, team, email, last_used) VALUES ('ledger', 'north', 'amy@example.com', 1)`,
		`INSERT INTO team_use (app, team, email, last_used) VALUES ('vault', 'gone', 'amy@example.com', 1)`,
		`INSERT INTO team_unused_notices (app, team, email, role, basis, sent_at) VALUES ('ledger', 'north', 'amy@example.com', 'user', 1, 1)`,
		`INSERT INTO workspaces (app, id, name, created_at) VALUES ('ledger', 'old', 'Old', 1)`, // retired-term-ok
	} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.db.Exec(`INSERT INTO team_choices (session_id, app, team) VALUES (?, 'ledger', 'north')`, sid); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE sessions SET team = 'wk4q7z', tenant = 'wk4q7z' WHERE id = ?`, sid); err != nil { // retired-term-ok
		t.Fatal(err)
	}
	s.Close()

	var logged bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	for i := range 2 {
		s, err := OpenSQLite(path)
		// The first open warns once of each app that had teams, found in
		// any team table or the audit; the second, with nothing left to
		// drop, warns of nothing more.
		got := logged.String()
		if strings.Count(got, "teams removed") != 3 || !strings.Contains(got, "app=ledger") || !strings.Contains(got, "app=vault") || !strings.Contains(got, "app=archive") ||
			!strings.Contains(got, "open invitations") || !strings.Contains(got, "card lines") {
			t.Errorf("after open %d the log is %q, want one warning each for archive, ledger and vault, naming every kind of grant", i+1, got)
		}
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		for _, table := range removedTeamTables {
			var n int
			s.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name = ?`, table).Scan(&n)
			if n != 0 {
				t.Errorf("the table %s is still there", table)
			}
		}
		for _, col := range []string{"team", "tenant"} { // retired-term-ok
			var n int
			s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('sessions') WHERE name = ?`, col).Scan(&n)
			if n != 0 {
				t.Errorf("sessions still has the column %s", col)
			}
		}
		rows, err := s.ListSessions(ctx, now)
		if err != nil || len(rows) != 1 {
			t.Fatalf("sessions = %+v, %v, want the one", rows, err)
		}
		if got := rows[0]; got.ID != sid || string(got.Hash) != "kept" || got.Email != "amy@example.com" || got.Kind != "member" ||
			got.Groups != "user,ward" || got.Device != "Safari on iPhone" || !got.Expires.Equal(x.Expires) {
			t.Errorf("the session read back as %+v", got)
		}
		if n := countTableRows(t, s.db, "group_members"); n != 1 {
			t.Errorf("group_members holds %d rows, want 1", n)
		}
		if n := countTableRows(t, s.db, "role_assignments"); n != 1 {
			t.Errorf("role_assignments holds %d rows, want 1", n)
		}
		if n := countTableRows(t, s.db, "admin_events"); n != 2 {
			t.Errorf("admin_events holds %d rows, want the team's audit row kept", n)
		}
		s.Close()
	}
}
