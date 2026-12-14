package store

import (
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"
)

// Teams have been removed from Backbar. An earlier release kept them in the
// tables below, under the names it gave them (the team tables, and before
// those the workspace ones), and a session's team in a column of sessions. // retired-term-ok
// dropTeams removes them, in the schema's transaction, at every open: it
// drops each table and column that is there and does nothing on a database
// that holds none. Nothing outside them is touched: no other table refers to
// a team table, and the sessions column is in no index or key, so every
// session keeps every other value it holds.
//
// A release from before the removal, started on the database, makes its team
// tables again, empty, and adds the sessions column back with its default
// (CREATE TABLE IF NOT EXISTS and laterColumns), so rolling back by pin still
// works; the next start of this release drops them again.

// removedTeamTables are the tables dropped, children before parents, so that
// no table is dropped while another still refers to it.
var removedTeamTables = []string{
	"team_unused_notices", "team_use", "team_choices", "team_roles", "team_members", "teams",
	"workspace_unused_notices", "workspace_use", "workspace_choices", "workspace_roles", "workspace_members", "workspaces", // retired-term-ok
}

// removedTeamColumns are the sessions columns dropped: the session's team,
// and its name before that.
var removedTeamColumns = []string{"team", "tenant"} // retired-term-ok

func hasTable(tx *sql.Tx, name string) (bool, error) {
	var n int
	err := tx.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, name).Scan(&n)
	return n > 0, err
}

func hasColumn(tx *sql.Tx, table, column string) (bool, error) {
	var n int
	err := tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`, table, column).Scan(&n)
	return n > 0, err
}

// dropTeams drops the team tables and the sessions columns that are there.
func dropTeams(tx *sql.Tx) error {
	if err := warnFormerTeamApps(tx); err != nil {
		return err
	}
	for _, t := range removedTeamTables {
		held, err := hasTable(tx, t)
		if err != nil {
			return err
		}
		if !held {
			continue
		}
		// The names are constants above, never input.
		if _, err := tx.Exec(`DROP TABLE ` + t); err != nil {
			return fmt.Errorf("dropping %s: %w", t, err)
		}
	}
	for _, c := range removedTeamColumns {
		held, err := hasColumn(tx, "sessions", c)
		if err != nil {
			return err
		}
		if !held {
			continue
		}
		if _, err := tx.Exec(`ALTER TABLE sessions DROP COLUMN ` + c); err != nil {
			return fmt.Errorf("dropping sessions.%s: %w", c, err)
		}
	}
	return nil
}

// warnFormerTeamApps logs, once, each app that an earlier release kept
// teams for, in the open that drops the team tables. Such an app gave
// nothing through what is held across the whole app: its roles given
// across the app, its open invitations, the groups whose members it may
// read, and its card lines. Those take effect once the app's @team line is
// deleted. The gateway refuses that line before the store is opened, and
// the refusal lists them (server.PreflightManifest), so by the time this
// runs the sysadmin has deleted the line; the warning repeats what to
// review. The apps are found in every team table, and in the audit's team
// changes, so an app whose teams were all retired is named too. An app
// whose line made no team and left no record cannot be found here; its
// refusal named what it holds.
func warnFormerTeamApps(tx *sql.Tx) error {
	apps := map[string]bool{}
	dropping := false
	collect := func(query string) error {
		rows, err := tx.Query(query)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var app string
			if err := rows.Scan(&app); err != nil {
				return err
			}
			if app != "" {
				apps[app] = true
			}
		}
		return rows.Err()
	}
	for _, table := range removedTeamTables {
		held, err := hasTable(tx, table)
		if err != nil {
			return err
		}
		if !held {
			continue
		}
		dropping = true
		// The table name is a constant above, never input.
		if err := collect(`SELECT DISTINCT app FROM ` + table); err != nil {
			return fmt.Errorf("reading the apps of %s: %w", table, err)
		}
	}
	if !dropping {
		return nil
	}
	// A team change's audit target is "app:team".
	if err := collect(`SELECT DISTINCT substr(target, 1, instr(target, ':') - 1) FROM admin_events
		WHERE (action LIKE 'team\_%' ESCAPE '\' OR action LIKE 'workspace\_%' ESCAPE '\') AND instr(target, ':') > 1`); err != nil { // retired-term-ok
		return fmt.Errorf("reading the apps of the audit's team changes: %w", err)
	}
	for _, app := range slices.Sorted(maps.Keys(apps)) {
		slog.Warn("teams removed: the app's teams, their members and their roles have been deleted. The roles given across the whole app, its open invitations, the groups whose members it may read and its card lines, which its team line kept from taking effect, take effect now that the line is gone; review them on the app's page", "app", app)
	}
	return nil
}

// DormantGrants are what an app's @team line has kept from taking effect:
// everything given across the whole app, which an earlier release gave
// nothing through in a team app. Each entry is written for a sysadmin to
// review, such as "user, to the list nurses" or "jo@example.com, as user".
type DormantGrants struct {
	Roles       []string // role assignments across the app
	Invitations []string // open invitations to the app
	MemberReads []string // groups whose members the app is approved to read
}

// Empty reports whether nothing is held.
func (d DormantGrants) Empty() bool {
	return len(d.Roles) == 0 && len(d.Invitations) == 0 && len(d.MemberReads) == 0
}

// ReadDormantGrants reads, without changing the database or its schema,
// what each of apps holds across the whole app. It is read before the store
// is opened, so that a gateway refused for a @team line has dropped nothing.
// A database that does not exist yet holds nothing for any app, and a table
// an older database lacks holds nothing either.
func ReadDormantGrants(path string, apps []string, now time.Time) (map[string]DormantGrants, error) {
	out := map[string]DormantGrants{}
	if len(apps) == 0 {
		return out, nil
	}
	db, err := openReadOnly(path)
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	defer db.Close()
	has := func(table string) (bool, error) {
		var n int
		err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&n)
		return n > 0, err
	}
	read := func(table, query string, args []any, add func(*DormantGrants, []string)) error {
		if ok, err := has(table); err != nil || !ok {
			return err
		}
		rows, err := db.Query(query, args...)
		if err != nil {
			return fmt.Errorf("reading %s: %w", table, err)
		}
		defer rows.Close()
		for rows.Next() {
			var app, a, b string
			if err := rows.Scan(&app, &a, &b); err != nil {
				return err
			}
			d := out[app]
			add(&d, []string{a, b})
			out[app] = d
		}
		return rows.Err()
	}
	for _, app := range apps {
		args := []any{app}
		if err := read("role_assignments", `SELECT app, role, kind || ' ' || ref FROM role_assignments WHERE app = ? AND (until = 0 OR until > ?) ORDER BY role, kind, ref`, append(args, now.Unix()),
			func(d *DormantGrants, f []string) { d.Roles = append(d.Roles, f[0]+", to "+strings.TrimSpace(f[1])) }); err != nil {
			return nil, err
		}
		if err := read("invitations", `SELECT app, email, role FROM invitations WHERE app = ? AND accepted_at = 0 AND withdrawn_at = 0 AND undelivered = 0 AND expires_at > ? ORDER BY email, role`, append(args, now.Unix()),
			func(d *DormantGrants, f []string) { d.Invitations = append(d.Invitations, f[0]+", as "+f[1]) }); err != nil {
			return nil, err
		}
		if err := read("member_reader_approvals", `SELECT app, group_name, approved_by FROM member_reader_approvals WHERE app = ? ORDER BY group_name`, args,
			func(d *DormantGrants, f []string) { d.MemberReads = append(d.MemberReads, f[0]) }); err != nil {
			return nil, err
		}
	}
	return out, nil
}
