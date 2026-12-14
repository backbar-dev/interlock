package store

import (
	"database/sql"
	"fmt"
	"log/slog"
	"maps"
	"slices"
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

// warnFormerTeamApps logs, once, each app that held a team, before the
// team tables are dropped. An earlier release gave nothing in such an app
// through a role given across the whole app, so a role of that kind left
// from before the app took teams stays without effect only while the app's
// @team line does: the gateway now refuses that line, and once it is
// deleted those roles admit again. Each team role and membership is
// dropped, never turned into a role across the app, so the warning names
// the app whose other roles a sysadmin should review.
func warnFormerTeamApps(tx *sql.Tx) error {
	apps := map[string]bool{}
	for _, table := range []string{"teams", "workspaces"} { // retired-term-ok
		held, err := hasTable(tx, table)
		if err != nil {
			return err
		}
		if !held {
			continue
		}
		// The table name is a constant above, never input.
		rows, err := tx.Query(`SELECT DISTINCT app FROM ` + table)
		if err != nil {
			return fmt.Errorf("reading the apps of %s: %w", table, err)
		}
		for rows.Next() {
			var app string
			if err := rows.Scan(&app); err != nil {
				rows.Close()
				return err
			}
			apps[app] = true
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
	}
	for _, app := range slices.Sorted(maps.Keys(apps)) {
		slog.Warn("teams removed: the app's teams, their members and their roles have been deleted; review the roles given across the whole app before deleting its team line, since they take effect once it is gone", "app", app)
	}
	return nil
}
