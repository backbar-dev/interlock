package main

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/backbar-dev/interlock/internal/config"
	"github.com/backbar-dev/interlock/internal/store"
)

// A gateway whose manifest still declares a team is refused before the
// store is opened, so the team tables an earlier release left are still
// there after the refused start, and a rollback finds its teams. The
// refusal names the role given across the app that an earlier release kept
// from taking effect, which the deletion of the line would bring to life.
func TestTeamManifestIsRefusedBeforeTheStoreDropsAnything(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "auth.db")
	st, err := store.OpenSQLite(db)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	raw, err := sql.Open("sqlite", db)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TABLE teams (app TEXT NOT NULL, id TEXT NOT NULL, name TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (app, id))`,
		`INSERT INTO teams VALUES ('ledger', 'north', 'North', 1)`,
		`INSERT INTO role_assignments (app, role, kind, ref, created_at) VALUES ('ledger', 'user', 'domain_group', 'staff', 1)`,
	} {
		if _, err := raw.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	raw.Close()
	manifest := filepath.Join(dir, "app-roles.tsv")
	if err := os.WriteFile(manifest, []byte("ledger\tuser\tUser\tledger.{$DOMAIN}\n@team\tledger\n"), 0o600); err != nil { // retired-term-ok
		t.Fatal(err)
	}
	cfg := &config.Config{AppRolesFile: manifest, Domain: "example.com", SQLitePath: db}

	_, err = openStore(cfg)
	if err == nil {
		t.Fatal("the start was not refused")
	}
	for _, want := range []string{"teams have been removed from Backbar", "take effect once its line is deleted", "user, to domain_group staff", "/admin/apps/ledger"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal %q does not say %q", err, want)
		}
	}
	raw, err = sql.Open("sqlite", db)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var n int
	if err := raw.QueryRow(`SELECT COUNT(*) FROM teams`).Scan(&n); err != nil || n != 1 {
		t.Errorf("after the refused start the teams table holds %d rows (%v), want the one", n, err)
	}
}
