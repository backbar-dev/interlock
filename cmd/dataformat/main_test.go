package main

import (
	"database/sql"
	"errors"
	"maps"
	"path/filepath"
	"strings"
	"testing"

	"github.com/backbar-dev/interlock/internal/store"
)

// Both the file and the label in the Dockerfile are current.
func TestFileAndLabelAreCurrent(t *testing.T) {
	t.Chdir("../..")
	if err := run(true); err != nil {
		t.Error(err)
	}
}

func openCopy(t *testing.T) *sql.DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "auth.db")
	st, err := store.OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	return db
}

func label(t *testing.T, d Database) string {
	t.Helper()
	b, err := encode(Doc{Database: d})
	if err != nil {
		t.Fatal(err)
	}
	return Digest(b)
}

// Each kind of change to the schema gives another label.
func TestEachSchemaChangeChangesTheLabel(t *testing.T) {
	const old = `CREATE TABLE t (a TEXT NOT NULL DEFAULT 'x', b INTEGER, z TEXT, CHECK (b > 0))`
	table := func(create string) string { return `DROP TABLE t; ` + create }
	for name, change := range map[string]string{
		"a table added":        `CREATE TABLE u (a TEXT)`,
		"a table removed":      `DROP TABLE t`,
		"a table renamed":      `ALTER TABLE t RENAME TO u`,
		"a column added":       `ALTER TABLE t ADD COLUMN c TEXT`,
		"a column removed":     `ALTER TABLE t DROP COLUMN z`,
		"a column renamed":     `ALTER TABLE t RENAME COLUMN a TO c`,
		"a type":               table(`CREATE TABLE t (a BLOB NOT NULL DEFAULT 'x', b INTEGER, z TEXT, CHECK (b > 0))`),
		"a default":            table(`CREATE TABLE t (a TEXT NOT NULL DEFAULT 'X', b INTEGER, z TEXT, CHECK (b > 0))`),
		"a space in a default": table(`CREATE TABLE t (a TEXT NOT NULL DEFAULT 'x ', b INTEGER, z TEXT, CHECK (b > 0))`),
		"a NOT NULL":           table(`CREATE TABLE t (a TEXT DEFAULT 'x', b INTEGER, z TEXT, CHECK (b > 0))`),
		"a CHECK":              table(`CREATE TABLE t (a TEXT NOT NULL DEFAULT 'x', b INTEGER, z TEXT, CHECK (b > 1))`),
		"a UNIQUE":             table(`CREATE TABLE t (a TEXT NOT NULL DEFAULT 'x' UNIQUE, b INTEGER, z TEXT, CHECK (b > 0))`),
		"a foreign key":        table(`CREATE TABLE t (a TEXT NOT NULL DEFAULT 'x', b INTEGER REFERENCES groups(id), z TEXT, CHECK (b > 0))`),
		"a table option":       table(old + ` STRICT`),
		"the order of columns": table(`CREATE TABLE t (b INTEGER, a TEXT NOT NULL DEFAULT 'x', z TEXT, CHECK (b > 0))`),
		"an index added":       `CREATE INDEX i2 ON t(b)`,
		"an index removed":     `DROP INDEX i`,
		"an index made unique": `DROP INDEX i; CREATE UNIQUE INDEX i ON t(a)`,
		"a trigger":            `CREATE TRIGGER g AFTER DELETE ON t BEGIN DELETE FROM groups; END`,
		"a view":               `CREATE VIEW v AS SELECT a FROM t`,
		"the schema's version": `PRAGMA user_version = 2`,
		"an existing table":    `ALTER TABLE sessions ADD COLUMN c TEXT`,
	} {
		t.Run(name, func(t *testing.T) {
			db := openCopy(t)
			if _, err := db.Exec(old + `; CREATE INDEX i ON t(a)`); err != nil {
				t.Fatal(err)
			}
			before, err := describe(db)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(change); err != nil {
				t.Fatal(err)
			}
			after, err := describe(db)
			if err != nil {
				t.Fatal(err)
			}
			if label(t, before) == label(t, after) {
				t.Error("the label is unchanged")
			}
		})
	}
}

// Laying a statement out again, or explaining it, changes nothing.
func TestLayoutDoesNotChangeTheLabel(t *testing.T) {
	a := definition("CREATE TABLE t (a TEXT DEFAULT 'x -- (y,', b INTEGER, CHECK (b IN (1,2)))")
	b := definition("CREATE TABLE t (  -- a comment, with (one\n\ta TEXT\tDEFAULT 'x -- (y,', /* and\n another */ b INTEGER,\n\n CHECK (b IN (1,2)) )")
	if got, want := strings.Join(b, "|"), strings.Join(a, "|"); got != want {
		t.Errorf("%q, want %q", got, want)
	}
	if len(a) != 3 {
		t.Errorf("%d lines, want 3: %q", len(a), a)
	}
}

// A changed stored value changes the file, and a new constant of the store
// that nobody has assigned to a column is refused.
func TestStoredValues(t *testing.T) {
	all := map[string]string{}
	for _, dir := range []string{"store", "session", "passkey"} {
		cs, err := constants("../..", "internal/"+dir)
		if err != nil {
			t.Fatal(err)
		}
		maps.Copy(all, cs)
	}
	with := func(name, value string) (string, error) {
		m := maps.Clone(all)
		if name != "" {
			m[name] = value
		}
		v, err := columnValues(m)
		b, encErr := encode(Doc{Values: v})
		return Digest(b), errors.Join(err, encErr)
	}
	now, err := with("", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range [][2]string{{"store.GroupKindRota", "rota"}, {"store.BreakGlassActive", "on"}, {"session.KindKiosk", "kiosk"}, {"store.AssignPerson", "human"}} {
		if got, err := with(c[0], c[1]); err != nil || got == now {
			t.Errorf("%s = %s: the label is unchanged (%v)", c[0], c[1], err)
		}
	}
	if _, err := with("store.CardColourRed", "red"); err == nil || !strings.Contains(err.Error(), "store.CardColourRed") {
		t.Errorf("an unassigned constant: %v", err)
	}
	delete(all, "store.staffKeyPrefix")
	if _, err := with("", ""); err == nil || !strings.Contains(err.Error(), "staffKeyPrefix") {
		t.Errorf("a constant that has gone: %v", err)
	}
}

// A table without a sample row is refused by name.
func TestATableNeedsASampleRow(t *testing.T) {
	db := openCopy(t)
	if _, err := db.Exec(`CREATE TABLE later (a TEXT)`); err != nil {
		t.Fatal(err)
	}
	if _, err := lastRow(db, "later", "x"); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("an empty table: %v", err)
	}
}
