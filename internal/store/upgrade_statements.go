package store

import (
	"database/sql"
	"fmt"
	"os"
	"regexp"
)

// schemaTx is the transaction openSchema works in. The start-up steps take
// it, and not a *sql.Tx, so that UpgradeStatements sees every statement.
type schemaTx interface {
	Exec(query string, args ...any) (sql.Result, error)
	Query(query string, args ...any) (*sql.Rows, error)
	QueryRow(query string, args ...any) *sql.Row
}

// Statement is one that openSchema ran, with its arguments.
type Statement struct {
	SQL  string
	Args []any
}

// recordingTx passes on each statement that is run, and keeps those that
// can write. INSERT ... RETURNING writes through Query and QueryRow, so only
// a plain SELECT is left out.
type recordingTx struct {
	*sql.Tx
	record func(Statement)
}

var onlyReads = regexp.MustCompile(`(?i)^\s*SELECT\b`)

func (r recordingTx) keep(query string, args []any) {
	if !onlyReads.MatchString(query) {
		r.record(Statement{query, args})
	}
}

func (r recordingTx) Exec(query string, args ...any) (sql.Result, error) {
	r.keep(query, args)
	return r.Tx.Exec(query, args...)
}

func (r recordingTx) Query(query string, args ...any) (*sql.Rows, error) {
	r.keep(query, args)
	return r.Tx.Query(query, args...)
}

func (r recordingTx) QueryRow(query string, args ...any) *sql.Row {
	r.keep(query, args)
	return r.Tx.QueryRow(query, args...)
}

// UpgradeStatements makes, at path, which must not exist, a database as an
// earlier release could have left it at schema version from, 0 or 1, and
// opens it. It returns the statements of openSchema that can write, in
// order. The database has every table a start drops and lacks every column a
// start adds, so that each step has something to do, but it holds no rows. A
// new step that acts on something else needs that made here too.
//
// Only cmd/dataformat calls it, for deploy/data.json.
func UpgradeStatements(path string, from int) ([]Statement, error) {
	if _, err := os.Stat(path); err == nil {
		return nil, fmt.Errorf("%s exists", path)
	}
	db, err := openDB(path)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	old := []string{baselineSchema, laterSchema, fmt.Sprintf("PRAGMA user_version = %d", from)}
	if demoBuild {
		old = append(old, demoMarkerSchema)
	}
	for _, t := range removedTeamTables {
		old = append(old, "CREATE TABLE "+t+" (app TEXT)")
	}
	for _, c := range removedTeamColumns {
		old = append(old, "ALTER TABLE sessions ADD COLUMN "+c+" TEXT")
	}
	for _, q := range old {
		if _, err := db.Exec(q); err != nil {
			return nil, fmt.Errorf("%s: %w", q, err)
		}
	}
	for _, c := range laterColumns {
		// A table made after the baseline has the column from its CREATE.
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`, c.table, c.column).Scan(&n); err != nil {
			return nil, err
		}
		if n == 0 {
			continue
		}
		if _, err := db.Exec("ALTER TABLE " + c.table + " DROP COLUMN " + c.column); err != nil {
			return nil, err
		}
	}
	var ran []Statement
	s := &SQLite{db: db, record: func(q Statement) { ran = append(ran, q) }}
	if err := s.openSchema(); err != nil {
		return nil, err
	}
	return ran, nil
}

// Pragmas are the settings of the database and of the store's connection to
// it that decide what a write does or whether a release may open the file.
// Only cmd/dataformat calls it.
func (s *SQLite) Pragmas() (map[string]string, error) {
	out := map[string]string{}
	for _, name := range []string{"application_id", "encoding", "foreign_keys", "journal_mode", "recursive_triggers"} {
		var v string
		if err := s.db.QueryRow("PRAGMA " + name).Scan(&v); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		out[name] = v
	}
	return out, nil
}
