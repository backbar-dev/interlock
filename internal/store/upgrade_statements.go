package store

import (
	"database/sql"
	"fmt"
	"os"
)

// schemaTx is the transaction openSchema works in. The start-up steps take
// it, and not a *sql.Tx, so that UpgradeStatements sees every statement.
type schemaTx interface {
	Exec(query string, args ...any) (sql.Result, error)
	Query(query string, args ...any) (*sql.Rows, error)
	QueryRow(query string, args ...any) *sql.Row
}

// recordingTx passes on each statement that is run, and keeps its text.
type recordingTx struct {
	*sql.Tx
	record func(string)
}

func (r recordingTx) Exec(query string, args ...any) (sql.Result, error) {
	r.record(query)
	return r.Tx.Exec(query, args...)
}

// UpgradeStatements makes, at path, which must not exist, a database as the
// oldest release this one accepts could have left it, and opens it. It
// returns the statements that the open ran, in order. The database has every
// table a start drops and lacks every column a start adds, so that each step
// of openSchema has something to do. A new step that acts on something else
// needs that made here too.
//
// Only cmd/dataformat calls it, for deploy/data.json.
func UpgradeStatements(path string) ([]string, error) {
	if _, err := os.Stat(path); err == nil {
		return nil, fmt.Errorf("%s exists", path)
	}
	db, err := openDB(path)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	old := []string{baselineSchema, laterSchema}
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
	var ran []string
	s := &SQLite{db: db, record: func(q string) { ran = append(ran, q) }}
	if err := s.openSchema(); err != nil {
		return nil, err
	}
	return ran, nil
}
