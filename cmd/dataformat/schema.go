package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/backbar-dev/interlock/internal/store"
)

// emptyDatabase is the schema that a start makes of no database at all.
func emptyDatabase(dir string) (Database, error) {
	path := filepath.Join(dir, "empty.db")
	st, err := store.OpenSQLite(path)
	if err != nil {
		return Database{}, err
	}
	pragmas, err := st.Pragmas()
	if err := errors.Join(err, st.Close()); err != nil {
		return Database{}, err
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return Database{}, err
	}
	defer db.Close()
	d, err := describe(db)
	d.Pragmas = pragmas
	return d, err
}

// describe reads the whole schema: every table, index, trigger and view.
func describe(db *sql.DB) (Database, error) {
	d := Database{Engine: "sqlite", Objects: map[string][]string{}}
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&d.Version); err != nil {
		return d, err
	}
	// SQLite's own objects have no SQL, or a name beginning sqlite_.
	rows, err := db.Query(`SELECT type, name, sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite\_%' ESCAPE '\'`)
	if err != nil {
		return d, err
	}
	defer rows.Close()
	for rows.Next() {
		var kind, name, text string
		if err := rows.Scan(&kind, &name, &text); err != nil {
			return d, err
		}
		d.Objects[kind+" "+name] = definition(text)
	}
	return d, rows.Err()
}

// upgrade is what a start runs on an old database, as Doc.Upgrade has it.
func upgrade(dir string) (map[string][]string, error) {
	out := map[string][]string{}
	for v := 0; v <= store.SchemaVersion; v++ {
		ran, err := store.UpgradeStatements(filepath.Join(dir, fmt.Sprintf("old-%d.db", v)), v)
		if err != nil {
			return nil, err
		}
		var list []string
		for _, s := range ran {
			for _, q := range split(oneLine(s.SQL), ';') {
				if m := makes.FindString(q); m != "" {
					q = m
				}
				list = append(list, q)
			}
			if len(s.Args) == 0 {
				continue
			}
			args := make([]any, len(s.Args))
			for i, a := range s.Args {
				args[i] = cell(a)
			}
			b, err := json.Marshal(args)
			if err != nil {
				return nil, err
			}
			list = append(list, "with "+string(b))
		}
		out[fmt.Sprintf("from version %d", v)] = list
	}
	return out, nil
}

var makes = regexp.MustCompile(`(?i)^CREATE (TABLE|(UNIQUE )?INDEX) IF NOT EXISTS \w+`)

// definition is a CREATE statement as lines: what comes before the outer
// parentheses, each item in them, and what follows. Statements with no
// parentheses, and triggers and views, are one line.
func definition(text string) []string {
	text = oneLine(text)
	open, end := strings.Index(text, "("), strings.LastIndex(text, ")")
	if open < 0 || end < open || !strings.HasPrefix(strings.ToUpper(text), "CREATE TABLE") {
		return []string{text}
	}
	out := split(text[open+1:end], ',')
	if rest := strings.TrimSpace(text[end+1:]); rest != "" {
		out = append(out, rest)
	}
	return out
}

// scan calls f for each byte of the SQL text that is not in a comment.
// quoted is set within a string or a quoted name, and depth counts the open
// parentheses.
func scan(text string, f func(c byte, quoted bool, depth int)) {
	depth := 0
	var quote byte
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case quote != 0:
			f(c, true, depth)
			if c == quote {
				quote = 0
			}
			continue
		case c == '\'' || c == '"' || c == '`':
			quote = c
			f(c, true, depth)
			continue
		case strings.HasPrefix(text[i:], "--"):
			for i < len(text) && text[i] != '\n' {
				i++
			}
			f(' ', false, depth)
			continue
		case strings.HasPrefix(text[i:], "/*"):
			if n := strings.Index(text[i+2:], "*/"); n >= 0 {
				i += n + 3
			} else {
				i = len(text)
			}
			f(' ', false, depth)
			continue
		case c == '(':
			depth++
		case c == ')':
			depth--
		}
		f(c, false, depth)
	}
}

// oneLine drops the comments and folds each run of white space to a space,
// so that laying a statement out again changes nothing.
func oneLine(text string) string {
	var b strings.Builder
	space := false
	scan(text, func(c byte, quoted bool, _ int) {
		if !quoted && strings.IndexByte(" \t\r\n", c) >= 0 {
			space = true
			return
		}
		if space && b.Len() > 0 {
			b.WriteByte(' ')
		}
		space = false
		b.WriteByte(c)
	})
	return b.String()
}

// split cuts text at each sep outside quotes and parentheses, and drops the
// empty parts.
func split(text string, sep byte) []string {
	var out []string
	var b strings.Builder
	flush := func() {
		if s := strings.TrimSpace(b.String()); s != "" {
			out = append(out, s)
		}
		b.Reset()
	}
	scan(text, func(c byte, quoted bool, depth int) {
		if c == sep && !quoted && depth == 0 {
			flush()
			return
		}
		b.WriteByte(c)
	})
	flush()
	return out
}
