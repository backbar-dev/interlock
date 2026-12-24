package main

import (
	"crypto/aes"
	"crypto/cipher"
	"database/sql"
	"encoding/base64"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/backbar-dev/interlock/internal/restoreguard"
	"github.com/backbar-dev/interlock/internal/store"
)

// Both the file and the label in the Dockerfile are current.
func TestFileAndLabelAreCurrent(t *testing.T) {
	t.Chdir("../..")
	if err := run(true); err != nil {
		t.Error(err)
	}
}

func openCopy(t *testing.T) (*sql.DB, string) {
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
	return db, path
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
			db, _ := openCopy(t)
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
	for name, value := range map[string]string{"store.CardColourRed": "red", "store.CardLimit": "7", "session.Rank": madeUp, "passkey.Other": "x"} {
		if _, err := with(name, value); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("an unassigned constant, %s: %v", name, err)
		}
	}
	if _, err := with("store.GroupKindRota", madeUp); err == nil {
		t.Error("a stored constant made from another was accepted")
	}
	delete(all, "store.staffKeyPrefix")
	if _, err := with("", ""); err == nil || !strings.Contains(err.Error(), "staffKeyPrefix") {
		t.Errorf("a constant that has gone: %v", err)
	}
}

// The value of a constant is read when it is plain or a conversion, and
// every other constant is still named.
func TestConstants(t *testing.T) {
	root := t.TempDir()
	src := `package p
type kind string
const (
	Plain = "a"
	Converted = kind("b")
	Number = -7
	First kind = "c"
	Counted = iota
	Next
	Made = Plain + "x"
	Long = 5 * 60
)
`
	if err := os.WriteFile(filepath.Join(root, "p.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := constants(root, "")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"p.Plain": "a", "p.Converted": "b", "p.Number": "-7", "p.First": "c",
		"p.Counted": madeUp, "p.Next": madeUp, "p.Made": madeUp, "p.Long": madeUp}
	if !maps.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
}

// Each part of the file says what it should. The
// other tests compare the file with the generator, so a fault in the
// generator itself shows only here.
func TestTheFileIsWhole(t *testing.T) {
	restoreguard.RequireMountPoint = false
	t.Cleanup(func() { restoreguard.RequireMountPoint = true })
	d, err := build("../..")
	if err != nil {
		t.Fatal(err)
	}
	for v, list := range d.Upgrade {
		text := strings.Join(list, "\n")
		for _, want := range []string{"DROP TABLE teams", "ALTER TABLE sessions DROP COLUMN team", "ALTER TABLE passkeys ADD COLUMN alg INTEGER NOT NULL DEFAULT -7", "DELETE FROM ended_sessions", `with ["Standard",`} {
			if !strings.Contains(text, want) {
				t.Errorf("upgrade %s lacks %q", v, want)
			}
		}
		if has := strings.Contains(text, "PRAGMA user_version = 1"); has != (v == "from version 0") {
			t.Errorf("upgrade %s sets the version: %v", v, has)
		}
	}
	if len(d.Upgrade) != store.SchemaVersion+1 {
		t.Errorf("upgrades from %d versions", len(d.Upgrade))
	}
	for name, want := range map[string]string{
		"session token hash":                   "af2bdbe1aa9b6ec1e2ade1d694f41fc71a831d0268e9891562113d8a62add1bf",
		"card, invitation and setup code hash": "af2bdbe1aa9b6ec1e2ade1d694f41fc71a831d0268e9891562113d8a62add1bf",
		"sealed value, opened by this release": sealedSample,
		"key of a suspended address":           "ana@example.com",
	} {
		if d.Encodings[name] != want {
			t.Errorf("encodings %q = %q", name, d.Encodings[name])
		}
	}
	for table, columns := range map[string]map[string]string{
		"key_check":    {"sealed": "sealed(vps-auth key check v1)"},
		"totp_secrets": {"secret": "sealed(ana's authenticator secret)"},
		"codes":        {"code_hash": "840da6c96dc8c2348e71909846fb8de1ed898e9506721f6a16c23b043f1e8820"},
	} {
		for c, want := range columns {
			if d.Rows[table][c] != want {
				t.Errorf("%s.%s = %v, want %s", table, c, d.Rows[table][c], want)
			}
		}
	}
	for kind, want := range map[string]string{
		"authenticator": `"k":"authenticator","a":["ana@example.com","p:3ff8622e8d65b12d5f31295301b0036c"]`,
		"suspend":       `"k":"suspend","a":["cy@example.com"]`,
		"checkpoint":    `"k":"checkpoint"}`,
		"unrecorded":    `"k":"unrecorded","a":["4102444800","16"]`,
		"accepted":      `"k":"accepted","a":["line:8d6fe2be857d79d0d33a2a45722deb32:1","lines:<lineage>:1-1","unrecorded:4102444800:16"]`,
	} {
		if !strings.Contains(d.Guard.Removals[kind], want) || !strings.Contains(d.Guard.Removals[kind], `"s":"sealed({`) {
			t.Errorf("the ledger's %s line is %s", kind, d.Guard.Removals[kind])
		}
	}
	if got, want := d.Guard.Files["generation"], []string{"v1 <lineage> 16", "v1 <lineage> 17 incomplete 4102444800 16"}; !slices.Equal(got, want) {
		t.Errorf("the generation file is %q, want %q", got, want)
	}
	if got, want := d.Guard.Files["lines"], []string{"v1 <lineage> 17"}; !slices.Equal(got, want) {
		t.Errorf("the highest line number's file is %q, want %q", got, want)
	}
	// The questions about a restore are among the answers.
	for question, want := range map[string]string{
		"the check after a restore passes with access given again after its removal":                                   "yes",
		"the check after a restore passes with access held from before its removal":                                    "no",
		"the check after a restore passes with the first line of the record missing":                                   "no",
		"the check after a restore passes with the first line of the record missing and accepted":                      "yes",
		"the check after a restore passes with the first line of the record missing and accepted for another database": "no",
	} {
		if d.Answers[question] != want {
			t.Errorf("%s: %q, want %s", question, d.Answers[question], want)
		}
	}
	if d.Database.Pragmas["foreign_keys"] != "1" || d.Answers["a role with an end date of zero is in force"] != "yes" {
		t.Errorf("pragmas %v, answers %v", d.Database.Pragmas, d.Answers)
	}
	if err := d.complete(); err != nil {
		t.Error(err)
	}
	// With any part left out, the file is refused.
	for part, cut := range map[string]func(*Doc){
		"upgrade.from version 0": func(d *Doc) { d.Upgrade = map[string][]string{"from version 1": d.Upgrade["from version 1"]} },
		"upgrade.from version 1": func(d *Doc) { d.Upgrade = map[string][]string{"from version 0": d.Upgrade["from version 0"]} },
		"encodings":              func(d *Doc) { d.Encodings = nil },
		"answers":                func(d *Doc) { d.Answers = nil },
		"values":                 func(d *Doc) { d.Values = nil },
		"guard.removals":         func(d *Doc) { d.Guard.Removals = nil },
		"guard.files":            func(d *Doc) { d.Guard.Files = nil },
		"database.pragmas":       func(d *Doc) { d.Database.Pragmas = nil },
		"rows.groups": func(d *Doc) {
			d.Rows = maps.Clone(d.Rows)
			delete(d.Rows, "groups")
		},
	} {
		short := d
		cut(&short)
		if err := short.complete(); err == nil || !strings.Contains(err.Error(), part) {
			t.Errorf("without %s: %v", part, err)
		}
	}
}

// A kind of ledger entry without a sample is refused by name.
func TestEveryLedgerKindNeedsASample(t *testing.T) {
	kinds := map[string]string{"restoreguard.KindRole": "role", "restoreguard.KindLater": "later", "restoreguard.MsgX": "x"}
	if err := everyKind(kinds, map[string]string{"role": "line"}); err == nil || !strings.Contains(err.Error(), "later") {
		t.Errorf("a kind without a sample: %v", err)
	}
	if err := everyKind(kinds, map[string]string{"role": "line", "later": "line"}); err != nil {
		t.Error(err)
	}
}

// A file in the guard's volume that no sample covers is refused.
func TestAnUnknownGuardFileIsRefused(t *testing.T) {
	vol := t.TempDir()
	for _, name := range []string{"generation", "later"} {
		if err := os.WriteFile(filepath.Join(vol, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := volumeFiles(vol); (err != nil) != (name == "later") {
			t.Errorf("with %s: %v", name, err)
		}
	}
}

// A value sealed with additional data, which this release might open, is
// refused, since an earlier release could not open it.
func TestOnlyAPlainSealIsOpened(t *testing.T) {
	block, err := aes.NewCipher(sampleKey)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 12)
	seal := func(extra []byte) string {
		return "v1:" + base64.RawURLEncoding.EncodeToString(gcm.Seal(nonce, nonce, []byte("sample"), extra))
	}
	if got, err := opened("a " + seal(nil)); err != nil || got != "a sealed(sample)" {
		t.Errorf("a plain seal: %q, %v", got, err)
	}
	if _, err := opened(seal([]byte("v1"))); err == nil {
		t.Error("a seal with additional data was accepted")
	}
}

// The Dockerfile sets the label once for each build and nowhere else.
func TestTheLabelIsSetTwice(t *testing.T) {
	const good = "# run.backbar.data\nFROM runtime AS runtime-standard\nLABEL run.backbar.data=none\nFROM runtime AS runtime-demo\nLABEL run.backbar.data=none\n"
	if out, err := setLabel([]byte(good), "demo", "sha256:aa"); err != nil || !strings.HasSuffix(string(out), "runtime-demo\nLABEL run.backbar.data=sha256:aa\n") {
		t.Errorf("%q, %v", out, err)
	}
	for _, extra := range []string{"LABEL run.backbar.data=sha256:bb\n", "LABEL a=b \"run.backbar.data\"=c\n", "LABEL run.backbar.\\\ndata=c\n", "# a comment \\\nLABEL run.backbar.data=c\n"} {
		if _, err := setLabel([]byte(good+extra), "demo", "sha256:aa"); err == nil {
			t.Errorf("a Dockerfile that ends with %q was accepted", extra)
		}
	}
}

// A step of a start that alters a row is refused by the table's name, and so
// is one that removes a table's rows. Generate makes the same check of the
// start as it is, so -check and the image's build refuse such a step too.
func TestAStartThatChangesARowIsRefused(t *testing.T) {
	requireMountPoint := restoreguard.RequireMountPoint
	restoreguard.RequireMountPoint = false
	t.Cleanup(func() { restoreguard.RequireMountPoint = requireMountPoint })
	for step, want := range map[string]string{
		"":                                      "",
		`UPDATE groups SET label = 'Later'`:     "groups",
		`DELETE FROM suspensions`:               "suspensions",
		`UPDATE passkeys SET label = 'x' || id`: "passkeys",
	} {
		err := startKeepsRows(t.TempDir(), func(path string) (*store.SQLite, error) {
			db, err := sql.Open("sqlite", path)
			if err != nil {
				return nil, err
			}
			defer db.Close()
			if _, err := db.Exec(step); err != nil {
				return nil, err
			}
			return store.OpenSQLite(path)
		})
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%q: %v", step, err)
		}
	}
}

// Generate itself makes the check above.
func TestGenerateChecksThatAStartKeepsTheRows(t *testing.T) {
	requireMountPoint := restoreguard.RequireMountPoint
	t.Cleanup(func() { reopen, restoreguard.RequireMountPoint = store.OpenSQLite, requireMountPoint })
	reopen = func(string) (*store.SQLite, error) { return nil, errors.New("opened again") }
	if _, err := Generate("../.."); err == nil || !strings.Contains(err.Error(), "opened again") {
		t.Errorf("a start that fails on the samples: %v", err)
	}
}

// A table without a sample row is refused by name.
func TestATableNeedsASampleRow(t *testing.T) {
	db, path := openCopy(t)
	if _, err := db.Exec(`CREATE TABLE later (a TEXT)`); err != nil {
		t.Fatal(err)
	}
	d := Database{Objects: map[string][]string{"table later": {"a TEXT"}, "index i": {"x"}}}
	if _, err := lastRows(path, d, "x"); err == nil || !strings.Contains(err.Error(), "later") {
		t.Errorf("an empty table: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO later VALUES ('v')`); err != nil {
		t.Fatal(err)
	}
	if rows, err := lastRows(path, d, "x"); err != nil || rows["later"]["a"] != "v" {
		t.Errorf("%v, %v", rows, err)
	}
}
