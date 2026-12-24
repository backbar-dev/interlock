// Command dataformat writes deploy/data.json: how this release stores its
// data. The image's label run.backbar.data is the digest of that file's
// bytes. A server compares the label of a new image with that of the running
// one. When they are equal, an update may go ahead by itself and go back to
// the earlier release by itself. When they differ, it waits for a person.
//
// The file must therefore change whenever an earlier release could no longer
// work safely with the data. Everything in it but Meanings is worked out from
// what the release does: the database it makes, the statements that opening an
// old one runs, the rows and guard files it writes, the constants it stores,
// and its answers to fixed questions about what is stored. design-docs/what-the-gateway-holds.md says what that catches and
// what it cannot.
//
// Run it from the module root:
//
//	go run ./cmd/dataformat          rewrite the file and the Dockerfile's label
//	go run ./cmd/dataformat -check   fail if either is out of date
//
// With -tags demo it does the same for the demonstration build, whose
// database has tables of its own: deploy/data-demo.json.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/backbar-dev/interlock/internal/config"
	"github.com/backbar-dev/interlock/internal/restoreguard"
	"github.com/backbar-dev/interlock/internal/store"
)

// Meanings lists the changes in what stored data means that nothing else in
// the file shows, oldest first. Add one sentence here when a release reads or
// writes stored data in a way that an earlier release would misread, and
// neither the tables nor the values change shape: a zero that comes to mean
// something else, or a rule that only the new release keeps. Never remove or
// reword an entry.
var Meanings = []string{}

const dockerfile = "Dockerfile"

// Doc is deploy/data.json.
type Doc struct {
	Format   int      `json:"format"` // of this file
	App      string   `json:"app"`
	Build    string   `json:"build"`
	Meanings []string `json:"meanings"`
	Database Database `json:"database"`
	// Upgrade is every statement that can write which opening a database
	// runs, in order, on an old database without rows at each schema version
	// a start accepts. A statement that makes a table or an index is given by
	// name, since Database holds what it makes.
	Upgrade map[string][]string `json:"upgrade"`
	// Values are the fixed values a column may hold, and the log entries
	// that a query reads to decide something.
	Values map[string][]string `json:"values"`
	// Rows is one row of each table, as this release writes it from fixed
	// input.
	Rows map[string]map[string]any `json:"rows"`
	// Encodings are the hashes and seals that stored values are made with,
	// for fixed input.
	Encodings map[string]string `json:"encodings"`
	// Answers say how the server reads what is stored, for a few fixed
	// questions.
	Answers map[string]string `json:"answers"`
	Guard   Guard             `json:"guard"`
}

// Database is the schema of an empty database after a start.
type Database struct {
	Engine  string `json:"engine"`
	Version int    `json:"version"` // PRAGMA user_version
	// Pragmas are the database's other settings, and its connection's.
	Pragmas map[string]string `json:"pragmas"`
	// Objects maps "table groups" and the like to its definition, one
	// column or constraint to a line.
	Objects map[string][]string `json:"objects"`
}

// Guard is the restore guard's volume.
type Guard struct {
	// Files maps each file to a sample of its lines, and an empty file to
	// none.
	Files map[string][]string `json:"files"`
	// Removals maps each kind of ledger entry to a line of the ledger, with
	// its sealed part opened.
	Removals map[string]string `json:"removals"`
}

func main() {
	check := flag.Bool("check", false, "fail if the file or the Dockerfile's label is out of date")
	flag.Parse()
	// The guard reports the removal that samples makes it unable to record.
	slog.SetDefault(slog.New(slog.DiscardHandler))
	if err := run(*check); err != nil {
		fmt.Fprintln(os.Stderr, "dataformat:", err)
		os.Exit(1)
	}
}

func outPath() string {
	if config.Build == "demo" {
		return "deploy/data-demo.json"
	}
	return "deploy/data.json"
}

func run(check bool) error {
	want, err := Generate(".")
	if err != nil {
		return err
	}
	path := outPath()
	have, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	df, err := os.ReadFile(dockerfile)
	if err != nil {
		return err
	}
	labelled, err := setLabel(df, config.Build, Digest(want))
	if err != nil {
		return err
	}
	if check {
		if !bytes.Equal(have, want) {
			return fmt.Errorf("%s is out of date: run scripts/regen.sh and commit it", path)
		}
		if !bytes.Equal(df, labelled) {
			return fmt.Errorf("the run.backbar.data label in the Dockerfile is not the digest of %s: run scripts/regen.sh and commit it", path)
		}
		return nil
	}
	if err := os.WriteFile(path, want, 0o644); err != nil {
		return err
	}
	return os.WriteFile(dockerfile, labelled, 0o644)
}

// Digest is the label's value for a file's bytes.
func Digest(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// continued is a backslash that carries an instruction on to the next line.
var continued = regexp.MustCompile(`\\[ \t]*\r?\n`)

// setLabel gives the Dockerfile's stage for the build its label.
func setLabel(df []byte, build, digest string) ([]byte, error) {
	re := regexp.MustCompile(`(?m)^(FROM runtime AS runtime-` + regexp.QuoteMeta(build) + `\nLABEL run\.backbar\.data=)\S*$`)
	// A label added elsewhere could replace this one in the image, also with
	// its name split over two lines.
	for _, text := range [][]byte{df, continued.ReplaceAll(df, nil)} {
		named := 0
		for line := range bytes.Lines(text) {
			if !bytes.HasPrefix(bytes.TrimSpace(line), []byte("#")) {
				named += bytes.Count(line, []byte("run.backbar.data"))
			}
		}
		if named != 2 {
			return nil, fmt.Errorf("the Dockerfile sets run.backbar.data %d times, want once for each build", named)
		}
	}
	if n := len(re.FindAll(df, -1)); n != 1 {
		return nil, fmt.Errorf("the Dockerfile has %d stages runtime-%s with a run.backbar.data label, want 1", n, build)
	}
	return re.ReplaceAll(df, []byte("${1}"+digest)), nil
}

// Generate works the file out twice, so that a value which differs from run
// to run is found here and never reaches the label. root is the module root.
func Generate(root string) ([]byte, error) {
	// The generator's guard directory is not a volume.
	restoreguard.RequireMountPoint = false
	var out [2][]byte
	for i := range out {
		d, err := build(root)
		if err != nil {
			return nil, err
		}
		if out[i], err = encode(d); err != nil {
			return nil, err
		}
	}
	if !bytes.Equal(out[0], out[1]) {
		return nil, errors.New("two runs gave different files: a sample row holds a random value or a time that is not in Unix seconds")
	}
	return out[0], nil
}

func encode(d Doc) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(d); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// reopen is how startKeepsRows opens a database again: as a start does.
var reopen = store.OpenSQLite

func build(root string) (Doc, error) {
	d := Doc{Format: 1, App: "interlock", Build: config.Build, Meanings: Meanings}
	dir, err := os.MkdirTemp("", "dataformat")
	if err != nil {
		return d, err
	}
	defer os.RemoveAll(dir)
	if d.Database, err = emptyDatabase(dir); err != nil {
		return d, err
	}
	if d.Upgrade, err = upgrade(dir); err != nil {
		return d, err
	}
	if d.Values, err = values(root); err != nil {
		return d, err
	}
	if d.Encodings, err = encodings(); err != nil {
		return d, err
	}
	if d.Answers, err = answers(dir); err != nil {
		return d, err
	}
	if d.Rows, d.Guard, err = samples(dir, d.Database, root); err != nil {
		return d, err
	}
	if err := startKeepsRows(dir, reopen); err != nil {
		return d, err
	}
	return d, d.complete()
}

// complete refuses a file with a part missing, which would otherwise be a
// valid file that says less.
func (d Doc) complete() error {
	var missing []string
	need := func(part string, held bool) {
		if !held {
			missing = append(missing, part)
		}
	}
	need("database.pragmas", len(d.Database.Pragmas) > 0)
	need("database.objects", len(d.Database.Objects) > 0)
	for v := 0; v <= store.SchemaVersion; v++ {
		part := fmt.Sprintf("from version %d", v)
		need("upgrade."+part, len(d.Upgrade[part]) > 0)
	}
	need("values", len(d.Values) > 0)
	need("encodings", len(d.Encodings) > 0)
	need("answers", len(d.Answers) > 0)
	for object := range d.Database.Objects {
		if table, ok := strings.CutPrefix(object, "table "); ok {
			need("rows."+table, len(d.Rows[table]) > 0)
		}
	}
	need("guard.files", len(d.Guard.Files["generation"]) == 2 && len(d.Guard.Files["lines"]) == 1 && len(d.Guard.Files[ledgerLines]) > 0)
	need("guard.removals", len(d.Guard.Removals) > 0)
	if len(missing) > 0 {
		slices.Sort(missing)
		return fmt.Errorf("the file would hold nothing for %s", strings.Join(missing, ", "))
	}
	return nil
}
