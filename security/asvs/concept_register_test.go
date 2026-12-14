package asvs

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The concept register is design-docs/concepts: one sheet for each thing a
// sysadmin meets, in a fixed layout. Each sheet ends with an Evidence block
// that names, for every rule the sheet states, the code that enforces it and
// the tests that prove it, and, for every number the sheet states, the Go
// constant or setting default that it comes from. This file holds the sheets
// to the repository, with the same Repo checks that hold the ASVS register's
// evidence ("code PATH FUNC" and "test NAME").

// conceptsDir is the register's directory, from the repository's root.
const conceptsDir = "design-docs/concepts"

// conceptFiles are the twelve concepts, each a file of that name in
// conceptsDir. A thirteenth file, or a missing one, fails the check, so
// adding or dropping a concept is a decision made here.
var conceptFiles = []string{
	"trusted-organisation", "list", "individual-access", "invitation", "guests", "network",
	"break-glass-card", "team", "role-and-paths", "standing", "sysadmin", "sign-in",
}

// conceptStations are the stages of admission, in the order a person meets
// them.
var conceptStations = []string{"Badge", "Standing", "Door", "Team", "Role"}

// conceptSections are the headings every sheet has, in order. Today is
// optional, and the Evidence heading closes the sheet.
// conceptPronoun finds the words a sheet may not use in place of a name.
var conceptPronoun = regexp.MustCompile(`(?i)\b(it|its|itself|they|them|their|theirs)\b`)

var conceptSections = []string{
	"Definition", "Stations", "Allowed", "Never allowed", "Ends when", "The pages must show", "Easily mistaken",
}

// ruleSections are the sections whose bullets are rules. Each rule needs a
// line of evidence naming its code and its tests.
var ruleSections = []struct{ heading, key string }{
	{"Allowed", "can"}, {"Never allowed", "never"}, {"Ends when", "ends"},
}

var (
	evidenceLine = regexp.MustCompile(`^(can|never|ends|mistaken) ([0-9]+): (.+)$`)
	numberLine   = regexp.MustCompile(`^number ([0-9]+) (minute|hour|day|people): (\S+) (\S+)$`)
	snippetLine  = regexp.MustCompile(`^snippet (\S+): (.+)$`)
	proseNumber  = regexp.MustCompile(`\b[0-9]+\b(?:\s+(minutes?|hours?|days?|people)\b)?`)
)

var unitSeconds = map[string]float64{"minute": 60, "hour": 3600, "day": 86400}

var timeUnits = map[string]float64{
	"Nanosecond": 1e-9, "Microsecond": 1e-6, "Millisecond": 1e-3, "Second": 1, "Minute": 60, "Hour": 3600,
}

// conceptRepo is what a sheet's evidence asks of the repository: the Repo
// checks of the ASVS register, and the text of a file for the numbers.
type conceptRepo interface {
	Repo
	ReadFile(path string) (string, error)
}

// realConceptRepo reads the repository from its root.
type realConceptRepo struct{ *repo }

func (r realConceptRepo) ReadFile(path string) (string, error) {
	if filepath.IsAbs(path) || strings.Contains(path, "..") {
		return "", fmt.Errorf("path %q leaves the repository", path)
	}
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(path)))
	return string(b), err
}

// TestConceptRegisterHolds fails when a sheet of the concept register
// disagrees with the code: a section is missing, a named function or test no
// longer exists, a rule has no evidence, or a number differs from the
// constant it comes from.
func TestConceptRegisterHolds(t *testing.T) {
	r := realConceptRepo{newRepo(t)}
	entries, err := os.ReadDir(filepath.Join(root, conceptsDir))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	for _, p := range conceptFileProblems(names) {
		t.Error(p)
	}
	index, err := os.ReadFile(filepath.Join(root, conceptsDir, "_index.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, slug := range conceptFiles {
		if !strings.Contains(string(index), "("+slug+".md)") {
			t.Errorf("%s/_index.md does not link to %s.md", conceptsDir, slug)
		}
		data, err := os.ReadFile(filepath.Join(root, conceptsDir, slug+".md"))
		if err != nil {
			continue // conceptFileProblems has named it
		}
		for _, p := range conceptProblems(slug+".md", string(data), r) {
			t.Error(p)
		}
	}
}

// conceptFileProblems compares the files found in the register's directory
// with the twelve.
func conceptFileProblems(found []string) []string {
	var out []string
	if !slices.Contains(found, "_index.md") {
		out = append(out, conceptsDir+"/_index.md is missing")
	}
	want := map[string]bool{}
	for _, slug := range conceptFiles {
		want[slug+".md"] = true
		if !slices.Contains(found, slug+".md") {
			out = append(out, conceptsDir+"/"+slug+".md is missing: the register has twelve concepts")
		}
	}
	for _, f := range found {
		if f != "_index.md" && !want[f] {
			out = append(out, conceptsDir+"/"+f+" is not one of the twelve concepts; add it to conceptFiles in this test only by a decision to add a concept")
		}
	}
	return out
}

// conceptProblems lists everything wrong with one sheet.
func conceptProblems(name, text string, r conceptRepo) []string {
	var out []string
	bad := func(format string, args ...any) { out = append(out, name+": "+fmt.Sprintf(format, args...)) }

	front, rest, ok := strings.Cut(strings.TrimPrefix(text, "---\n"), "\n---\n")
	if !strings.HasPrefix(text, "---\n") || !ok {
		bad("the sheet has no front matter")
		return out
	}
	for _, key := range []string{"title", "summary", "status", "weight", "lastmod"} {
		if !strings.Contains("\n"+front, "\n"+key+": ") {
			bad("the front matter has no %s", key)
		}
	}

	// The picture is the first line of the body, in italics.
	var picture string
	for _, l := range strings.Split(rest, "\n") {
		if strings.TrimSpace(l) != "" {
			picture = l
			break
		}
	}
	if len(picture) < 3 || !strings.HasPrefix(picture, "*") || !strings.HasSuffix(picture, "*") || strings.HasPrefix(picture, "**") {
		bad("the sheet must open with its picture, one line in italics")
	}

	// Split the body into its sections, keeping fenced blocks whole.
	var headings []string
	sections := map[string][]string{}
	var prose strings.Builder
	cur, fenced := "", false
	for _, l := range strings.Split(rest, "\n") {
		if strings.HasPrefix(l, "```") {
			fenced = !fenced
		}
		if !fenced && strings.HasPrefix(l, "## ") {
			cur = strings.TrimPrefix(l, "## ")
			headings = append(headings, cur)
			continue
		}
		sections[cur] = append(sections[cur], l)
		if cur != "Evidence" {
			prose.WriteString(l + "\n")
		}
	}
	want := slices.Clone(conceptSections)
	if slices.Contains(headings, "Today") {
		want = append(want, "Today")
	}
	want = append(want, "Evidence")
	if !slices.Equal(headings, want) {
		bad("the sections are %q, and must be %q (Today only when there are gaps)", headings, want)
		return out
	}

	bulletsOf := func(heading string) []string {
		var b []string
		for _, l := range sections[heading] {
			if s, ok := strings.CutPrefix(l, "- "); ok {
				b = append(b, s)
			}
		}
		return b
	}
	// A sheet names its subject every time. A pronoun leaves the reader to
	// guess which of two things a rule is about, so the prose has none.
	for heading, lines := range sections {
		if heading == "Evidence" {
			continue
		}
		for _, l := range lines {
			if w := conceptPronoun.FindString(l); w != "" {
				bad("%s says %q, and must name the thing instead: %s", heading, w, strings.TrimSpace(l))
			}
		}
	}
	paragraph := strings.TrimSpace(strings.Join(sections["Definition"], " "))
	if paragraph == "" || !strings.HasSuffix(paragraph, ".") || regexp.MustCompile(`\. [A-Z]`).MatchString(paragraph) {
		bad("Definition must be one sentence")
	}
	stations := bulletsOf("Stations")
	if len(stations) == 0 {
		bad("Stations lists no station")
	}
	for _, s := range stations {
		if !slices.Contains(conceptStations, s) {
			bad("%q is not a station; the stations are %s", s, strings.Join(conceptStations, ", "))
		}
	}

	// The evidence block.
	var block []string
	in := false
	for _, l := range sections["Evidence"] {
		switch {
		case strings.HasPrefix(l, "```"):
			in = !in
		case in && strings.TrimSpace(l) != "":
			block = append(block, strings.TrimSpace(l))
		}
	}
	if len(block) == 0 {
		bad("the Evidence section has no block")
		return out
	}
	built := false
	switch block[0] {
	case "status built":
		built = true
	case "status not built":
	default:
		bad("the Evidence block must begin with status built or status not built")
	}
	evidence := map[string]map[int]string{"can": {}, "never": {}, "ends": {}, "mistaken": {}}
	type number struct {
		n    int
		unit string
	}
	declared := map[number]bool{}
	for _, l := range block[1:] {
		if m := evidenceLine.FindStringSubmatch(l); m != nil {
			n, _ := strconv.Atoi(m[2])
			if _, dup := evidence[m[1]][n]; dup {
				bad("evidence for %s %d is given twice", m[1], n)
			}
			evidence[m[1]][n] = m[3]
			continue
		}
		if m := numberLine.FindStringSubmatch(l); m != nil {
			n, _ := strconv.Atoi(m[1])
			declared[number{n, m[2]}] = true
			if msg := numberProblem(n, m[2], m[3], m[4], r); msg != "" {
				bad("%s", msg)
			}
			continue
		}
		if m := snippetLine.FindStringSubmatch(l); m != nil {
			src, err := r.ReadFile(m[1])
			if err != nil || !strings.Contains(src, m[2]) {
				bad("%s no longer contains %q, which the sheet relies on", m[1], m[2])
			}
			continue
		}
		bad("the Evidence line %q is not one the register reads", l)
	}

	// Rules and their evidence.
	for _, rs := range ruleSections {
		rules := bulletsOf(rs.heading)
		if built && len(rules) == 0 {
			bad("%s states no rule, and a built concept needs at least one", rs.heading)
		}
		if !built && len(rules) > 0 {
			bad("%s states rules, but the sheet is marked not built", rs.heading)
		}
		for i := range rules {
			ev, ok := evidence[rs.key][i+1]
			if !ok {
				bad("%s rule %d has no evidence line (%s %d)", rs.heading, i+1, rs.key, i+1)
				continue
			}
			out = append(out, evidenceProblems(name, fmt.Sprintf("%s rule %d", rs.heading, i+1), ev, r)...)
		}
		for n := range evidence[rs.key] {
			if n < 1 || n > len(rules) {
				bad("there is evidence for %s %d, and %s has %d rules", rs.key, n, rs.heading, len(rules))
			}
		}
	}
	for n, ev := range evidence["mistaken"] {
		if n != 1 {
			bad("only mistaken 1 exists")
			continue
		}
		out = append(out, evidenceProblems(name, "Easily mistaken", ev, r)...)
	}

	// Every number in the prose is one the Evidence block declares, with its
	// unit, and every declared number is stated in the prose.
	stated := map[number]bool{}
	for _, m := range proseNumber.FindAllStringSubmatch(prose.String(), -1) {
		fields := strings.Fields(m[0])
		n, _ := strconv.Atoi(fields[0])
		if len(fields) < 2 {
			bad("the number %d has no unit the register knows (minutes, hours, days or people)", n)
			continue
		}
		unit := strings.TrimSuffix(fields[1], "s")
		if fields[1] == "people" {
			unit = "people"
		}
		stated[number{n, unit}] = true
		if !declared[number{n, unit}] {
			bad("the sheet states %d %s, and the Evidence block names no constant for it", n, unit)
		}
	}
	for d := range declared {
		if !stated[d] {
			bad("the Evidence block declares %d %s, which the sheet does not state", d.n, d.unit)
		}
	}
	return out
}

// evidenceProblems checks one evidence line: "code PATH FUNC" and "test
// NAME" items, separated by semicolons, with at least one of each.
func evidenceProblems(name, what, line string, r Repo) []string {
	var out []string
	codes, tests := 0, 0
	for _, item := range strings.Split(line, ";") {
		f := strings.Fields(item)
		switch {
		case len(f) == 3 && f[0] == "code":
			codes++
			switch {
			case !r.FileExists(f[1]):
				out = append(out, fmt.Sprintf("%s: %s names the file %s, which does not exist", name, what, f[1]))
			case !r.FuncDeclared(f[1], f[2]):
				out = append(out, fmt.Sprintf("%s: %s names %s in %s, which declares no such function", name, what, f[2], f[1]))
			}
		case len(f) == 2 && f[0] == "test":
			tests++
			if !r.TestExists(f[1]) {
				out = append(out, fmt.Sprintf("%s: %s names the test %s, which no test file declares", name, what, f[1]))
			}
		default:
			out = append(out, fmt.Sprintf("%s: %s has the evidence item %q, which is not code PATH FUNC or test NAME", name, what, strings.TrimSpace(item)))
		}
	}
	if codes == 0 {
		out = append(out, fmt.Sprintf("%s: %s names no code that enforces it", name, what))
	}
	if tests == 0 {
		out = append(out, fmt.Sprintf("%s: %s names no test that proves it", name, what))
	}
	return out
}

// numberProblem checks that the sheet's number is the value the constant, or
// the default of the setting, has in path. A time value in the code is
// compared in seconds. A plain count in the code is taken to count the sheet's
// own unit, as DefaultAccessReviewUnused counts days.
func numberProblem(n int, unit, path, name string, r conceptRepo) string {
	src, err := r.ReadFile(path)
	if err != nil {
		return fmt.Sprintf("the number %d %s names %s, which cannot be read", n, unit, path)
	}
	v, timed, err := valueIn(src, name, 0)
	if err != nil {
		return fmt.Sprintf("the number %d %s names %s in %s, which cannot be read as a number: %v", n, unit, name, path, err)
	}
	want := float64(n)
	switch {
	case unit == "people" && timed:
		return fmt.Sprintf("the number %d people names %s in %s, which is a duration", n, name, path)
	case timed:
		want = float64(n) * unitSeconds[unit]
	}
	if v != want {
		got := v
		suffix := ""
		if timed {
			got, suffix = v/unitSeconds[unit], " (counted in "+unit+"s)"
		}
		return fmt.Sprintf("the sheet says %d %s, and %s in %s is %g%s", n, unit, name, path, got, suffix)
	}
	return ""
}

// valueIn finds the value that name has in src, which is Go source: a
// constant or variable of that name, an assignment to it, or the default
// given to a setting of that name in a call such as getdur("NAME", default).
// It reads the value as a number, or as seconds when it is built from
// time.Hour and the like.
func valueIn(src, name string, depth int) (v float64, timed bool, err error) {
	if depth > 4 {
		return 0, false, fmt.Errorf("the value of %s refers to too many others", name)
	}
	f, err := parser.ParseFile(token.NewFileSet(), "", src, 0)
	if err != nil {
		return 0, false, err
	}
	var expr ast.Expr
	ast.Inspect(f, func(n ast.Node) bool {
		if expr != nil {
			return false
		}
		switch n := n.(type) {
		case *ast.ValueSpec:
			for i, id := range n.Names {
				if id.Name == name && i < len(n.Values) {
					expr = n.Values[i]
				}
			}
		case *ast.AssignStmt:
			for i, l := range n.Lhs {
				if id, ok := l.(*ast.Ident); ok && id.Name == name && i < len(n.Rhs) {
					expr = n.Rhs[i]
				}
			}
		case *ast.CallExpr:
			if len(n.Args) >= 2 {
				if lit, ok := n.Args[0].(*ast.BasicLit); ok && lit.Kind == token.STRING && lit.Value == strconv.Quote(name) {
					expr = n.Args[1]
				}
			}
		}
		return expr == nil
	})
	if expr == nil {
		return 0, false, fmt.Errorf("no constant, variable or setting default named %s", name)
	}
	var eval func(e ast.Expr) (float64, bool, error)
	eval = func(e ast.Expr) (float64, bool, error) {
		switch e := e.(type) {
		case *ast.BasicLit:
			x, err := strconv.ParseFloat(strings.ReplaceAll(e.Value, "_", ""), 64)
			return x, false, err
		case *ast.ParenExpr:
			return eval(e.X)
		case *ast.Ident:
			return valueIn(src, e.Name, depth+1)
		case *ast.SelectorExpr:
			if x, ok := e.X.(*ast.Ident); ok && x.Name == "time" {
				if s, ok := timeUnits[e.Sel.Name]; ok {
					return s, true, nil
				}
			}
		case *ast.CallExpr:
			if sel, ok := e.Fun.(*ast.SelectorExpr); ok && len(e.Args) == 1 && sel.Sel.Name == "Duration" {
				return eval(e.Args[0])
			}
		case *ast.BinaryExpr:
			l, lt, err := eval(e.X)
			if err != nil {
				return 0, false, err
			}
			r, rt, err := eval(e.Y)
			if err != nil {
				return 0, false, err
			}
			switch e.Op {
			case token.MUL:
				return l * r, lt || rt, nil
			case token.QUO:
				return l / r, lt || rt, nil
			case token.ADD:
				return l + r, lt || rt, nil
			case token.SUB:
				return l - r, lt || rt, nil
			}
		}
		return 0, false, fmt.Errorf("the register cannot read the expression for %s", name)
	}
	return eval(expr)
}

// The check refuses what it should: each way a sheet can fall behind the
// code gives its own message.
func TestConceptCheckRefuses(t *testing.T) {
	r := fakeConceptRepo{
		fakeRepo: fakeRepo{
			tests: map[string]bool{"TestHeld": true, "TestEnds": true},
			files: map[string]bool{"internal/x/x.go": true, "internal/x/limits.go": true},
			funcs: map[string]bool{"internal/x/x.go Held": true, "internal/x/x.go End": true},
		},
		src: map[string]string{
			"internal/x/limits.go": "package x\n\nimport \"time\"\n\nconst linkLife = 14 * 24 * time.Hour\n\nconst DefaultNotice = 14\n\nfunc load() { _ = getdur(\"SESSION_TTL\", time.Hour) }\n",
		},
	}
	good := `---
title: Example
summary: An example.
status: live
weight: 1
lastmod: 2026-12-14
---

*A picture.*

## Definition

An example is a thing.

## Stations

- Badge

## Allowed

- The example can be held.

## Never allowed

- The example never lasts longer than 14 days.

## Ends when

- A sysadmin ends the example.

## The pages must show

- The time left.

## Easily mistaken

Ending an example does not stop the example starting again.

## Evidence

` + "```text\n" + `status built
can 1: code internal/x/x.go Held; test TestHeld
never 1: code internal/x/x.go Held; test TestHeld
ends 1: code internal/x/x.go End; test TestEnds
number 14 day: internal/x/limits.go linkLife
` + "```\n"
	if got := conceptProblems("x.md", good, r); len(got) != 0 {
		t.Fatalf("the good sheet is refused: %v", got)
	}
	cases := []struct {
		name, old, new, want string
	}{
		{"a function is gone", "code internal/x/x.go End;", "code internal/x/x.go Gone;", "declares no such function"},
		{"a test is gone", "test TestEnds", "test TestGone", "names the test TestGone, which no test file declares"},
		{"a file is gone", "code internal/x/x.go End;", "code internal/x/gone.go End;", "which does not exist"},
		{"a number in the prose differs from the block", "14 days", "30 days", "the sheet states 30 day, and the Evidence block names no constant for it"},
		{"a number differs in the block only", "number 14 day", "number 7 day", "the sheet says 7 day, and linkLife in internal/x/limits.go is 14"},
		{"a number has no constant", "number 14 day: internal/x/limits.go linkLife\n", "", "names no constant for it"},
		{"a number is not stated", "- The time left.", "- The time left, which is 7 days.", "names no constant for it"},
		{"a constant is gone", "linkLife", "gone", "no constant, variable or setting default named gone"},
		{"a section is missing", "## The pages must show\n\n- The time left.\n\n", "", "the sections are"},
		{"the sections are out of order", "## Never allowed", "## Allowed", "the sections are"},
		{"a rule has no evidence", "ends 1: code internal/x/x.go End; test TestEnds\n", "", "has no evidence line (ends 1)"},
		{"evidence for a rule that is not there", "status built\n", "status built\nends 2: code internal/x/x.go End; test TestEnds\n", "there is evidence for ends 2"},
		{"a rule has no test", "can 1: code internal/x/x.go Held; test TestHeld", "can 1: code internal/x/x.go Held", "names no test that proves it"},
		{"a rule has no code", "can 1: code internal/x/x.go Held; test TestHeld", "can 1: test TestHeld", "names no code that enforces it"},
		{"a station is unknown", "- Badge", "- Lobby", "is not a station"},
		{"the picture is gone", "*A picture.*", "A picture.", "must open with its picture"},
		{"the status is missing", "status built\n", "", "must begin with status built"},
		{"a not built sheet states rules", "status built", "status not built", "states rules, but the sheet is marked not built"},
		{"Definition runs to two sentences", "An example is a thing.", "An example is a thing. An example is also another.", "must be one sentence"},
		{"a rule uses a pronoun", "- The time left.", "- The time left on it.", `says "it", and must name the thing`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if !strings.Contains(good, c.old) {
				t.Fatalf("the test sheet has no %q to change", c.old)
			}
			got := strings.Join(conceptProblems("x.md", strings.Replace(good, c.old, c.new, 1), r), "\n")
			if !strings.Contains(got, c.want) {
				t.Errorf("problems do not mention %q:\n%s", c.want, got)
			}
		})
	}

	t.Run("a setting default is read", func(t *testing.T) {
		if got := numberProblem(1, "hour", "internal/x/limits.go", "SESSION_TTL", r); got != "" {
			t.Errorf("SESSION_TTL: %s", got)
		}
		if got := numberProblem(2, "hour", "internal/x/limits.go", "SESSION_TTL", r); !strings.Contains(got, "is 1 (counted in hours)") {
			t.Errorf("a wrong setting default is not named: %q", got)
		}
		if got := numberProblem(14, "day", "internal/x/limits.go", "DefaultNotice", r); got != "" {
			t.Errorf("a plain count: %s", got)
		}
	})

	t.Run("the files of the register", func(t *testing.T) {
		all := []string{"_index.md"}
		for _, s := range conceptFiles {
			all = append(all, s+".md")
		}
		if got := conceptFileProblems(all); len(got) != 0 {
			t.Errorf("the twelve are refused: %v", got)
		}
		missing := strings.Join(conceptFileProblems(slices.Delete(slices.Clone(all), 3, 4)), "\n")
		if !strings.Contains(missing, "is missing: the register has twelve concepts") {
			t.Errorf("a missing concept is not named: %q", missing)
		}
		extra := strings.Join(conceptFileProblems(append(slices.Clone(all), "thirteenth.md")), "\n")
		if !strings.Contains(extra, "thirteenth.md is not one of the twelve") {
			t.Errorf("an extra concept is not named: %q", extra)
		}
		if got := strings.Join(conceptFileProblems(all[1:]), "\n"); !strings.Contains(got, "_index.md is missing") {
			t.Errorf("a missing index is not named: %q", got)
		}
	})
}

// fakeConceptRepo is fakeRepo with files of source to read.
type fakeConceptRepo struct {
	fakeRepo
	src map[string]string
}

func (f fakeConceptRepo) ReadFile(path string) (string, error) {
	if s, ok := f.src[path]; ok {
		return s, nil
	}
	return "", os.ErrNotExist
}
