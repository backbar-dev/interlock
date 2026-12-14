package server

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

// No admin page or region scrolls sideways at any width. A table stacks its
// rows on a narrow screen instead. This holds every template and every
// embedded stylesheet to that rule, as Label's own test holds its stylesheets:
// no overflow that scrolls along the line, and no table cell that refuses to
// wrap.
func TestNoSidewaysScroll(t *testing.T) {
	var names []string
	for _, root := range []string{"templates", "static/label"} {
		err := fs.WalkDir(sidewaysFS, root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() && (strings.HasSuffix(p, ".html") || strings.HasSuffix(p, ".css")) {
				names = append(names, p)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(names) < 40 {
		t.Fatalf("found only %d templates and stylesheets", len(names))
	}
	for _, name := range names {
		b, err := fs.ReadFile(sidewaysFS, name)
		if err != nil {
			t.Fatal(err)
		}
		for _, msg := range sidewaysFaults(name, string(b)) {
			t.Error(msg)
		}
	}
}

// sidewaysFS holds the templates and the vendored stylesheets.
var sidewaysFS = mergedFS{templatesFS, labelFS}

// mergedFS reads from the first file system that has the file.
type mergedFS []fs.ReadDirFS

func (m mergedFS) Open(name string) (fs.File, error) {
	for _, f := range m {
		if file, err := f.Open(name); err == nil {
			return file, nil
		}
	}
	return nil, fs.ErrNotExist
}

func (m mergedFS) ReadDir(name string) ([]fs.DirEntry, error) {
	for _, f := range m {
		if entries, err := f.ReadDir(name); err == nil {
			return entries, nil
		}
	}
	return nil, fs.ErrNotExist
}

var (
	sidewaysScrolls = regexp.MustCompile(`(?i)\boverflow(?:-x|-inline)?\s*:\s*([^;}"]*)`)
	sidewaysNowrap  = regexp.MustCompile(`(?i)white-space\s*:\s*(?:nowrap|pre)\b`)
	sidewaysCell    = regexp.MustCompile(`(?i)(?:^|[^\w-])(?:th|td)\b|\.num\b|bb-list-fact`)
	sidewaysComment = regexp.MustCompile(`(?s)/\*.*?\*/`)
)

// sidewaysFaults reports each declaration that scrolls along the line, and
// each rule that sets nowrap on a table cell. The first value of overflow and
// of overflow-x is the one along the line, so "hidden auto" passes and
// "auto hidden" does not. Inline styles are read the same way.
func sidewaysFaults(name, src string) []string {
	var faults []string
	src = sidewaysComment.ReplaceAllString(src, "")
	for _, m := range sidewaysScrolls.FindAllStringSubmatch(src, -1) {
		first := strings.ToLower(strings.Fields(m[1] + " x")[0])
		if first == "auto" || first == "scroll" {
			faults = append(faults, name+": "+strings.TrimSpace(m[0])+" scrolls sideways; stack the content instead")
		}
	}
	for _, rule := range regexp.MustCompile(`([^{}]+)\{([^{}]*)\}`).FindAllStringSubmatch(src, -1) {
		sel, decls := strings.TrimSpace(rule[1]), rule[2]
		if sidewaysNowrap.MatchString(decls) && sidewaysCell.MatchString(sel) {
			faults = append(faults, name+": "+sel+" stops a table cell wrapping")
		}
	}
	return faults
}

// The check itself is held to a planted fault for each rule.
func TestSidewaysFaultsAreFound(t *testing.T) {
	for _, bad := range []string{
		".tablewrap { overflow-x: auto; }",
		".tablewrap { overflow-x:scroll }",
		".tablewrap { overflow: scroll; }",
		".tablewrap { overflow:auto hidden; }",
		`<div style="overflow:auto">`,
		".list td { white-space: nowrap; }",
		"th[scope=row] { width: 9em; white-space: nowrap; }",
		".list .num { white-space: nowrap; }",
	} {
		if len(sidewaysFaults("x.css", bad)) == 0 {
			t.Errorf("%q was not found", bad)
		}
	}
	for _, good := range []string{
		".rail { overflow-y: auto; }",
		".rail { overflow: hidden auto; }",
		".cell { overflow: hidden; }",
		".cell { overflow-wrap: anywhere; }",
		".vh { white-space: nowrap; }",
		"/* overflow-x: auto */ .a { color: red; }",
	} {
		if f := sidewaysFaults("x.css", good); len(f) != 0 {
			t.Errorf("%q was reported: %v", good, f)
		}
	}
}
