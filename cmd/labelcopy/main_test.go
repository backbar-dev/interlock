package main

import (
	"strings"
	"testing"

	"github.com/backbar-dev/label/contract"
)

// The copy under internal/server/static/label matches the selected files and font rules.
// A failure here means go.mod moved to another Label release, or a file in
// the copy was edited by hand; go run ./cmd/labelcopy rewrites it.
func TestCopyMatchesLabel(t *testing.T) {
	want, err := build()
	if err != nil {
		t.Fatal(err)
	}
	bad, err := drift("../../"+outDir, want)
	if err != nil {
		t.Fatal(err)
	}
	if len(bad) > 0 {
		t.Fatalf("the copy of Label differs in %v; run: go run ./cmd/labelcopy", bad)
	}
}

// A reference to an absent font causes a font-src violation even on an
// admin page whose text never uses that typeface.
func TestFontRulesMatchCopiedFiles(t *testing.T) {
	copy, err := build()
	if err != nil {
		t.Fatal(err)
	}
	missing := make(map[string]bool)
	for path := range copy {
		if strings.HasSuffix(path, ".woff2") {
			missing[path] = true
		}
	}
	for _, face := range contract.FontFaces(string(copy["brands/fonts/fonts.css"])) {
		name := "brands/fonts/" + face.File
		if !missing[name] {
			t.Errorf("unexpected or repeated font %q", name)
		}
		delete(missing, name)
	}
	for path := range missing {
		t.Errorf("no font rule for %q", path)
	}
}
