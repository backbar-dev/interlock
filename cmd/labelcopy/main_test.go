package main

import "testing"

// The copy under internal/server/static/label is Label's, byte for byte.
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
