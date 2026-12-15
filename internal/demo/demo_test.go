//go:build demo

package demo

import (
	"slices"
	"testing"
)

// The list is exactly these two, so that serving any other domain is a
// reviewed change.
func TestDomainsAreExactlyTheList(t *testing.T) {
	if !slices.Equal(Domains, []string{"backbar.run", "demo.test"}) {
		t.Fatalf("Domains = %v, want exactly backbar.run and demo.test", Domains)
	}
	for _, d := range []string{"backbar.run", "demo.test"} {
		if err := CheckDomain(d); err != nil {
			t.Errorf("CheckDomain(%q): %v", d, err)
		}
	}
	for _, d := range []string{"", "example.com", "department.example.org", "BACKBAR.RUN", "backbar.run.", "www.backbar.run", "evilbackbar.run", "test", "localhost"} {
		if CheckDomain(d) == nil {
			t.Errorf("CheckDomain(%q) passed", d)
		}
	}
}

func TestUnderIsOnALabelBoundary(t *testing.T) {
	for host, want := range map[string]bool{
		"backbar.run": true, "auth.backbar.run": true, "a.b.backbar.run": true, "AUTH.backbar.run": false,
		"evilbackbar.run": false, "backbar.run.evil.example": false, "run": false, "": false,
		"evil.com;x.backbar.run": false, "evil.com,x.backbar.run": false, "backbar.run.": false, "a..backbar.run": false,
		"wwẉ.backbar.run": false, "-a.backbar.run": false,
	} {
		if got := Under(host, "backbar.run"); got != want {
			t.Errorf("Under(%q) = %v, want %v", host, got, want)
		}
	}
}
