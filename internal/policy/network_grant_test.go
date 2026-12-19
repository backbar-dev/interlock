package policy

import (
	"testing"

	"github.com/backbar-dev/interlock/internal/store"
)

// A caller may still supply old rows alongside a manifest with network grants.
func TestFileGrantNeverAddsToAPerson(t *testing.T) {
	in := stInput(t, stManifest(t, "@network-grant\tclinic\trdh\n"), Member, false)
	in.Grants.Assignments = []store.RoleAssignment{{App: "clinic", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"}}
	if d := Decide(in); d.Outcome != Denied {
		t.Fatalf("person with only a legacy network assignment got %s, want denial", d.Outcome)
	}
	in.Manifest.NetworkGrants = false
	if d := Decide(in); d.Outcome != Allow || d.Reader != ReaderPerson {
		t.Fatalf("legacy control got %s (%q), want person admitted", d.Outcome, d.Reader)
	}
}
