package policy

// Second independent review of the @require passkey rule
// (design-docs/proposals/verified-passkeys.md). Each test asserts a property
// from the design, not from the code.

import (
	"slices"
	"testing"

	"github.com/backbar-dev/interlock/internal/store"
)

// Design, point 12: a guests grant does not count at such an app. A verified
// person admitted by their own user role must not carry, in Remote-Roles, a
// higher role that only guests hold, and must not be admitted to a path
// guarded by that role.
func TestPkReview2GuestsGrantGivesNoRoleInTheHeaders(t *testing.T) {
	m := pkrManifest(t, "")
	own := store.RoleAssignment{App: "vault", Role: "user", Kind: store.AssignPerson, Ref: "amy@example.com"}
	guests := store.RoleAssignment{App: "vault", Role: "admin", Kind: store.AssignGuests}
	for _, k := range []Kind{Staff, Member, Guest} {
		in := pkrInput(t, m, k, true, own, guests)
		d := Decide(in)
		if d.Outcome != Allow {
			t.Fatalf("kind %d: own role refused: %s (%s)", k, d.Outcome, d.Reason)
		}
		if slices.Contains(d.Roles, "admin") {
			t.Errorf("kind %d: Remote-Roles carries the guests grant's admin role: %v", k, d.Roles)
		}
		in.Guard.Role = "admin"
		if d := Decide(in); d.Outcome == Allow {
			t.Errorf("kind %d: admitted to an admin path by the guests grant", k)
		}
	}
}

// Design, point 12 with a network: a network that holds the admin role, and
// guests who hold it, together give a verified person with only a user role
// nothing more.
func TestPkReview2NetworkAndGuestsTogetherGiveNothing(t *testing.T) {
	m := pkrManifest(t, "")
	own := store.RoleAssignment{App: "vault", Role: "user", Kind: store.AssignPerson, Ref: "amy@example.com"}
	ward := store.RoleAssignment{App: "vault", Role: "admin", Kind: store.AssignNetwork, Ref: "ward"}
	guests := store.RoleAssignment{App: "vault", Role: "admin", Kind: store.AssignGuests}
	in := pkrInput(t, m, Staff, true, own, ward, guests)
	in.Guard.Role = "admin"
	if d := Decide(in); d.Outcome == Allow {
		t.Errorf("admitted to an admin path by a network and a guests grant: %v", d.Roles)
	}
	in.Guard.Role = "user"
	if d := Decide(in); d.Outcome != Allow || !slices.Equal(d.Roles, []string{"user"}) {
		t.Errorf("own user role: %s roles %v, want allow with [user]", d.Outcome, d.Roles)
	}
}
