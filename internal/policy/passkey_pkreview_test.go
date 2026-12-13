package policy

// Independent review of the @require passkey rule (design-docs/proposals/verified-passkeys.md).
// Each test asserts a property from the design, not from the code.

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/internal/roles"
	"github.com/backbar-dev/interlock/internal/store"
)

func pkrManifest(t *testing.T, extra string) roles.Manifest {
	t.Helper()
	return roles.ParseManifest(strings.NewReader(
		"vault\tuser\tUser\tvault.example.com\n"+
			"vault\tadmin\tAdministrator\tvault.example.com\n"+
			"@require\tvault\tpasskey\n"+extra), "example.com", nil)
}

func pkrInput(t *testing.T, m roles.Manifest, kind Kind, verified bool, as ...store.RoleAssignment) Input {
	return Input{
		Now:      time.Unix(1_800_000_000, 0),
		Manifest: m,
		Guard:    Guard{Named: true, App: "vault", Role: "user", Host: "vault.example.com"},
		Reader:   Reader{Kind: kind, Email: "amy@example.com", Addr: netip.MustParseAddr("10.0.0.1"), VerifiedPasskey: verified},
		Grants: Grants{
			Networks:    map[string][]netip.Prefix{"ward": {netip.MustParsePrefix("10.0.0.0/8")}},
			Domains:     map[string][]string{"staff": {"example.com"}},
			Assignments: as,
		},
	}
}

// Design, "The rule": a marked app admits only a person's own verified-passkey
// sign-in, "and that person must still hold a role in the app that admits
// them"; "Nothing else is admitted there: ... not a listed network". A person
// with a verified passkey (issued, say, for another app) who holds no role of
// their own in vault, but who stands inside a network that holds vault's
// user role, must not be admitted: the role is the network's, not theirs.
//
// EXPECTED TO FAIL against the change under review: heldBySession passes
// rd.Addr into roles.Held, so the network's assignment is counted as the
// person's.
func TestPkReviewNetworkRoleDoesNotAdmitAVerifiedPersonWithoutARole(t *testing.T) {
	m := pkrManifest(t, "")
	ward := store.RoleAssignment{App: "vault", Role: "user", Kind: store.AssignNetwork, Ref: "ward"}
	for _, k := range []Kind{Staff, Member, Guest} {
		d := Decide(pkrInput(t, m, k, true, ward))
		if d.Outcome == Allow {
			t.Errorf("kind %d with a verified passkey and no role of their own was admitted at a @require passkey app by the network's role (roles %v, reader %q)", k, d.Roles, d.Reader)
		}
	}
	// The control: the same person outside the network is refused, so the
	// admission above is the network's doing.
	in := pkrInput(t, m, Staff, true, ward)
	in.Reader.Addr = netip.MustParseAddr("192.0.2.1")
	if d := Decide(in); d.Outcome == Allow {
		t.Fatalf("control: outside the network the person was admitted: %s", d.Outcome)
	}
}

// The same person with a role of their own is admitted, on or off the network.
func TestPkReviewOwnRoleAdmitsAVerifiedPerson(t *testing.T) {
	m := pkrManifest(t, "")
	own := store.RoleAssignment{App: "vault", Role: "user", Kind: store.AssignPerson, Ref: "amy@example.com"}
	for _, addr := range []string{"10.0.0.1", "192.0.2.1"} {
		in := pkrInput(t, m, Staff, true, own)
		in.Reader.Addr = netip.MustParseAddr(addr)
		if d := Decide(in); d.Outcome != Allow || d.Reader != ReaderPerson {
			t.Errorf("at %s: %s (%s), want allow as a person", addr, d.Outcome, d.Reason)
		}
	}
}

// No session and a network that holds every role: the network is never asked
// at a @require passkey app, whatever role the guard asks for, and a person guard
// gives the same answer.
func TestPkReviewNoSessionNeverAdmittedByNetwork(t *testing.T) {
	m := pkrManifest(t, "")
	var as []store.RoleAssignment
	for _, r := range []string{"user", "admin"} {
		as = append(as, store.RoleAssignment{App: "vault", Role: r, Kind: store.AssignNetwork, Ref: "ward"})
	}
	for _, role := range []string{"user", "admin"} {
		for _, person := range []bool{false, true} {
			in := pkrInput(t, m, NoSession, true, as...)
			in.Reader.Email = ""
			in.Guard.Role, in.Guard.Person = role, person
			if d := Decide(in); d.Outcome == Allow {
				t.Errorf("no session, role %s, person guard %v: admitted as %q", role, person, d.Reader)
			}
		}
	}
}

// A card with the mark set (which no handler should produce, but the policy
// must not trust) is refused at its own @require passkey app and at another app's
// guard that the network would open; a card never gets in at vault.
func TestPkReviewCardNeverAdmittedEvenWithTheMark(t *testing.T) {
	m := pkrManifest(t, "canteen\tuser\tUser\tcanteen.example.com\n")
	as := []store.RoleAssignment{
		{App: "vault", Role: "user", Kind: store.AssignNetwork, Ref: "ward"},
		{App: "canteen", Role: "user", Kind: store.AssignNetwork, Ref: "ward"},
	}
	for _, cardApp := range []string{"vault", "canteen"} {
		in := pkrInput(t, m, Card, true, as...)
		in.Reader.Email = "breakglass:ward"
		in.Reader.Card = &CardState{App: cardApp, Role: "user", Active: true}
		if d := Decide(in); d.Outcome == Allow {
			t.Errorf("a card for %s at vault was admitted as %q", cardApp, d.Reader)
		}
	}
}

// @require passkey with @team: an unverified team member is refused with the passkey
// reason before any team step (no choose-team page, no team named), and a
// verified one is admitted only within a team.
func TestPkReviewPasskeyComposesWithTeam(t *testing.T) {
	m := pkrManifest(t, "@team\tvault\n")
	if !m.Passkey("vault") || !m.Team("vault") {
		t.Fatal("vault should be both a @require passkey and a @team app")
	}
	in := pkrInput(t, m, Staff, false)
	d := Decide(in)
	if d.Outcome != DeniedPasskey || d.Team != "" {
		t.Errorf("an unverified session at a @require passkey @team app: %s team %q, want denied (passkey needed)", d.Outcome, d.Team)
	}
	// Verified, but a member of no team: refused (the network does not help).
	in = pkrInput(t, m, Staff, true, store.RoleAssignment{App: "vault", Role: "user", Kind: store.AssignNetwork, Ref: "ward"})
	if d := Decide(in); d.Outcome == Allow {
		t.Errorf("a verified session in no team was admitted: %s", d.Reader)
	}
}

// The deprecated spelling of the team line (retired-term-ok: @tenant) with
// @require passkey keeps both marks and drops card lines whichever comes
// first in the file.
func TestPkReviewOldTeamLineAndCardLinesInAnyOrder(t *testing.T) {
	m := roles.ParseManifest(strings.NewReader(
		"@card-role\tvault\tporter\n"+
			"@card-page\tvault\t/desk\tDesk\n"+
			"vault\tuser\tUser\tvault.example.com\n"+
			"vault\tporter\tPorter\tvault.example.com\n"+
			"@path\tvault\t/desk\tuser\n"+
			"@tenant\tvault\n"+ // retired-term-ok
			"@require\tvault\tpasskey\n"), "example.com", nil)
	a := m.Apps["vault"]
	if a == nil || !a.Passkey || !a.Team {
		t.Fatalf("vault: %+v, want both marks", a)
	}
	if len(a.CardRoles) != 0 || len(a.CardPages) != 0 {
		t.Errorf("card lines before the @require passkey line were kept: roles %v pages %v", a.CardRoles, a.CardPages)
	}
}

// The owner's decision of 14 December 2026: at an app that requires a
// passkey, a role given to guests does not count. Every signed-in person
// holds a guests grant, so counting it would admit anyone with a verified
// passkey issued for any reason.
func TestPkReviewGuestsGrantDoesNotAdmitAtAPasskeyApp(t *testing.T) {
	m := pkrManifest(t, "")
	guests := store.RoleAssignment{App: "vault", Role: "user", Kind: store.AssignGuests}
	for _, k := range []Kind{Staff, Member, Guest} {
		if d := Decide(pkrInput(t, m, k, true, guests)); d.Outcome == Allow {
			t.Errorf("kind %d was admitted at a @require passkey app by the guests grant (roles %v)", k, d.Roles)
		}
	}
	// The control: the person's own assignment admits them.
	own := store.RoleAssignment{App: "vault", Role: "user", Kind: store.AssignPerson, Ref: "amy@example.com"}
	if d := Decide(pkrInput(t, m, Staff, true, guests, own)); d.Outcome != Allow {
		t.Errorf("a verified person with a role of their own was refused: %v", d.Outcome)
	}
	// And at an app with no condition the guests grant still admits.
	plain := roles.ParseManifest(strings.NewReader("vault\tuser\tUser\tvault.example.com\n"), "example.com", nil)
	if d := Decide(pkrInput(t, plain, Staff, false, guests)); d.Outcome != Allow {
		t.Errorf("the guests grant no longer admits at an app with no condition: %v", d.Outcome)
	}
}
