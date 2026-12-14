package policy

// Independent review of standing (design-docs/proposals/standing.md, with
// design-docs/proposals/standing-review.md). Each test asserts a rule from
// the design, not from an implementation, which does not exist yet.
//
// The builder provides, in this package:
//
//	Reader.Suspended bool  // the session's address is suspended; the
//	                       // handler sets it for a person's own sign-in
//	DeniedSuspended Outcome // a new outcome, with an Outcome.String entry
//	ReasonSuspended string  // the decision log's reason for it
//
// The Standing step sits after the refusals of an unmapped kind and of the
// deploy check, and before the guard, the app, its conditions, the team and
// the roles ("What holds" 4; review finding 9).

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/internal/roles"
	"github.com/backbar-dev/interlock/internal/store"
)

const stAmy = "amy@example.com"

func stManifest(t *testing.T, extra string) roles.Manifest {
	t.Helper()
	return roles.ParseManifest(strings.NewReader(
		"clinic\tuser\tUser\tclinic.example.com\n"+
			"clinic\tadmin\tAdministrator\tclinic.example.com\n"+extra), "example.com", nil)
}

// stGrants holds the user and admin roles of clinic for amy by every route a
// person can hold one: her own assignment, a list, a domain group, the
// guests grant and a network she stands inside.
func stGrants() Grants {
	var as []store.RoleAssignment
	for _, app := range []string{"clinic", "vault", "rota"} {
		for _, r := range []string{"user", "admin"} {
			as = append(as,
				store.RoleAssignment{App: app, Role: r, Kind: store.AssignPerson, Ref: stAmy},
				store.RoleAssignment{App: app, Role: r, Kind: store.AssignList, Ref: "ward"},
				store.RoleAssignment{App: app, Role: r, Kind: store.AssignDomainGroup, Ref: "staff"},
				store.RoleAssignment{App: app, Role: r, Kind: store.AssignGuests},
				store.RoleAssignment{App: app, Role: r, Kind: store.AssignNetwork, Ref: "rdh"},
			)
		}
	}
	return Grants{
		Assignments: as,
		Domains:     map[string][]string{"staff": {"example.com"}},
		Networks:    map[string][]netip.Prefix{"rdh": {netip.MustParsePrefix("10.0.0.0/8")}},
	}
}

func stInput(t *testing.T, m roles.Manifest, kind Kind, suspended bool) Input {
	t.Helper()
	return Input{
		Now:      time.Unix(1_800_000_000, 0),
		Manifest: m,
		Guard:    Guard{Named: true, App: "clinic", Role: "user", Host: "clinic.example.com"},
		Reader: Reader{
			Kind: kind, Email: stAmy, Groups: "user,ward", Addr: netip.MustParseAddr("10.0.0.1"),
			VerifiedPasskey: true, Suspended: suspended,
		},
		Grants: stGrants(),
	}
}

// stRefusedAtStanding checks every field the refusal must set and clear.
func stRefusedAtStanding(t *testing.T, what string, d Decision) {
	t.Helper()
	if d.Outcome != DeniedSuspended || d.Reason != ReasonSuspended {
		t.Errorf("%s: %s (%s), want %s (%s)", what, d.Outcome, d.Reason, DeniedSuspended, ReasonSuspended)
	}
	if d.User != "" || d.Roles != nil || d.Reader != "" || d.Team != "" {
		t.Errorf("%s: the refusal carries an identity: user %q roles %v reader %q team %q", what, d.User, d.Roles, d.Reader, d.Team)
	}
	if d.MayRecheck {
		t.Errorf("%s: a refusal at Standing offers a recheck, which a fresh read of groups cannot change", what)
	}
}

// The rule, 3, and "What holds" 4 and 5: a person's own sign-in (staff, a
// member, which the pages call visiting, and a guest) is refused with its
// own outcome and reason, whatever role, list, domain group, guests grant or
// network would otherwise admit it.
func TestStandingRefusesEveryPersonKind(t *testing.T) {
	m := stManifest(t, "")
	for _, k := range []Kind{Staff, Member, Guest} {
		// The control: in good standing the same reader is admitted.
		if d := Decide(stInput(t, m, k, false)); d.Outcome != Allow {
			t.Fatalf("kind %d in good standing: %s (%s), want allow", k, d.Outcome, d.Reason)
		}
		for _, role := range []string{"user", "admin"} {
			for _, person := range []bool{false, true} {
				in := stInput(t, m, k, true)
				in.Guard.Role, in.Guard.Person = role, person
				in.Reader.Renewed = false
				stRefusedAtStanding(t, "kind "+kindName(k)+" role "+role, Decide(in))
			}
		}
	}
}

// "What holds" 4: Standing comes before the app and the guard. A suspended
// session is refused with the Standing outcome at a guard that names no app,
// at a guard the manifest does not allow, and at a path with a dot segment;
// none of those refusals, nor a guard refusal line, takes its place.
func TestStandingComesBeforeTheGuardChecks(t *testing.T) {
	m := stManifest(t, "")
	cases := map[string]func(*Input){
		"no app named":         func(in *Input) { in.Guard = Guard{Host: "clinic.example.com"} },
		"undeclared app":       func(in *Input) { in.Guard.App = "nowhere" },
		"undeclared role":      func(in *Input) { in.Guard.Role = "owner" },
		"host not the app's":   func(in *Input) { in.Guard.Host = "other.example.com" },
		"dot segment":          func(in *Input) { in.Guard.DotSegment = true },
		"older guard":          func(in *Input) { in.Guard.OlderGuard = true },
		"person guard":         func(in *Input) { in.Guard.Person = true },
		"renewed this request": func(in *Input) { in.Reader.Renewed = true },
	}
	for name, change := range cases {
		in := stInput(t, m, Staff, true)
		change(&in)
		d := Decide(in)
		stRefusedAtStanding(t, name, d)
		for _, r := range d.Refusals {
			if r.Kind == RefusedGuard || r.Kind == RefusedNoApp || r.Kind == RefusedRole {
				t.Errorf("%s: a later step's refusal line was written: %+v", name, r)
			}
		}
	}
}

// "What holds" 4: Standing comes before the app's conditions and the team.
// A suspended person with a verified passkey is not admitted at a @require
// passkey app, and is refused at Standing rather than with the passkey
// outcome; at a @team app the person is not sent to choose a team, and no
// team is named.
func TestStandingComesBeforeConditionsAndTeams(t *testing.T) {
	m := stManifest(t,
		"vault\tuser\tUser\tvault.example.com\n"+
			"vault\tadmin\tAdministrator\tvault.example.com\n"+
			"@require\tvault\tpasskey\n"+
			"rota\tuser\tUser\trota.example.com\n"+
			"rota\tadmin\tAdministrator\trota.example.com\n"+
			"@team\trota\n")
	if !m.Passkey("vault") || !m.Team("rota") {
		t.Fatal("the manifest lacks its marks")
	}
	for _, app := range []string{"vault", "rota"} {
		in := stInput(t, m, Staff, true)
		in.Guard.App, in.Guard.Host = app, app+".example.com"
		stRefusedAtStanding(t, app, Decide(in))
	}
	// The team fixture of team_test.go: amy is a member of north and south.
	// In good standing, with no choice, she is sent to choose; with a
	// choice, she is admitted within it. Suspended, she is refused at
	// Standing either way.
	for _, chosen := range []string{"", "north"} {
		in := teamInput(t, Staff, stAmy, "user", chosen)
		if d := Decide(in); d.Outcome != ChooseTeam && d.Outcome != Allow {
			t.Fatalf("control, chosen %q: %s (%s)", chosen, d.Outcome, d.Reason)
		}
		in.Reader.Suspended = true
		stRefusedAtStanding(t, "team app, chosen "+chosen, Decide(in))
	}
}

// "What holds" 4: Standing comes after the checks on the kind of session. An
// unmapped kind and the deploy check keep their own refusals, so their
// reasons in the decision log do not change.
func TestStandingComesAfterTheKindChecks(t *testing.T) {
	m := stManifest(t, "")
	for k, want := range map[Kind]string{Unknown: ReasonUnknownKind, Smoke: ReasonSmoke} {
		d := Decide(stInput(t, m, k, true))
		if d.Outcome != Denied || d.Reason != want {
			t.Errorf("kind %s with the mark: %s (%s), want denied (%s)", kindName(k), d.Outcome, d.Reason, want)
		}
	}
}

// "What holds" 5: a break-glass card and a listed network identify nobody,
// so suspension does not change their decisions. The mark, if a handler set
// it on such a reader by mistake, is not read.
func TestStandingDoesNotChangeACardOrANetwork(t *testing.T) {
	m := stManifest(t, "")
	card := func(suspended bool, app string) Input {
		in := stInput(t, m, Card, suspended)
		in.Reader.Email = "breakglass:ward"
		in.Reader.Card = &CardState{App: app, Role: "user", Active: true}
		return in
	}
	for _, app := range []string{"clinic", "elsewhere"} {
		good, marked := Decide(card(false, app)), Decide(card(true, app))
		if good.Outcome != marked.Outcome || good.Reason != marked.Reason || good.Reader != marked.Reader || strings.Join(good.Roles, ",") != strings.Join(marked.Roles, ",") {
			t.Errorf("card for %s: %+v with the mark, %+v without", app, marked, good)
		}
	}
	if d := Decide(card(true, "clinic")); d.Outcome != Allow || d.Reader != ReaderCard {
		t.Errorf("an active card in its own app: %s %q, want allow as a card", d.Outcome, d.Reader)
	}

	net := func(suspended bool) Input {
		in := stInput(t, m, NoSession, suspended)
		in.Reader.Email, in.Reader.Groups = "", ""
		return in
	}
	good, marked := Decide(net(false)), Decide(net(true))
	if good.Outcome != Allow || good.Reader != ReaderNetwork {
		t.Fatalf("control: the network does not admit: %s %q", good.Outcome, good.Reader)
	}
	if marked.Outcome != good.Outcome || marked.Reader != good.Reader {
		t.Errorf("a request with no session: %s %q with the mark, %s %q without", marked.Outcome, marked.Reader, good.Outcome, good.Reader)
	}
}

// Review finding 14: a suspended person's session at an app a network would
// admit is refused at Standing; it does not fall through to the network, as
// a card away from its own app does.
func TestStandingDoesNotFallThroughToTheNetwork(t *testing.T) {
	m := stManifest(t, "")
	in := stInput(t, m, Staff, true)
	in.Grants.Assignments = []store.RoleAssignment{{App: "clinic", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"}}
	stRefusedAtStanding(t, "inside a network that holds the role", Decide(in))
}

// "What holds" 12: while the role data cannot be relied on, a suspended
// session is never admitted. Unavailable is the design's answer; a refusal
// at Standing is also closed.
func TestStandingFailsClosedWhileRoleDataIsUnavailable(t *testing.T) {
	m := stManifest(t, "")
	for _, k := range []Kind{Staff, Member, Guest} {
		in := stInput(t, m, k, true)
		in.RoleDataUnavailable = true
		d := Decide(in)
		if d.Outcome != Unavailable && d.Outcome != DeniedSuspended {
			t.Errorf("kind %s: %s, want unavailable or denied (suspended)", kindName(k), d.Outcome)
		}
	}
}

// Review finding 9: the new outcome has a name, so the decision log and the
// path instrument can print it.
func TestStandingOutcomeHasAName(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("Outcome.String panics for the new outcome: %v", r)
		}
	}()
	name := DeniedSuspended.String()
	if name == "" || name == Denied.String() {
		t.Errorf("DeniedSuspended prints as %q", name)
	}
	if ReasonSuspended == "" || ReasonSuspended == ReasonNoRole {
		t.Errorf("ReasonSuspended is %q", ReasonSuspended)
	}
}

func kindName(k Kind) string {
	return [...]string{"no session", "staff", "member", "guest", "card", "unknown", "smoke"}[k]
}
