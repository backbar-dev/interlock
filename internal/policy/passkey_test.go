package policy

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/internal/roles"
	"github.com/backbar-dev/interlock/internal/store"
)

func passkeyManifest(t *testing.T) roles.Manifest {
	t.Helper()
	m := roles.ParseManifest(strings.NewReader(
		"vault\tuser\tUser\tvault.example.com\n"+
			"vault\tadmin\tAdministrator\tvault.example.com\n"+
			"@require\tvault\tpasskey\n"+
			"canteen\tuser\tUser\tcanteen.example.com\n"), "example.com", nil)
	if !m.Passkey("vault") || m.Passkey("canteen") {
		t.Fatal("only vault should need a verified passkey")
	}
	return m
}

// passkeyInput gives every way of holding the user role in both apps, so
// that a refusal at vault is the passkey rule's and nothing else's.
func passkeyInput(t *testing.T, app string, kind Kind, verified bool) Input {
	in := Input{
		Now:      time.Unix(1_800_000_000, 0),
		Manifest: passkeyManifest(t),
		Guard:    Guard{Readers: allKinds, Named: true, App: app, Role: "user", Host: app + ".example.com"},
		Reader:   Reader{Kind: kind, Addr: netip.MustParseAddr("10.0.0.1"), VerifiedPasskey: verified},
		Grants: Grants{
			Networks: map[string][]netip.Prefix{"ward": {netip.MustParsePrefix("10.0.0.0/8")}},
			Domains:  map[string][]string{"staff": {"example.com"}},
		},
	}
	for _, a := range []string{"vault", "canteen"} {
		in.Grants.Assignments = append(in.Grants.Assignments,
			store.RoleAssignment{App: a, Role: "user", Kind: store.AssignNetwork, Ref: "ward"},
			store.RoleAssignment{App: a, Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"},
			store.RoleAssignment{App: a, Role: "user", Kind: store.AssignPerson, Ref: "amy@example.com"},
			store.RoleAssignment{App: a, Role: "user", Kind: store.AssignGuests},
		)
	}
	switch kind {
	case Staff, Member, Guest:
		in.Reader.Email = "amy@example.com"
	case Card:
		in.Reader.Email = "breakglass:ward"
		in.Reader.Card = &CardState{App: app, Role: "user", Active: true}
	}
	return in
}

// A @require passkey app admits a person's own sign-in made with a verified passkey
// and nobody else: not the same person signed in any other way, not a
// network, not a card in its own app, not a card from another app on a
// network that holds the role, and not the deploy check.
func TestPasskeyAppAdmitsOnlyAVerifiedPasskey(t *testing.T) {
	for _, k := range []Kind{Staff, Member, Guest} {
		d := Decide(passkeyInput(t, "vault", k, true))
		if d.Outcome != Allow || d.Reader != ReaderPerson || d.User != "amy@example.com" {
			t.Errorf("kind %d with a verified passkey: %s (%s), want allow as a person", k, d.Outcome, d.Reason)
		}
		d = Decide(passkeyInput(t, "vault", k, false))
		if d.Outcome != DeniedPasskey || d.Reason != ReasonPasskey || len(d.Roles) != 0 || d.User != "" {
			t.Errorf("kind %d without one: %s (%s) roles %v, want denied (passkey needed) with nothing held", k, d.Outcome, d.Reason, d.Roles)
		}
		if len(d.Refusals) != 1 || d.Refusals[0].Kind != RefusedPasskey || d.MayRecheck {
			t.Errorf("kind %d without one: refusals %v recheck %v, want one passkey refusal and no recheck", k, d.Refusals, d.MayRecheck)
		}
	}
	// The flag on anything but a person's own sign-in gives nothing.
	for _, verified := range []bool{false, true} {
		if d := Decide(passkeyInput(t, "vault", NoSession, verified)); d.Outcome != SignIn {
			t.Errorf("no session (verified %v): %s, want sign in: the network must not admit", verified, d.Outcome)
		}
		if d := Decide(passkeyInput(t, "vault", Card, verified)); d.Outcome != DeniedPasskey {
			t.Errorf("a card in its own app (verified %v): %s, want denied (passkey needed)", verified, d.Outcome)
		}
		in := passkeyInput(t, "vault", Card, verified)
		in.Reader.Card = &CardState{App: "canteen", Role: "user", Active: true}
		if d := Decide(in); d.Outcome == Allow {
			t.Errorf("a card from another app on a network that holds the role (verified %v) was admitted as %q", verified, d.Reader)
		}
		if d := Decide(passkeyInput(t, "vault", Smoke, verified)); d.Outcome == Allow {
			t.Errorf("the deploy check was admitted (verified %v)", verified)
		}
		if d := Decide(passkeyInput(t, "vault", Unknown, verified)); d.Outcome == Allow {
			t.Errorf("an unknown kind was admitted (verified %v)", verified)
		}
	}
}

// The rule is the app's alone: an app without the line decides exactly as
// it did, whatever the flag says.
func TestPasskeyRuleLeavesOtherAppsAlone(t *testing.T) {
	for _, k := range []Kind{NoSession, Staff, Member, Guest, Card} {
		a, b := Decide(passkeyInput(t, "canteen", k, false)), Decide(passkeyInput(t, "canteen", k, true))
		if a.Outcome != Allow || b.Outcome != Allow || a.Reader != b.Reader || a.Reason != b.Reason {
			t.Errorf("kind %d at canteen: %s/%s and %s/%s, want the same admission", k, a.Outcome, a.Reader, b.Outcome, b.Reader)
		}
	}
}

// A person guard and an unavailable role store keep their own answers at a
// @require passkey app, and a guard the manifest does not allow is refused before
// the passkey rule is reached, so the rule cannot be used to probe names.
func TestPasskeyRuleKeepsTheEarlierSteps(t *testing.T) {
	in := passkeyInput(t, "vault", Staff, true)
	in.RoleDataUnavailable = true
	if d := Decide(in); d.Outcome != Unavailable {
		t.Errorf("role data unavailable: %s, want unavailable", d.Outcome)
	}
	in = passkeyInput(t, "vault", Staff, false)
	in.Guard.Host = "canteen.example.com"
	if d := Decide(in); d.Outcome != Denied || d.Reason == ReasonPasskey {
		t.Errorf("a guard on another app's host: %s (%s), want the guard's refusal", d.Outcome, d.Reason)
	}
	in = passkeyInput(t, "vault", Staff, true)
	in.Guard.Role = "admin"
	if d := Decide(in); d.Outcome != Denied || d.Reason != ReasonNoRole {
		t.Errorf("a verified passkey without the guarded role: %s (%s), want denied for no role", d.Outcome, d.Reason)
	}
}

// A @require passkey line is never skipped for its form: skipping it would open the
// app. It also keeps cards out of the manifest for that app.
func TestPasskeyLineFailsClosed(t *testing.T) {
	var logged []string
	logf := func(f string, a ...any) { logged = append(logged, f) }
	m := roles.ParseManifest(strings.NewReader(
		"vault\tuser\tUser\tvault.example.com\n"+
			"vault\tporter\tPorter\tvault.example.com\n"+
			"@card-role\tvault\tporter\n"+
			"@path\tvault\t/desk\tuser\n"+
			"@card-page\tvault\t/desk\tDesk\n"+
			"@require\t vault \tpasskey\textra\n"+
			"@require\tvault\tpasskey\n"+
			"@require\tnowhere\tpasskey\n"+
			"@require\n"), "example.com", logf)
	a := m.Apps["vault"]
	if a == nil || !a.Passkey {
		t.Fatal("a @require passkey line with an extra field and spaces did not mark its app")
	}
	if len(a.CardRoles) != 0 || len(a.CardPages) != 0 {
		t.Errorf("a @require passkey app kept card roles %v and card pages %v", a.CardRoles, a.CardPages)
	}
	if len(logged) < 5 {
		t.Errorf("logged %d lines, want the unknown condition, the second line, the unknown app, the bare line and the two card lines", len(logged))
	}
	// The unknown condition, the unknown app and the bare line are each a
	// problem, with which the gateway refuses to start.
	if len(m.Problems) != 3 {
		t.Errorf("problems %q, want three", m.Problems)
	}
	if m.Passkey("nowhere") || !m.AnyRequiresFactor() {
		t.Error("an undeclared app was marked, or AnyRequiresFactor missed vault")
	}
}

func TestHealthClassFactorAndRole(t *testing.T) {
	input := func(kind Kind) Input {
		in := passkeyInput(t, "canteen", kind, false)
		in.Manifest.RequireSecondFactorEverywhere(nil)
		return in
	}
	for _, kind := range []Kind{Staff, Member, Guest, Card, Smoke, NoSession} {
		in := input(kind)
		if d := Decide(in); d.Outcome == Allow {
			t.Errorf("%d admitted without a factor", kind)
		}
		in.Reader.AdminStep = true
		if d := Decide(in); (d.Outcome == Allow) != (kind == Staff) {
			t.Errorf("%d carrying an admin step: %s", kind, d.Outcome)
		}
		in.Reader.AdminStep, in.Reader.VerifiedPasskey = false, true
		if d := Decide(in); (d.Outcome == Allow) != (kind == Staff || kind == Member || kind == Guest) {
			t.Errorf("%d carrying a verified passkey: %s", kind, d.Outcome)
		}
	}
	for _, kind := range []Kind{Staff, Guest, NoSession} {
		in := input(kind)
		in.Reader.VerifiedPasskey = true
		for _, grant := range []string{store.AssignNetwork, store.AssignGuests} {
			in.Grants.Assignments = []store.RoleAssignment{{App: "canteen", Role: "user", Kind: grant, Ref: "ward"}}
			if d := Decide(in); d.Outcome == Allow {
				t.Errorf("%d admitted by blanket grant %s", kind, grant)
			}
		}
		in.Manifest.NetworkGrants = true
		in.Manifest.Apps["canteen"].Networks = []string{"ward"}
		if d := Decide(in); d.Outcome == Allow {
			t.Errorf("%d admitted by a declared network", kind)
		}
	}
}
