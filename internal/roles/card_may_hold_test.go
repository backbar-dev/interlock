package roles

import (
	"strings"
	"testing"

	"github.com/backbar-dev/interlock/internal/store"
)

// handoverManifest is what Machine writes for its example card-role-pages, a
// copy whose oncall role is declared with card: true (round 24, T1). The
// role reaches Interlock on a @card-may-hold line: people may hold it, and
// so may a card.
const handoverManifest = "handover\tuser\tUser\thandover.{$DOMAIN}\n" +
	"handover\tclinician\tClinician\thandover.{$DOMAIN}\n" +
	"handover\toncall\tOn call\thandover.{$DOMAIN}\n" +
	"@label\thandover\tTheatre handover\n" +
	"@source\thandover\tapps/handover/handover.caddy\n" +
	"@path\thandover\t/today\toncall\n" +
	"@card-page\thandover\t/today\tToday's list\n" +
	"@card-may-hold\thandover\toncall\n" +
	"@network-grant\thandover\t\n"

func handover(t *testing.T) *App {
	t.Helper()
	var logs []string
	m := ParseManifest(strings.NewReader(handoverManifest), "example.com", func(f string, a ...any) { logs = append(logs, f) })
	if len(logs) != 0 || len(m.Problems) != 0 {
		t.Fatalf("logs %q, problems %q", logs, m.Problems)
	}
	return m.Apps["handover"]
}

// Round 24, T1: a route for oncall admits only a person or a card that
// holds oncall. Before the fix, every holder of user or clinician reached
// /today/notes/**, which allows POST.
func TestCardMayHoldRouteAdmitsOnlyItsHolders(t *testing.T) {
	a := handover(t)
	if a.CardRole("oncall") || !a.CardHolds["oncall"] || !a.Backbar() {
		t.Fatalf("oncall: card role %v, may hold %v, Backbar %v", a.CardRole("oncall"), a.CardHolds, a.Backbar())
	}
	for _, c := range []struct {
		held       []string
		role       string
		want       bool
		reasonText string
	}{
		{[]string{"user"}, "oncall", false, "a holder of user on the oncall route"},
		{[]string{"clinician"}, "oncall", false, "a holder of clinician on the oncall route"},
		{[]string{"user", "clinician"}, "oncall", false, "a holder of user and clinician on the oncall route"},
		{[]string{"oncall"}, "oncall", true, "a holder of oncall on the oncall route"},
		{[]string{"oncall"}, "user", true, "a holder of oncall on a user route"},
		{[]string{"oncall"}, "clinician", false, "a holder of oncall on the clinician route"},
		{[]string{"clinician"}, "user", true, "a holder of clinician on a user route"},
	} {
		if got := Admits(a, c.held, c.role); got != c.want {
			t.Errorf("%s: admitted %v, want %v", c.reasonText, got, c.want)
		}
	}
}

// The administrator can give oncall to the people who are on call: an
// assignment of a role a card may hold is honoured, unlike one of a card
// role, and its holder reaches the oncall route.
func TestCardMayHoldRoleIsGivenToPeople(t *testing.T) {
	a := handover(t)
	m := Manifest{Apps: map[string]*App{a.Name: a}}
	as := []store.RoleAssignment{{App: "handover", Role: "oncall", Kind: store.AssignPerson, Ref: "amy@example.com"}}
	if !m.Grants(as[0]) || !m.Ordinary("handover", "oncall") {
		t.Fatalf("an assignment of oncall: grants %v, ordinary %v", m.Grants(as[0]), m.Ordinary("handover", "oncall"))
	}
	held := Held(a, Subject{Session: true, Email: "amy@example.com"}, as, Env{})
	if len(held) != 1 || held[0] != "oncall" || !Admits(a, held, "oncall") {
		t.Errorf("amy holds %v", held)
	}
	if held := Held(a, Subject{Session: true, Email: "bob@example.com"}, as, Env{}); Admits(a, held, "oncall") {
		t.Errorf("bob, who holds %v, is admitted to the oncall route", held)
	}
}

// A3: a card holds one role in one app, a role declared with card: true. A
// card for a Backbar copy that names oncall holds it; one that names user,
// or a role a card may not hold, holds nothing.
func TestBackbarCardHoldsOnlyACardRole(t *testing.T) {
	a := handover(t)
	card := func(role string) []string {
		return Held(a, Subject{Session: true, BreakGlass: true, CardApp: "handover", CardRole: role}, nil, Env{})
	}
	if h := card("oncall"); len(h) != 1 || h[0] != "oncall" || !Admits(a, h, "oncall") || !Admits(a, h, UserRole) || Admits(a, h, "clinician") {
		t.Errorf("an oncall card holds %v", h)
	}
	for _, r := range []string{UserRole, "clinician", "ghost"} {
		if h := card(r); len(h) != 0 {
			t.Errorf("a card for a Backbar copy that names %q holds %v", r, h)
		}
		if a.CardMayHold(r) {
			t.Errorf("CardMayHold(%q) in a Backbar copy", r)
		}
	}
	// A copy with only its @network-grant line is a Backbar copy too.
	m := ParseManifest(strings.NewReader("plain\tuser\tUser\tplain.{$DOMAIN}\n@network-grant\tplain\t\n"), "example.com", nil)
	if p := m.Apps["plain"]; p.CardMayHold(UserRole) {
		t.Error("a Backbar copy without card roles lets a card hold user")
	}
}

// Outside a Backbar copy the older rules stand: a card may hold user or a
// card role, and no person holds a card role.
func TestNonBackbarCardsUnchanged(t *testing.T) {
	a, _ := cardApp(t)
	if a.Backbar() || !a.CardMayHold(UserRole) || !a.CardMayHold("emergency") || a.CardMayHold("admin") {
		t.Errorf("warehouse: Backbar %v, user %v, emergency %v, admin %v", a.Backbar(), a.CardMayHold(UserRole), a.CardMayHold("emergency"), a.CardMayHold("admin"))
	}
}

// A role named by both a @card-role and a @card-may-hold line stops the
// gateway starting. A @card-may-hold line for user, an undeclared role or a
// role named twice is logged and skipped.
func TestCardMayHoldLineChecks(t *testing.T) {
	base := "w\tuser\tUser\tw.{$DOMAIN}\nw\toncall\tOn call\tw.{$DOMAIN}\n"
	m := ParseManifest(strings.NewReader(base+"@card-role\tw\toncall\n@card-may-hold\tw\toncall\n"), "example.com", nil)
	if len(m.Problems) != 1 {
		t.Errorf("a role named by both lines: problems %q", m.Problems)
	}
	var logs []string
	m = ParseManifest(strings.NewReader(base+"@card-may-hold\tw\tuser\n@card-may-hold\tw\tghost\n@card-may-hold\tw\toncall\n@card-may-hold\tw\toncall\n"), "example.com",
		func(f string, a ...any) { logs = append(logs, f) })
	if len(logs) != 3 || len(m.Problems) != 0 || len(m.Apps["w"].CardHolds) != 1 {
		t.Errorf("logs %d, problems %q, may hold %v", len(logs), m.Problems, m.Apps["w"].CardHolds)
	}
	// With a passkey required, no card is admitted, so no line is read.
	m = ParseManifest(strings.NewReader(base+"@require\tw\tpasskey\n@card-may-hold\tw\toncall\n"), "example.com", nil)
	if len(m.Apps["w"].CardHolds) != 0 {
		t.Errorf("a passkey app reads a @card-may-hold line")
	}
}

// The manifest an older Machine wrote for the same copy carries oncall on a
// @card-role line. In a Backbar copy such a role is never widened, so the
// oncall route admits only the card, never every member (round 24, T1).
func TestBackbarCardRoleIsNotWidened(t *testing.T) {
	old := strings.Replace(handoverManifest, "@card-may-hold", "@card-role", 1)
	m := ParseManifest(strings.NewReader(old), "example.com", nil)
	a := m.Apps["handover"]
	if !a.CardRole("oncall") || !a.Backbar() {
		t.Fatalf("oncall: card role %v, Backbar %v", a.CardRole("oncall"), a.Backbar())
	}
	for _, held := range [][]string{{"user"}, {"clinician"}, {"user", "clinician"}} {
		if Admits(a, held, "oncall") {
			t.Errorf("a holder of %v is admitted to the oncall route", held)
		}
	}
	if !Admits(a, []string{"oncall"}, "oncall") {
		t.Error("the oncall card is refused on the oncall route")
	}
	if h := Held(a, Subject{Session: true, BreakGlass: true, CardApp: "handover", CardRole: UserRole}, nil, Env{}); len(h) != 0 {
		t.Errorf("a User card holds %v in a Backbar copy", h)
	}
}
