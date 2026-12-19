package roles

import (
	"fmt"
	"io"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"
)

func parseLogged(t *testing.T, lines ...string) (Manifest, []string) {
	t.Helper()
	var logs []string
	m := ParseManifest(strings.NewReader(strings.Join(lines, "\n")), "example.org", func(f string, a ...any) {
		logs = append(logs, fmt.Sprintf(f, a...))
	})
	return m, logs
}

func TestManifestKeywordLines(t *testing.T) {
	m, logs := parseLogged(t,
		// Keyword lines may come before the role lines they refer to.
		"@card-page\tenq\t/apply\tApply",
		"@label\tenq\tFellowship enquiries",
		"enq\tuser\tUser\tenq.{$DOMAIN}",
		"enq\tadmin\tAdministrator\tenq.{$DOMAIN}",
		"@source\tenq\tapps/fellows/fellows.caddy",
		"@open\tenq\t/ /faq\tRead before signing in",
		"@path\tenq\t/admin/*\tadmin",
		"@path\tenq\t*\tuser",
		"@card-page\tenq\t/admin/x\tAdmin page", // under the admin role: refused
		"@card-page\tenq\t/faq\tQuestions",      // open, not user: refused
		"@card-page\tenq\t/x*\tWildcard",        // not an exact path: refused
		"@path\tenq\t/admin/*\tuser",            // pattern declared twice
		"@path\tenq\t/z\tnobody",                // undeclared role
		"@path\tenq\t/a *\tuser",                // "*" mixed with others
		"@path\tenq\tnoslash\tuser",             // malformed pattern
		"@open\tenq\t/q\t",                      // open with no reason
		"@path\tghost\t*\tuser",                 // undeclared app
		"@bogus\tenq\tx",                        // unknown keyword
		"@source\tenq",                          // too few fields
		"@source\tenq\tagain.caddy",             // second source
	)
	a := m.Apps["enq"]
	if a == nil {
		t.Fatal("enq missing")
	}
	if a.Label != "Fellowship enquiries" || a.Source != "apps/fellows/fellows.caddy" {
		t.Errorf("label %q source %q", a.Label, a.Source)
	}
	if want := []string{"user", "admin"}; !reflect.DeepEqual(a.RoleOrder, want) {
		t.Errorf("role order %v, want %v", a.RoleOrder, want)
	}
	wantPaths := []Path{
		{Patterns: []string{"/", "/faq"}, Reason: "Read before signing in"},
		{Patterns: []string{"/admin/*"}, Role: "admin"},
		{Patterns: []string{"*"}, Role: "user"},
	}
	if !reflect.DeepEqual(a.Paths, wantPaths) {
		t.Errorf("paths %+v, want %+v", a.Paths, wantPaths)
	}
	if want := []CardPage{{Path: "/apply", Label: "Apply"}}; !reflect.DeepEqual(a.CardPages, want) {
		t.Errorf("card pages %+v, want %+v", a.CardPages, want)
	}
	if len(logs) != 12 {
		t.Errorf("logged %d problems, want 12:\n%s", len(logs), strings.Join(logs, "\n"))
	}
	if !a.Paths[0].Open() || a.Paths[1].Open() || !a.Paths[2].Rest() {
		t.Error("Open or Rest wrong")
	}
	if got := a.PathsFor("admin"); len(got) != 1 || got[0].Patterns[0] != "/admin/*" {
		t.Errorf("PathsFor(admin) = %+v", got)
	}
	if got := a.OpenPaths(); len(got) != 1 {
		t.Errorf("OpenPaths = %+v", got)
	}
}

func TestManifestDecide(t *testing.T) {
	m, _ := parseLogged(t,
		"r\tuser\tUser\tr.{$DOMAIN}",
		"r\tadmin\tAdministrator\tr.{$DOMAIN}",
		"@open\tr\t/admin/health /feeds/*\tProbes",
		"@path\tr\t/admin/*\tadmin",
		"@path\tr\t*\tuser",
	)
	a := m.Apps["r"]
	for path, want := range map[string]string{
		"/admin/x":      "admin",
		"/admin/health": "", // exact beats the prefix
		"/feeds/a":      "",
		"/":             "user",
		"/adminx":       "user",
	} {
		d, ok := a.Decide(path)
		if !ok || d.Role != want {
			t.Errorf("Decide(%q) = %+v %v, want role %q", path, d, ok, want)
		}
	}
	// Without a "*" line an unnamed path is decided by nothing, so no card
	// page can be checked against it.
	m, logs := parseLogged(t,
		"s\tuser\tUser\ts.{$DOMAIN}",
		"@path\ts\t/app/*\tuser",
		"@card-page\ts\t/other\tOther",
		"@card-page\ts\t/app/home\tHome",
	)
	if _, ok := m.Apps["s"].Decide("/other"); ok {
		t.Error("an unnamed path was decided with no * line")
	}
	if len(m.Apps["s"].CardPages) != 1 || len(logs) != 1 {
		t.Errorf("card pages %+v, logs %q", m.Apps["s"].CardPages, logs)
	}
}

func TestManifestRoleLinesUnchanged(t *testing.T) {
	// A manifest of role lines only, as phase 1 wrote it, reads as before:
	// no label, source, paths or card pages.
	m, logs := parseLogged(t, "canteen\tuser\tUser\tcanteen.{$DOMAIN}")
	a := m.Apps["canteen"]
	if a == nil || len(logs) != 0 || a.Label != "canteen" || a.Source != "" || a.Paths != nil || a.CardPages != nil {
		t.Errorf("app %+v logs %q", a, logs)
	}
}

func TestSampleManifestParsesCleanly(t *testing.T) {
	f, err := os.Open("../../deploy/app-roles.sample.tsv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var logs []string
	m := ParseManifest(f, "example.org", func(fm string, a ...any) { logs = append(logs, fmt.Sprintf(fm, a...)) })
	if len(logs) != 0 {
		t.Errorf("the sample manifest logs problems: %q", logs)
	}
	if len(m.Apps) < 5 || m.Apps["enquiries"].Source == "" || len(m.Apps["handbook"].CardPages) != 3 || m.Contract != 6 {
		t.Errorf("sample manifest read as %+v", m.Apps)
	}
}

// The scaffold no longer writes @pending. A manifest from an older scaffold
// that still carries the line is read as if it were absent: the keyword is
// logged as unknown, and the app is read as any other.
func TestManifestPendingIsUnknown(t *testing.T) {
	m, logs := parseLogged(t,
		"planka\tuser\tUser\tplanka.{$DOMAIN}",
		"@pending\tplanka",
		"@path\tplanka\t*\tuser",
	)
	p := m.Apps["planka"]
	if p == nil || len(p.Paths) != 1 || !reflect.DeepEqual(p.Hosts, []string{"planka.example.org"}) {
		t.Fatalf("planka = %+v", p)
	}
	if joined := strings.Join(logs, "\n"); !strings.Contains(joined, `unknown keyword "@pending"`) {
		t.Errorf("@pending is not logged as unknown:\n%s", joined)
	}
}

// A role note is one plain sentence per declared role; anything else is
// logged and skipped.
func TestManifestRoleNotes(t *testing.T) {
	long := strings.Repeat("a", MaxRoleNoteLen+1)
	m, logs := parseLogged(t,
		"@role-note\tpl\towner\tCreates projects and manages their own boards.",
		"pl\tuser\tUser\tpl.{$DOMAIN}",
		"pl\towner\tOwner\tpl.{$DOMAIN}",
		"pl\tadmin\tAdministrator\tpl.{$DOMAIN}",
		"pl\temergency\tEmergency\tpl.{$DOMAIN}",
		"@card-role\tpl\temergency",
		"@path\tpl\t*\tuser",
		"@role-note\tpl\towner\tA second note.",
		"@role-note\tpl\tadmin\t"+long,
		"@role-note\tpl\tadmin\tBad\u0007bell",
		"@role-note\tpl\tadmin\tHidden\u200bjoin",
		"@role-note\tpl\tadmin\tLine\u2028break",
		"@role-note\tpl\tadmin\tPara\u2029break",
		"@role-note\tpl\tadmin\tBad \xff byte",
		"@role-note\tpl\tadmin\t   ",
		"@role-note\tpl\temergency\tA card role's note is never shown.",
		"@role-note\tpl\tghost\tNo such role.",
		"@role-note\tpl\tuser\t"+strings.Repeat("é", MaxRoleNoteLen),
	)
	a := m.Apps["pl"]
	if a == nil {
		t.Fatal("app missing")
	}
	if got := a.RoleNotes["owner"]; got != "Creates projects and manages their own boards." {
		t.Errorf("owner note = %q", got)
	}
	if _, ok := a.RoleNotes["admin"]; ok {
		t.Errorf("a malformed note was kept: %q", a.RoleNotes["admin"])
	}
	if got := a.RoleNotes["user"]; got != strings.Repeat("é", MaxRoleNoteLen) {
		t.Error("a note of exactly the limit in characters was refused")
	}
	if _, ok := a.RoleNotes["emergency"]; ok {
		t.Error("a card role's note was kept, though no page shows it")
	}
	if len(logs) != 10 {
		t.Errorf("logged %d lines, want 10 (a duplicate, too long, a control character, a format character, U+2028, U+2029, invalid UTF-8, blank, a card role, an undeclared role): %q", len(logs), logs)
	}
}

// The @contract line declares the guard contract of the catalogue the
// manifest was rendered beside. It names no app, may stand anywhere, and is
// read once: a manifest without one declares 0, a malformed line is logged
// and skipped, and every line after the first, valid or not, is logged and
// skipped.
func TestManifestGuardContract(t *testing.T) {
	const app = "pl\tuser\tUser\tpl.{$DOMAIN}"
	for _, c := range []struct {
		name  string
		lines []string
		want  int
		logs  int
	}{
		{"first", []string{"@contract\t1", app}, 1, 0},
		{"last", []string{app, "@contract\t3"}, 3, 0},
		{"none", []string{app}, 0, 0},
		{"a second line", []string{"@contract\t2", app, "@contract\t1"}, 2, 1},
		{"a valid line after a malformed one", []string{"@contract\tone", app, "@contract\t1"}, 0, 2},
		{"zero", []string{"@contract\t0", app}, 0, 1},
		{"negative", []string{"@contract\t-1", app}, 0, 1},
		{"a word", []string{"@contract\tone", app}, 0, 1},
		{"a leading zero", []string{"@contract\t01", app}, 0, 1},
		{"too large", []string{"@contract\t1001", app}, 0, 1},
		{"no number", []string{"@contract", app}, 0, 1},
		{"an app named", []string{"@contract\tpl\t1", app}, 0, 1},
	} {
		m, logs := parseLogged(t, c.lines...)
		if m.Contract != c.want || len(logs) != c.logs {
			t.Errorf("%s: contract %d with logs %q, want %d with %d logs", c.name, m.Contract, logs, c.want, c.logs)
		}
		if m.Apps["pl"] == nil {
			t.Errorf("%s: the app was lost", c.name)
		}
	}
}

// A file grants a reader by the copy and the configured address, never
// another copy's grant. Without lines the caller still uses legacy roles.
func TestNetworkGrantLines(t *testing.T) {
	const base = "alpha\tuser\tUser\talpha.{$DOMAIN}\nbeta\tuser\tUser\tbeta.{$DOMAIN}\ngamma\tuser\tUser\tgamma.{$DOMAIN}\n"
	m := ParseManifest(strings.NewReader(base), "example.com", nil)
	if m.NetworkGrants {
		t.Fatal("unexpected file grant mode without any grant line")
	}
	m = ParseManifest(strings.NewReader(base+"@network-grant\talpha\there,far\n@network-grant\tbeta\t\n"), "example.com", nil)
	if len(m.Problems) != 0 || !m.NetworkGrants {
		t.Fatalf("well-formed grant lines: problems %q, grant mode %t", m.Problems, m.NetworkGrants)
	}
	addr := netip.MustParseAddr("192.0.2.42")
	for _, k := range []struct {
		app, net string
		want     bool
	}{
		{"alpha", "here", true}, {"alpha", "far", true}, {"alpha", "dock", false},
		{"beta", "here", false}, {"gamma", "far", false}, {"ghost", "far", false},
	} {
		nets := map[string][]netip.Prefix{k.net: {netip.MustParsePrefix("192.0.2.0/24")}}
		if got := m.Apps[k.app].GrantsAddress(addr, nets); got != k.want {
			t.Errorf("%s from %s: %v, want %v", k.app, k.net, got, k.want)
		}
	}
}

// A @network-grant line that cannot be applied stops the gateway starting,
// and switches the grants on all the same: a manifest whose every grant
// line is bad grants no network, rather than every network to every app.
func TestBadNetworkGrantLinesStopTheStart(t *testing.T) {
	const base = "alpha\tuser\tUser\talpha.{$DOMAIN}\nbeta\tuser\tUser\tbeta.{$DOMAIN}\n"
	for name, lines := range map[string]string{
		"leading byte order mark": "\ufeff@network-grant\talpha\tward\n",
		"zero-width prefix":       "\u200b@network-grant\talpha\tward\n",
		"plural":                  "@network-grants\talpha\tward\n",
		"underscore":              "@network_grant\talpha\tward\n",
		"unicode hyphen":          "@network\u2010grant\talpha\tward\n",
		"nonbreaking space":       "@network-grant\u00a0\talpha\tward\n",
		"trailing field":          "@network-grant\talpha\tward\t\n",
		"nul in network":          "@network-grant\talpha\tward\x00\n",
		"no list field":           "@network-grant\talpha\n",
		"spaces for tabs":         "@network-grant alpha far\n",
		"indented":                "  @network-grant\talpha\tfar\n",
		"first tab":               "\t@network-grant\talpha\tfar\n",
		"wrong case":              "@Network-Grant\talpha\tfar\n",
		"space after keyword":     "@network-grant \talpha\tfar\n",
		"unknown syntax":          "@network-grant\talpha\tfar,bad!\n",
		"empty item":              "@network-grant\talpha\tfar,,dock\n",
		"duplicate":               "@network-grant\talpha\tfar,far\n",
		"spaces":                  "@network-grant\talpha\tfar, dock\n",
		"first character":         "@network-grant\talpha\t-ward\n",
		"uppercase":               "@network-grant\talpha\tWard\n",
		"non-ASCII case folding":  "@network-grant\talpha\tKiosk\n",
		"too long":                "@network-grant\talpha\t" + strings.Repeat("a", 65) + "\n",
		"an unknown app":          "@network-grant\tghost\tfar\n",
		"an extra field":          "@network-grant\talpha\tfar\textra\n",
		"no app":                  "@network-grant\n",
		"an app's second line":    "@network-grant\talpha\tfar\n@network-grant\talpha\tdock\n",
	} {
		m := ParseManifest(strings.NewReader(base+lines), "example.com", func(string, ...any) {})
		if len(m.Problems) == 0 {
			t.Errorf("%s: no problem, so the gateway would start", name)
		}
		if !m.NetworkGrants || len(m.Apps["beta"].Networks) != 0 {
			t.Errorf("%s: malformed grant should leave beta without any grants in file mode", name)
		}
	}
}

// The machine renderer puts all the copy's networks on one line. A valid
// list can be longer than the scanner default even though its document is
// within the platform limit. A read error must never select legacy access.
func TestNetworkGrantCompleteRead(t *testing.T) {
	const base = "alpha\tuser\tUser\talpha.{$DOMAIN}\n"
	names := make([]string, 1024)
	for i := range names {
		names[i] = fmt.Sprintf("r%063d", i)
	}
	m := ParseManifest(strings.NewReader(base+"@network-grant\talpha\t"+strings.Join(names, ",")+"\n"), "example.org", nil)
	if len(m.Problems) != 0 || !m.NetworkGrants || !reflect.DeepEqual(m.Apps["alpha"].Networks, names) {
		t.Errorf("valid long grant list was truncated, problems %v", m.Problems)
	}
	broken := io.MultiReader(strings.NewReader(base), iotest.ErrReader(io.ErrUnexpectedEOF))
	if m := ParseManifest(broken, "example.org", nil); len(m.Problems) == 0 {
		t.Error("partial read accepted as a legacy manifest")
	}
}
