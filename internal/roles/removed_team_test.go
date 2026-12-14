package roles

import (
	"slices"
	"strings"
	"testing"
)

// Teams have been removed from Backbar. A manifest that still carries a
// @team line, or a @tenant line, its older name, however spaced or cased, // retired-term-ok
// is refused with a problem that says so and says what to do instead, and
// the app's other lines are read as before.
func TestManifestRefusesATeamLine(t *testing.T) {
	const want = "teams have been removed from Backbar, so delete the %s line and run a separate copy of the app for each group that needs its own records"
	for _, c := range []struct{ line, keyword string }{
		{"@team\tledger", "@team"},
		{"@tenant\tledger", "@tenant"}, // retired-term-ok
		{"  @TEAM  ledger", "@team"},
		{"@Tenant ledger", "@tenant"}, // retired-term-ok
		{"@team", "@team"},
	} {
		m, logs := parseLogged(t,
			"ledger\tuser\tUser\tledger.{$DOMAIN}",
			c.line,
			"ledger\teditor\tEditor\tledger.{$DOMAIN}",
		)
		if len(m.Problems) != 1 {
			t.Errorf("%q: problems %q, want one", c.line, m.Problems)
			continue
		}
		msg := "line 2: " + strings.Replace(want, "%s", c.keyword, 1)
		if m.Problems[0] != msg {
			t.Errorf("%q: problem %q, want %q", c.line, m.Problems[0], msg)
		}
		if len(logs) != 1 || !strings.Contains(logs[0], msg) {
			t.Errorf("%q: logs %q, want the problem logged once", c.line, logs)
		}
		if a := m.Apps["ledger"]; a == nil || !m.Has("ledger", "editor") {
			t.Errorf("%q: the app's role lines were not read", c.line)
		}
	}
	// A word that merely starts the same is an unknown keyword, logged and
	// skipped as any other, and refuses nothing.
	m, _ := parseLogged(t, "ledger\tuser\tUser\tledger.{$DOMAIN}", "@teams\tledger")
	if len(m.Problems) != 0 {
		t.Errorf("@teams: problems %q, want none", m.Problems)
	}
}

// The manifest names each app on a refused line once, in file order, so
// that the refusal can say what takes effect in it.
func TestManifestNamesTheAppsOfRefusedTeamLines(t *testing.T) {
	m, _ := parseLogged(t, "ledger\tuser\tUser\tledger.{$DOMAIN}", "@team\tledger", "@tenant\tledger", "@team\tvault", "@team") // retired-term-ok
	if want := []string{"ledger", "vault"}; !slices.Equal(m.RemovedTeamApps, want) {
		t.Errorf("RemovedTeamApps = %q, want %q", m.RemovedTeamApps, want)
	}
}
