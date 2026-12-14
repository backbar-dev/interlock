package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Teams have been removed from Backbar. Either build refuses to start on a
// manifest that still declares @team or @tenant, at start and at // retired-term-ok
// -check-config, with a message that says so and says what to do instead.
// A manifest without one is loaded.
func TestGatewayRefusesATeamManifest(t *testing.T) {
	dir := t.TempDir()
	without := filepath.Join(dir, "without.tsv")
	if err := os.WriteFile(without, []byte("canteen\tuser\tUser\tcanteen.{$DOMAIN}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, kw := range []string{"@team", "@tenant"} { // retired-term-ok
		with := filepath.Join(dir, "with"+kw[1:]+".tsv")
		if err := os.WriteFile(with, []byte("canteen\tuser\tUser\tcanteen.{$DOMAIN}\nledger\tuser\tUser\tledger.{$DOMAIN}\n"+kw+"\tledger\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		want := "teams have been removed from Backbar, so delete the " + kw + " line and run a separate copy of the app for each group that needs its own records"
		if _, err := loadAppRoles(with, "example.com", nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("start with %s: %v, want a refusal saying %q", kw, err, want)
		}
		if _, err := CheckManifest(with, "example.com", nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("-check-config with %s: %v, want a refusal saying %q", kw, err, want)
		}
	}
	if _, err := loadAppRoles(without, "example.com", nil); err != nil {
		t.Errorf("start without a team line: %v", err)
	}
}
