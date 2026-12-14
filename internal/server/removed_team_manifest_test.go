package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/internal/config"
	"github.com/backbar-dev/interlock/internal/store"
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

// The refusal names, for the app on the team line, everything an earlier
// release kept from taking effect in it: the roles given across the app,
// its open invitations, the groups whose members it may read, and its card
// lines, so that a sysadmin can review them before deleting the line. An
// app on a team line that holds nothing is said to hold nothing.
func TestTeamRefusalNamesTheDormantGrants(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "auth.db")
	st, err := store.OpenSQLite(db)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now()
	if err := st.CreateGroupOfKind(ctx, "staff", "Staff", store.GroupKindDomain); err != nil {
		t.Fatal(err)
	}
	if err := st.ApplyRoleChanges(ctx, []store.RoleAssignment{
		{App: "ledger", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"},
		{App: "ledger", Role: "admin", Kind: store.AssignPerson, Ref: "jo@example.com", How: store.AssignedByAdmin},
	}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateInvitations(ctx, []store.Invitation{{Email: "sam@example.org", App: "ledger", Role: "user", TokenHash: "h1",
		CreatedAt: now, SentAt: now, ExpiresAt: now.Add(time.Hour)}}, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateGroup(ctx, "nurses", "Nurses"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ApproveMemberReader(ctx, "ledger", "nurses", "boss@example.com", now); err != nil {
		t.Fatal(err)
	}
	st.Close()
	manifest := filepath.Join(dir, "app-roles.tsv")
	body := "ledger\tuser\tUser\tledger.{$DOMAIN}\nledger\tadmin\tAdmin\tledger.{$DOMAIN}\nledger\temergency\tEmergency\tledger.{$DOMAIN}\n" +
		"@card-role\tledger\temergency\n@path\tledger\t/emergency\temergency\n@card-page\tledger\t/emergency\tEmergency\n" +
		"vault\tuser\tUser\tvault.{$DOMAIN}\n@team\tledger\n@tenant\tvault\n" // retired-term-ok
	if err := os.WriteFile(manifest, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{AppRolesFile: manifest, Domain: "example.com", SQLitePath: db}
	err = PreflightManifest(cfg)
	if err == nil {
		t.Fatal("the manifest was not refused")
	}
	for _, want := range []string{
		"2 roles given across the app (admin, to person jo@example.com; user, to domain_group staff)",
		"1 open invitation (sam@example.org, as user)",
		"1 group whose members the app may read (nurses)",
		"1 @card-role line (emergency)",
		"1 @card-page line (/emergency)",
		"Review them on /admin/apps/ledger before deleting the line.",
		"Nothing is held across the whole of vault",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not say %q:\n%v", want, err)
		}
	}
}
