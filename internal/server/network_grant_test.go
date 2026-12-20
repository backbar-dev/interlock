package server

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/internal/session"
	"github.com/backbar-dev/interlock/internal/store"
)

// A network that holds an app's role admits a reader to the app only when
// the manifest grants the network to that app (A10.5, suite case 17).
func TestNetworkNeedsTheAppsGrant(t *testing.T) {
	srv, _ := rolesServer(t, "rdh=10.0.0.0/8;far=203.0.113.0/24")
	mustAssign(t, srv, store.RoleAssignment{App: "nd", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"})
	c := newClient(t, srv.Handler())
	if rec := c.get("/verify", roleGuard("nd", "")); rec.Code != http.StatusOK {
		t.Fatalf("without grant lines: %d, want the network admitted as before", rec.Code)
	}
	srv.appRoles.NetworkGrants = true
	srv.appRoles.Apps["nd"].Networks = []string{"far"}
	if rec := c.get("/verify", roleGuard("nd", "")); rec.Code != http.StatusFound || !isSignIn(rec.Header().Get("Location")) {
		t.Errorf("a network not granted to the app: %d to %q, want sign in", rec.Code, rec.Header().Get("Location"))
	}
	srv.appRoles.Apps["nd"].Networks = []string{"far", "rdh"}
	if rec := c.get("/verify", roleGuard("nd", "")); rec.Code != http.StatusOK || rec.Header().Get(headerReader) != "network" {
		t.Errorf("a granted network: %d, want the network admitted", rec.Code)
	}
}

// A3 and A10.5 give the network reader no identity or roles. A grant alone
// is sufficient, including when the role store has no entry for that network.
func TestNetworkGrantWithoutAssignment(t *testing.T) {
	srv, _ := serverWithRoles(t, "ward=10.0.0.0/8", testAppRoles+
		"@network-grant\tcanteen\tward\n@network-grant\tnd\t\n")
	c := newClient(t, srv.Handler())
	g := roleGuard("canteen", "user")
	g[headerReaders] = "person,network"
	check := func() {
		t.Helper()
		rec := c.get("/verify", g)
		if rec.Code != http.StatusOK || rec.Header().Get(headerReader) != "network" {
			t.Fatalf("granted address got %d, reader %q", rec.Code, rec.Header().Get(headerReader))
		}
		for _, name := range []string{"Remote-User", "Remote-Email", headerRoles} {
			if got := rec.Header().Values(name); len(got) != 1 || got[0] != "" {
				t.Errorf("network response %s = %q, want one empty value", name, got)
			}
		}
	}
	check()
	for _, app := range []string{"canteen", "nd", "enquiries"} {
		mustAssign(t, srv, store.RoleAssignment{App: app, Role: "user", Kind: store.AssignNetwork, Ref: "ward"})
	}
	check()
	for _, tc := range []struct{ app, role, readers string }{
		{"nd", "user", "person,network"},        // empty
		{"enquiries", "user", "person,network"}, // missing
		{"canteen", "admin", "person,network"},
		{"canteen", "user", "person"},
		{"canteen", "user", noReaders},
	} {
		h := roleGuard(tc.app, tc.role)
		h[headerReaders] = tc.readers
		if rec := c.get("/verify", h); rec.Code != http.StatusFound || !isSignIn(rec.Header().Get("Location")) {
			t.Errorf("%+v got %d, want sign in", tc, rec.Code)
		}
	}
	srv.appRoles.Apps["canteen"].Passkey = true
	if rec := c.get("/verify", g); rec.Code != http.StatusFound || !isSignIn(rec.Header().Get("Location")) {
		t.Errorf("passkey guard got %d, want sign in", rec.Code)
	}
}

func TestGrantNeverGivesAPersonANetworkRole(t *testing.T) {
	srv, _ := serverWithRoles(t, "ward=10.0.0.0/8", testAppRoles+"@network-grant\tnd\tward\n")
	mustAssign(t, srv, store.RoleAssignment{App: "nd", Role: "user", Kind: store.AssignNetwork, Ref: "ward"})
	mustAssign(t, srv, store.RoleAssignment{App: "canteen", Role: "user", Kind: store.AssignPerson, Ref: "m@partner.org", How: store.AssignedByAdmin})
	c := mintSession(t, srv, session.Identity{Email: "m@partner.org", Groups: "user", Kind: session.KindMember}, time.Hour)
	c.handOff(t, "nd.example.com")
	c.noHandoff = true
	for _, readers := range []string{"person", "person,network"} {
		g := roleGuard("nd", "user")
		g[headerReaders] = readers
		wantDenied(t, readers, c.get("/verify", g))
	}
}

// A legacy row must neither show as a role nor be revoked as a side effect
// of saving a different change. The same server must still offer Guests.
func TestAppsCannotEditFileNetworkGrants(t *testing.T) {
	standardOnly(t)
	srv, _, c := appsAdmin(t)
	srv.appRoles.NetworkGrants = true
	srv.appRoles.Apps["enquiries"].Networks = []string{"campus"}
	mustAssign(t, srv, store.RoleAssignment{App: "enquiries", Role: "user", Kind: store.AssignNetwork, Ref: "campus"})
	for _, page := range []string{"/admin/apps", "/admin/apps/enquiries", "/admin/apps/canteen"} {
		rec := c.get(page, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s got %d", page, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "network:campus") || strings.Contains(rec.Body.String(), "Campus network") {
			t.Errorf("%s still shows a network as a role holder", page)
		}
	}
	review := reviewOf(t, c, "enquiries", url.Values{"roles": {"user"}, "r.user": {"guests:"}})
	changes := changeValues(review)
	if len(changes) != 1 || changes[0] != "give|user|guests||0" {
		t.Fatalf("guest change affected a retired network role: %q", changes)
	}
	for _, tc := range []struct{ app, op string }{{"canteen", "give"}, {"enquiries", "take"}} {
		base := "/admin/apps/" + tc.app
		review = reviewOf(t, c, tc.app, url.Values{"roles": {"user"}, "r.user": {"network:campus"}})
		if got := changeValues(review); len(got) != 0 {
			t.Errorf("forged network review allowed %q", got)
		}
		r := c.postForm(base+"/save", url.Values{"csrf": {csrfOf(t, c, base)}, "c": {tc.op + "|user|network|campus|0"}})
		if r.Code != http.StatusOK || !strings.Contains(r.Body.String(), "Nothing has been changed") {
			t.Errorf("forged %s got %d", tc.op, r.Code)
		}
	}
	w, err := srv.loadRolesWorld(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	as := store.RoleAssignment{App: "canteen", Role: "user", Kind: store.AssignNetwork, Ref: "campus"}
	if srv.giveFlowRefusal(t.Context(), w, srv.appRoles.Apps["canteen"], as) == "" {
		t.Error("guided grant offered a network")
	}
	if _, err := srv.planGrant(SeedGrant{App: "canteen", Role: "user", Kind: "network", Ref: "campus"}, nil, "test"); err == nil {
		t.Error("seed offered a network")
	}
	got := assignmentsOf(t, srv)
	if _, ok := got["enquiries user network campus"]; !ok || len(got) != 1 || len(roleEvents(t, srv)) != 0 {
		t.Errorf("changed role assignments or recorded an event: %v", got)
	}
	base := "/admin/apps/enquiries"
	stale := c.postForm(base+"/edit", url.Values{"csrf": {csrfOf(t, c, base)}, "c": {"give|user|network|campus|0", changes[0]}})
	if stale.Code != http.StatusOK || strings.Contains(stale.Body.String(), "network:campus") || !strings.Contains(stale.Body.String(), `value="guests:" checked`) {
		t.Errorf("keep editing restored a stale network choice or lost Guests (status %d)", stale.Code)
	}
	rec := c.postForm(base+"/save", url.Values{"csrf": {csrfOf(t, c, base)}, "c": changes})
	got = assignmentsOf(t, srv)
	_, old := got["enquiries user network campus"]
	_, newGuests := got["enquiries user guests "]
	events := roleEvents(t, srv)
	if rec.Code != http.StatusFound || len(got) != 2 || !old || !newGuests || len(events) != 1 || events[0].Action != store.AdminActionRoleGive || events[0].Target != "enquiries:user" || events[0].Detail != "guests" {
		t.Errorf("after saving Guests, status %d, rows %v, events %v", rec.Code, got, events)
	}

}

func TestLoadAppRolesRequiresCompleteGrants(t *testing.T) {
	path := filepath.Join(t.TempDir(), "roles.tsv")
	for _, tc := range []struct {
		name, line string
		ok, grants bool
	}{
		{"no line", "", true, false},
		{"unrelated keyword", "@network-note\tward\tFor staff\n", true, false},
		{"empty field", "@network-grant\tward\t\n", true, true},
		{"CRLF", "@network-grant\tward\tcampus\r\n", true, true},
		{"misspelled", "@network-grants\tward\tcampus\n", false, false},
		{"byte order mark", "\ufeff@network-grant\tward\tcampus\n", false, false},
		{"no field", "@network-grant\tward\n", false, false},
		{"mistabbed", "@network-grant ward campus\n", false, false},
		{"partial list", "@network-grant\tward\tcampus,,bad!\n", false, false},
		{"unreadable remainder", strings.Repeat("x", 1<<20) + "\n@network-grant\tward\tcampus\n", false, false},
	} {
		if err := os.WriteFile(path, []byte("ward\tuser\tUser\tward.{$DOMAIN}\n"+tc.line), 0600); err != nil {
			t.Fatal(err)
		}
		m, err := loadAppRoles(path, "example.org", nil)
		if (err == nil) != tc.ok || (tc.ok && m.NetworkGrants != tc.grants) {
			t.Errorf("%s: file mode %t, error %v", tc.name, m.NetworkGrants, err)
		}
	}
}

// The file can make a User path reachable without giving anybody a role.
// Show that reach while editing, but never as a holder on this or another row.
func TestAppsShowNetworkReachWithoutARole(t *testing.T) {
	standardOnly(t)
	srv, _, c := appsAdmin(t)
	srv.appRoles.NetworkGrants = true
	a := srv.appRoles.Apps["enquiries"]
	a.Networks = []string{"campus"}
	a.Roles["visitor"] = "Visitor"
	a.CardRoles = map[string]bool{"visitor": true}
	a.RoleOrder = append(a.RoleOrder, "visitor")
	w, err := srv.loadRolesWorld(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	wantClosed := func(closed bool) {
		t.Helper()
		found := false
		for _, line := range closedAppLines(w) {
			if line.Item.App == a.Name {
				found = true
			}
		}
		user := srv.roleRow(w, a, "user", true, nil, nil)
		if found != closed || user.Reach.Closed != closed || len(user.Tokens) != 0 || (!closed && user.Reach.Level != holderLevel[store.AssignNetwork]) {
			t.Errorf("closed warning %t, reach %+v and %d holders, want closed %t with no holders", found, user.Reach, len(user.Tokens), closed)
		}
		if !srv.roleRow(w, a, "admin", true, nil, nil).Reach.Closed {
			t.Error("network widened the admin row")
		}
		if !srv.roleRow(w, a, "visitor", false, nil, nil).Reach.Closed {
			t.Error("network widened a card row")
		}
	}
	wantClosed(false)
	for _, path := range []string{"/admin/", "/admin/apps", "/admin/apps/enquiries"} {
		rec := c.get(path, nil)
		body := rec.Body.String()
		if rec.Code != http.StatusOK || strings.Contains(body, "Nobody can reach Fellowship enquiries.") || strings.Contains(body, `/admin/apps/enquiries">Fellowship enquiries</a>, so nobody`) {
			t.Errorf("%s shows a closed app or did not load", path)
		}
		if path == "/admin/apps/enquiries" && !strings.Contains(body, `data-role="user" data-network-level="5"`) {
			t.Error("editing will lose the network reach")
		}
	}
	a.Passkey = true
	wantClosed(true)
	a.Passkey = false
	a.Networks = []string{"missing"}
	wantClosed(true)
	a.Networks = []string{"campus"}
	mustDomainGroup(t, srv, "staff", "example.com")
	mustAssign(t, srv, store.RoleAssignment{App: a.Name, Role: "admin", Kind: store.AssignDomainGroup, Ref: "staff"})
	review := reviewOf(t, c, a.Name, url.Values{"roles": {"admin"}})
	if !strings.Contains(review, "Nobody will hold Administrator") || strings.Contains(review, "Nobody will hold User") {
		t.Error("taking the last assignment closes only the admin paths")
	}
}
