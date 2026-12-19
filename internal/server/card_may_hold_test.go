package server

import (
	"context"
	"html"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/backbar-dev/interlock/internal/config"
	"github.com/backbar-dev/interlock/internal/store"
)

// testHandoverManifest is what Machine writes for its example
// card-role-pages, whose oncall role is declared with card: true, together
// with the copy's /today/notes/* route for oncall (round 24, T1).
const testHandoverManifest = "handover\tuser\tUser\thandover.{$DOMAIN}\n" +
	"handover\tclinician\tClinician\thandover.{$DOMAIN}\n" +
	"handover\toncall\tOn call\thandover.{$DOMAIN}\n" +
	"@label\thandover\tTheatre handover\n" +
	"@path\thandover\t/today\toncall\n" +
	"@card-page\thandover\t/today\tToday's list\n" +
	"@card-may-hold\thandover\toncall\n" +
	"@network-grant\thandover\t\n"

// handoverGuard is the proxy's question for a route of the copy: its role,
// the readers Machine names on it and the request's method and path.
func handoverGuard(role, method, path string) map[string]string {
	h := roleGuard("handover", role)
	h["X-Auth-Readers"] = "person,card"
	h["X-Forwarded-Method"] = method
	h["X-Forwarded-Uri"] = path
	return h
}

func handoverAdmin(t *testing.T) (*Server, *captureSender, *client) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "app-roles.tsv")
	if err := os.WriteFile(path, []byte(testHandoverManifest), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, sender := testServerWith(t, func(c *config.Config) {
		c.AppRolesFile = path
		c.AdminEmails = []string{"admin@example.com"}
	})
	mustDomainGroup(t, srv, "staff", "example.com")
	mustAssign(t, srv, store.RoleAssignment{App: "handover", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	mustAssign(t, srv, store.RoleAssignment{App: "handover", Role: "clinician", Kind: store.AssignPerson, Ref: "clin@example.com", How: store.AssignedByAdmin})
	mustAssign(t, srv, store.RoleAssignment{App: "handover", Role: "oncall", Kind: store.AssignPerson, Ref: "oncall@example.com", How: store.AssignedByAdmin})
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	return srv, sender, c
}

// Round 24, T1: the oncall route, which allows POST, admits the person who
// is given oncall and refuses every holder of user or clinician.
func TestCardMayHoldRouteRefusesOtherMembers(t *testing.T) {
	srv, sender, _ := handoverAdmin(t)
	for email, want := range map[string]bool{"worker@example.com": false, "clin@example.com": false, "oncall@example.com": true} {
		c := newClient(t, srv.Handler())
		loginAs(t, c, sender, email, nil)
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			rec := c.get("/verify", handoverGuard("oncall", method, "/today/notes/1"))
			if want && (rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Remote-Roles"), "oncall")) {
				t.Errorf("%s %s on the oncall route = %d %q, want 200 with oncall", email, method, rec.Code, rec.Header().Get("Remote-Roles"))
			}
			if !want {
				wantDenied(t, email+" "+method+" on the oncall route", rec)
			}
		}
		if rec := c.get("/verify", handoverGuard("user", http.MethodGet, "/")); rec.Code != http.StatusOK {
			t.Errorf("%s on a user route = %d, want 200", email, rec.Code)
		}
	}
}

// A3: a card for a Backbar copy holds oncall, a role declared with card:
// true, and never user. Even a sole role is shown and submitted. A form
// from a previous manifest that omitted the role cannot mint an oncall card.
func TestBackbarCardHoldsTheCardRoleOnly(t *testing.T) {
	standardOnly(t)
	srv, _, admin := handoverAdmin(t)
	body := admin.get("/admin/break/new?app=handover", nil).Body.String()
	if !strings.Contains(body, `name="role.handover" value="oncall" checked`) || !strings.Contains(body, "On call") ||
		strings.Contains(body, "only gives the User role") || strings.Contains(body, "User in Theatre handover") {
		t.Error("the form must show and submit On call")
	}
	form := func(role string) url.Values {
		f := url.Values{"csrf": {csrfOf(t, admin, "/admin/break/new")}, "label": {"Theatre 3"}, "app": {"handover"},
			"page.handover": {"/today"}, "design": {strconv.FormatInt(firstDesign(t, srv).ID, 10)}}
		if role != "" {
			f.Set("role.handover", role)
		}
		return f
	}
	for _, role := range []string{"user", "clinician", ""} {
		rec := admin.postForm("/admin/break", form(role))
		if rec.Code != http.StatusBadRequest || strings.Contains(html.UnescapeString(rec.Body.String()), msgCardNoRole) {
			t.Errorf("role %q: want a refusal without offering User, got status %d", role, rec.Code)
		}
	}
	rec := admin.postForm("/admin/break", form("oncall"))
	if rec.Code != http.StatusFound {
		t.Fatalf("an oncall card: create = %d: %s", rec.Code, html.UnescapeString(rec.Body.String()))
	}
	id, _ := strconv.ParseInt(strings.TrimPrefix(rec.Header().Get("Location"), "/admin/break/"), 10, 64)
	code, _, _ := srv.store.GetBreakGlassCode(context.Background(), id)
	if code.Role != "oncall" {
		t.Fatalf("the card holds %q, want oncall", code.Role)
	}
	token, err := srv.secrets.Open(code.TokenEnc)
	if err != nil {
		t.Fatal(err)
	}
	c := newClient(t, srv.Handler())
	rec = c.scan(token)
	if rec.Code != http.StatusFound {
		t.Fatalf("scan = %d", rec.Code)
	}
	// The scan hands the card off to the copy's address, which returns it
	// to the card page.
	if loc, err := url.Parse(rec.Header().Get("Location")); err != nil || loc.Host != "handover.example.com" || loc.Query().Get("rd") != "/today" {
		t.Errorf("the scan lands on %q, want a hand-off to the card page /today", rec.Header().Get("Location"))
	}
	if rec := c.get("/verify", handoverGuard("oncall", http.MethodGet, "/today")); rec.Code != http.StatusOK || rec.Header().Get("Remote-Roles") != "oncall" {
		t.Errorf("the oncall card on its card page = %d %q, want 200 oncall", rec.Code, rec.Header().Get("Remote-Roles"))
	}
	wantDenied(t, "the oncall card on the clinician route", c.get("/verify", handoverGuard("clinician", http.MethodGet, "/lists/1")))

	// A User card left over from before the app was a Backbar copy opens
	// nothing.
	if !srv.opensNothing(store.BreakGlassCode{App: "handover", Role: store.RoleUser}) {
		t.Error("a User card for a Backbar copy opens something")
	}
}

// Review of #43: a hand-written app with @card-role lines keeps its card
// held to a GET of its card pages, with or without a @network-grant line,
// which alone does not release it. Only a copy with @card-may-hold and no
// @card-role does.
func TestCardRoleAppKeepsTheCardPageHoldWithANetworkGrant(t *testing.T) {
	standardOnly(t)
	for _, extra := range []string{"", "@network-grant\twarehouse\t\n"} {
		path := filepath.Join(t.TempDir(), "app-roles.tsv")
		if err := os.WriteFile(path, []byte(testCardRoleManifest+extra), 0o600); err != nil {
			t.Fatal(err)
		}
		srv, sender := testServerWith(t, func(c *config.Config) {
			c.AppRolesFile = path
			c.AdminEmails = []string{"admin@example.com"}
		})
		mustDomainGroup(t, srv, "staff", "example.com")
		mustAssign(t, srv, store.RoleAssignment{App: "warehouse", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
		admin := newClient(t, srv.Handler())
		loginAs(t, admin, sender, "admin@example.com", nil)
		_, token := newWarehouseCard(t, srv, admin, "Desk 7", "emergency", "/emergency/start")
		c := newClient(t, srv.Handler())
		if rec := c.scan(token); rec.Code != http.StatusFound {
			t.Fatalf("scan = %d", rec.Code)
		}
		guard := func(method, path string) map[string]string {
			h := roleGuard("warehouse", "emergency")
			h["X-Auth-Readers"] = allReaders
			h["X-Forwarded-Method"], h["X-Forwarded-Uri"] = method, path
			return h
		}
		if rec := c.get("/verify", guard(http.MethodGet, "/emergency/start")); rec.Code != http.StatusOK {
			t.Errorf("grant line %q: the card's GET of its card page = %d, want 200", extra, rec.Code)
		}
		for _, q := range [][2]string{{http.MethodPost, "/emergency/start"}, {http.MethodGet, "/emergency/records"}, {http.MethodDelete, "/emergency/records/1"}} {
			wantDenied(t, "grant line "+strconv.Quote(extra)+": the card's "+q[0]+" "+q[1], c.get("/verify", guard(q[0], q[1])))
		}
	}
}
