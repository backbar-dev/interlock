package server

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/backbar-dev/interlock/internal/store"
)

func TestCardRowsMatchCopyAfterSwitch(t *testing.T) {
	standardOnly(t)
	srv, _, c := cardRolesAdmin(t, "")
	old, _ := newWarehouseCard(t, srv, c, "Front desk", store.RoleUser, "/home")
	newWarehouseCard(t, srv, c, "Desk 11", "emergency", "/emergency/start")
	a := srv.appRoles.Apps["warehouse"]
	// A copy carries a grant even with no networks. Its old User card
	// opens nothing. Its dedicated card role excludes the staff group.
	a.Networks = []string{}
	srv.appRoles.NetworkGrants = true
	world, err := srv.loadRolesWorld(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(world.cardsFor(a.Name, store.RoleUser)) != 0 {
		t.Error("the overview still counts the old User card")
	}
	for role, want := range map[string]int{"user": 3, "emergency": 1, "drills": 0} {
		row := srv.roleRow(world, a, role, true, nil, nil)
		if row.Widen != (role == store.RoleUser) {
			t.Errorf("unexpected preview reach for %s", role)
		}
		if got := row.Reach.level(); got != want {
			t.Errorf("%s reach = %d, want %d", role, got, want)
		}
	}
	if got := roleDescription(a, store.RoleUser); !strings.Contains(got, "Emergency") || !strings.Contains(got, "Drills") {
		t.Errorf("User description omits the card-only paths: %q", got)
	}
	if href := srv.picker(world, a, store.RoleUser, nil, nil).CardHref; href != "" {
		t.Error("offered a card for User after the switch")
	}
	path := fmt.Sprintf("/admin/break/%d", old.ID)
	if !searchHas(searchFind(searchJSON(t, c, old.Label), searchCards), old.Label, msgSearchCardNone, path) {
		t.Error("search still shows the old card as opening Warehouse")
	}
	body := c.get(path, nil).Body.String()
	if !strings.Contains(body, "This card opens nothing.") || !strings.Contains(body, "Withdraw the card") ||
		strings.Contains(body, "Warehouse home") || strings.Contains(body, "Download the PDF") || strings.Contains(body, "as a user") {
		t.Error("the old card must offer withdrawal without a landing page or PDF")
	}
	for _, file := range []string{"/pdf", "/qr.png", "/card.svg"} {
		if got := c.get(path+file, nil).Code; got != http.StatusNotFound {
			t.Errorf("old card %s = %d", file, got)
		}
	}
}

func TestCardPickerOffersOnlyDeclaredRoles(t *testing.T) {
	standardOnly(t)
	srv, _, _ := handoverAdmin(t)
	world, err := srv.loadRolesWorld(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	a := srv.appRoles.Apps["handover"]
	for _, role := range []string{"user", "clinician", "oncall"} {
		href := srv.picker(world, a, role, nil, nil).CardHref
		if (role == "oncall") != (href != "") || (href != "" && !strings.Contains(href, "role=oncall")) {
			t.Errorf("%s card link = %q", role, href)
		}
	}
}

func TestCardLandingChoices(t *testing.T) {
	standardOnly(t)
	srv, _, c := cardRolesAdmin(t, "")
	card, _ := newWarehouseCard(t, srv, c, "Desk", "emergency", "/emergency/start")
	if err := removeRoleAssignment(context.Background(), srv.store, "warehouse", "user", store.AssignDomainGroup, "staff"); err != nil {
		t.Fatal(err)
	}
	a := srv.appRoles.Apps["warehouse"]
	a.Networks = []string{}
	srv.appRoles.NetworkGrants = true
	srv.forgetRoles()
	form := func() string { return c.get("/admin/break/new?app=warehouse", nil).Body.String() }
	body := form()
	if !strings.Contains(body, "One card already") || strings.Contains(body, `class="reach closed"`) || strings.Contains(body, `value="/home"`) {
		t.Error("the picker should count Emergency and leave out the unreachable User page")
	}
	pages, hosts := a.CardPages, a.Hosts
	blocked := func(page string) {
		t.Helper()
		view := form()
		if cardLink(a, "emergency") != "" || strings.Contains(c.get("/admin/break", nil).Body.String(), "New card for Warehouse") ||
			!strings.Contains(view, `name="app" value="warehouse" data-label="Warehouse" disabled`) || strings.Contains(view, `name="page.warehouse"`) {
			t.Error("a card with no landing page was offered")
		}
		if got := c.postForm("/admin/break", cardForm(t, srv, c, "Blocked", "emergency", page)).Code; got != http.StatusBadRequest {
			t.Errorf("blocked create = %d", got)
		}
	}
	a.CardPages = pages[2:] // Only the User page remains.
	blocked("/home")
	a.CardPages, a.Hosts = pages, nil
	blocked("/emergency/start")
	a.Hosts, a.SecondFactor = hosts, true
	blocked("/emergency/start")
	w, err := srv.loadRolesWorld(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !srv.opensNothing(card) || len(w.cardsFor(a.Name, card.Role)) != 0 {
		t.Error("a personal factor blocks even a previously issued card")
	}
}

func TestSharedRolePendingReach(t *testing.T) {
	standardOnly(t)
	srv, _, _ := handoverAdmin(t)
	w, err := srv.loadRolesWorld(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	a := w.m.Apps["handover"]
	for _, as := range []store.RoleAssignment{
		{App: a.Name, Role: "oncall", Kind: store.AssignDomainGroup, Ref: "staff"},
		{App: a.Name, Role: "oncall", Kind: store.AssignPerson, Ref: "oncall@example.com"},
	} {
		for _, give := range []bool{true, false} {
			w.as = nil
			want := holderLevel[as.Kind]
			if !give {
				w.as, want = []store.RoleAssignment{as}, 0
			}
			p := pendingOf([]roleChange{{Give: give, A: as}})
			for _, row := range srv.appPage(w, a, p).Block.Rows {
				if row.Role == "clinician" {
					continue
				}
				if got := row.Reach.level(); got != want {
					t.Errorf("give %t %s: %s reach = %d, want %d", give, as.Kind, row.Role, got, want)
				}
				if !give && row.Role == as.Role && as.Kind == store.AssignPerson && (len(row.Tokens) != 1 || row.Tokens[0].Pending != "take" || row.Tokens[0].Level != 2) {
					t.Error("only the removal toggle should restore the last person's reach on undo")
				}
			}
		}
	}
}
