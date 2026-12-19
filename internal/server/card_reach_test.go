package server

import (
	"context"
	"strings"
	"testing"

	"github.com/backbar-dev/interlock/internal/store"
)

func TestCardRowsMatchCopyAfterSwitch(t *testing.T) {
	standardOnly(t)
	srv, _, c := cardRolesAdmin(t, "")
	newWarehouseCard(t, srv, c, "Front desk", store.RoleUser, "/home")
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
