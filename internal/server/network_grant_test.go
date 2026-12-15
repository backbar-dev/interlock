package server

import (
	"net/http"
	"testing"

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
