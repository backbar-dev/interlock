package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/internal/roles"
	"github.com/backbar-dev/interlock/internal/session"
	"github.com/backbar-dev/interlock/internal/store"
)

// A route's X-Auth-Readers (A10.2): a network is admitted only on a route
// that lists network, and every 2xx names a reader the route lists. A route
// that sends no X-Auth-Readers admits people only, so no network
// (revision 13, case 26).
func TestReadersHeaderLimitsANetwork(t *testing.T) {
	srv, _ := rolesServer(t, "rdh=10.0.0.0/8")
	mustAssign(t, srv, store.RoleAssignment{App: "nd", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"})
	c := newClient(t, srv.Handler())
	for readers, admitted := range map[string]bool{
		"":                    false,
		"person,network":      true,
		"Person, Network":     true,
		"person":              false,
		"person,card":         false,
		"nobody":              false,
		"person,network,card": true,
	} {
		h := roleGuard("nd", "")
		h[headerReaders] = readers
		if readers == "" {
			h[headerReaders] = noReaders
		}
		rec := c.get("/verify", h)
		switch {
		case admitted && (rec.Code != http.StatusOK || rec.Header().Get(headerReader) != "network"):
			t.Errorf("readers %q: %d, reader %q, want the network admitted", readers, rec.Code, rec.Header().Get(headerReader))
		case !admitted && (rec.Code != http.StatusFound || !isSignIn(rec.Header().Get("Location"))):
			t.Errorf("readers %q: %d to %q, want sign in", readers, rec.Code, rec.Header().Get("Location"))
		}
	}
}

// A signed-in person who holds no role of their own in an app, inside a
// network that holds the app's role, is not admitted by the network's role
// on a route whose readers leave out network (A10.5): a member at a person
// or a person-and-card route is refused as from outside the network. On a
// route that lists network, the network's role still admits them.
func TestReadersWithoutNetworkGiveAPersonNoNetworkRole(t *testing.T) {
	srv, _ := rolesServer(t, "rdh=10.0.0.0/8")
	mustAssign(t, srv, store.RoleAssignment{App: "nd", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"})
	// The member holds a role in another app only.
	mustAssign(t, srv, store.RoleAssignment{App: "canteen", Role: "user", Kind: store.AssignPerson, Ref: "m@partner.org", How: store.AssignedByAdmin})
	c := mintSession(t, srv, session.Identity{Email: "m@partner.org", Groups: "user", Kind: session.KindMember}, time.Hour)
	c.handOff(t, "nd.example.com")
	for readers, admitted := range map[string]bool{"person": false, "person,card": false, "person,network": true} {
		h := roleGuard("nd", "")
		h[headerReaders] = readers
		rec := c.get("/verify", h)
		if admitted != (rec.Code == http.StatusOK) {
			t.Errorf("readers %q: %d, roles %q, admitted %v", readers, rec.Code, rec.Header().Get("Remote-Roles"), !admitted)
		}
		if admitted {
			continue
		}
		// The answer is the one the guest gets from outside the network.
		h["X-Forwarded-For"] = "192.0.2.7"
		outside := c.get("/verify", h)
		if rec.Code != outside.Code || rec.Header().Get("Location") != outside.Header().Get("Location") {
			t.Errorf("readers %q: %d to %q, want %d to %q as from outside the network", readers, rec.Code, rec.Header().Get("Location"), outside.Code, outside.Header().Get("Location"))
		}
	}
}

// A request that carries more than one X-Auth-Readers line is refused,
// rather than judged by the lines joined.
func TestRepeatedReadersHeaderIsRefused(t *testing.T) {
	srv, sender := testServer(t)
	g := anyGuard(t, srv)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "amy@example.com", nil)
	c.handOff(t, "any.example.com")
	req := func(lines ...string) int {
		r := httptest.NewRequest(http.MethodGet, "/verify", nil)
		for k, v := range g {
			r.Header.Set(k, v)
		}
		for _, l := range lines {
			r.Header.Add(headerReaders, l)
		}
		return c.once(r).Code
	}
	if code := req("person"); code != http.StatusOK {
		t.Fatalf("one line: %d", code)
	}
	if code := req("person", "person"); code == http.StatusOK {
		t.Error("a request with two X-Auth-Readers lines was admitted")
	}
}

// A person on a route that lists only network or card is sent to sign in,
// and on a route that lists person is admitted as a person.
func TestReadersHeaderLimitsAPerson(t *testing.T) {
	srv, sender := testServer(t)
	g := anyGuard(t, srv)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "amy@example.com", nil)
	c.handOff(t, "any.example.com")
	for readers, admitted := range map[string]bool{"": true, "person": true, "network,person": true, "network,card": false} {
		h := map[string]string{}
		for k, v := range g {
			h[k] = v
		}
		// No header admits people only, a person among them.
		h[headerReaders] = readers
		if readers == "" {
			h[headerReaders] = noReaders
		}
		rec := c.get("/verify", h)
		if admitted != (rec.Code == http.StatusOK) || (admitted && rec.Header().Get(headerReader) != "person") {
			t.Errorf("readers %q: %d, reader %q", readers, rec.Code, rec.Header().Get(headerReader))
		}
	}
}

// On a route that names its readers, a card is admitted only by a GET of
// one of its app's card pages, the path matched exactly (A10.5), and only
// when the route lists card. A card that the route does not admit is
// refused rather than sent to sign in, which would send it round the
// hand-off for ever. A guard that names no readers admits no card at all.
func TestCardOpensOnlyItsCardPages(t *testing.T) {
	// Standard build only: cards are scanned at the admin pages' door, which
	// the demonstration build does not route.
	standardOnly(t)
	srv, _ := testServer(t)
	testGuardApp(t, srv, "ward")
	srv.appRoles.Apps["ward"].CardPages = []roles.CardPage{{Path: "/board", Label: "Board"}}
	card := newClient(t, srv.Handler())
	card.scan(mintCardAs(t, srv, "Ward", "ward", "user"))
	card.handOff(t, "ward.example.com")
	ask := func(method, uri, readers string) *http.Response {
		h := guardFor("ward")
		h["X-Forwarded-Method"] = method
		h["X-Forwarded-Uri"] = uri
		h[headerReaders] = readers
		if readers == "" {
			h[headerReaders] = noReaders
		}
		return card.get("/verify", h).Result()
	}
	if res := ask("GET", "/board", "person,card"); res.StatusCode != http.StatusOK || res.Header.Get(headerReader) != "card" {
		t.Fatalf("GET /board: %d, reader %q, want the card admitted", res.StatusCode, res.Header.Get(headerReader))
	}
	if res := ask("GET", "/board?x=1", "person,card"); res.StatusCode != http.StatusOK {
		t.Errorf("GET /board?x=1: %d, want the card admitted", res.StatusCode)
	}
	// A guard that names no readers admits people only, so no card, not
	// even at a card page (revision 13, case 26).
	if res := ask("GET", "/board", ""); res.StatusCode == http.StatusOK {
		t.Error("a guard that names no readers admitted a card at a card page")
	}
	// The catalogue's role gate names every kind, and the app's card pages
	// still hold the card.
	if res := ask("GET", "/elsewhere", allReaders); res.StatusCode == http.StatusOK {
		t.Error("a route that names every kind admitted a card away from its app's card pages")
	}
	for _, k := range [][3]string{
		{"POST", "/board", "card"}, {"HEAD", "/board", "card"}, {"GET", "/board/", "card"}, {"GET", "/Board", "card"},
		{"GET", "/board/x", "card"}, {"GET", "/", "person,card"}, {"GET", "/%62oard", "card"},
	} {
		if res := ask(k[0], k[1], k[2]); res.StatusCode == http.StatusOK {
			t.Errorf("%s %s: admitted a card", k[0], k[1])
		}
	}
	if res := ask("GET", "/board", "person,network"); res.StatusCode == http.StatusOK {
		t.Errorf("a route without card admitted a card")
	}
}
