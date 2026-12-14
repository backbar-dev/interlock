package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/backbar-dev/interlock/internal/store"
)

// noteKeys are the claim keys of a note, raw, so that a missing key differs
// from an empty one.
func noteKeys(t *testing.T, what, tok string) map[string]json.RawMessage {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("%s: not a compact JWS", what)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]json.RawMessage{}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// noTeamIn fails when either note of an admitted answer carries a team or
// tenant claim, or the answer sends a Remote-Team or Remote-Tenant header. // retired-term-ok
func noTeamIn(t *testing.T, what string, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("%s: status %d, want 200", what, rec.Code)
	}
	for _, h := range []string{"Remote-Assertion", "Remote-Assertion-ML-DSA-87"} {
		toks := rec.Result().Header.Values(h)
		if len(toks) != 1 || toks[0] == "" {
			t.Fatalf("%s: %d %s headers", what, len(toks), h)
		}
		for k, v := range noteKeys(t, what, toks[0]) {
			if lk := strings.ToLower(k); strings.Contains(lk, "team") || strings.Contains(lk, "tenant") { // retired-term-ok
				t.Errorf("%s: %s carries the claim %s %s", what, h, k, v)
			}
		}
	}
	for _, h := range []string{"Remote-Team", "Remote-Tenant"} { // retired-term-ok
		if v := rec.Result().Header.Values(h); len(v) != 0 {
			t.Errorf("%s: the answer sends %s %q", what, h, v)
		}
	}
}

// Teams have been removed from Backbar: the signed identity /verify hands an
// app carries the user, email and roles and no team or tenant claim, for // retired-term-ok
// every kind of admission, and nothing a client sends (a header, a query or
// a cookie) adds one.
func TestSignedIdentityCarriesNoTeamOrTenant(t *testing.T) { // retired-term-ok
	srv, sender := rolesServer(t, "rdh=10.0.0.0/8")
	withSigner(t, srv)
	withMLDSASigner(t, srv)
	mustDomainGroup(t, srv, "staff", "example.com")
	mustAssign(t, srv, store.RoleAssignment{App: "canteen", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	mustAssign(t, srv, store.RoleAssignment{App: "nd", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"})
	fixedClock(srv)

	anon := newClient(t, srv.Handler())
	noTeamIn(t, "a network reader", anon.get("/verify", roleGuard("nd", "")))

	p := newClient(t, srv.Handler())
	loginAs(t, p, sender, "user@example.com", nil)
	noTeamIn(t, "a person", p.get("/verify", roleGuard("canteen", "")))

	forged := roleGuard("canteen", "")
	for _, h := range []string{"Remote-Team", "Remote-Tenant", "X-Remote-Team", "Team", "Tenant"} { // retired-term-ok
		forged[h] = "wforged"
	}
	forged["X-Forwarded-Uri"] = "/?team=wforged&tenant=wforged" // retired-term-ok
	noTeamIn(t, "a person with forged team headers and query", p.get("/verify", forged))
	p.cookies["team"] = &http.Cookie{Name: "team", Value: "wforged"}
	p.cookies["tenant"] = &http.Cookie{Name: "tenant", Value: "wforged"}                            // retired-term-ok
	noTeamIn(t, "a person with team cookies", p.get("/verify?team=wforged&tenant=wforged", forged)) // retired-term-ok
}
