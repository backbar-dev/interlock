package server

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/internal/store"
)

// enrolStaff pairs c's staff member through a setup code from issuer, and
// returns the authenticator's key.
func enrolStaff(t *testing.T, issuer, c *client, addr string) string {
	t.Helper()
	setup := createSetupCode(t, issuer, addr)
	if rec := enterSetupCode(t, c, setup); rec.Code != http.StatusSeeOther {
		t.Fatalf("setup %d", rec.Code)
	}
	page := c.get("/totp", nil).Body.String()
	key := pendingKey(t, page)
	c.postForm("/totp/setup/confirm", url.Values{"code": {totpNow(t, key, time.Now())}, "csrf": {extractCSRF(t, page)}})
	if c.get("/verify", guardFor("canteen")).Code != http.StatusOK {
		t.Fatal("not enrolled")
	}
	return key
}

// removeStaffAuthenticator removes addr's authenticator with the form on the
// person's page, which must offer it.
func removeStaffAuthenticator(t *testing.T, issuer *client, addr string) {
	t.Helper()
	page := issuer.get(personHref(addr), nil).Body.String()
	if !strings.Contains(page, `action="/admin/totp/remove"`) {
		t.Fatal("the person's page does not offer removal of the staff authenticator")
	}
	rec := issuer.postForm("/admin/totp/remove", url.Values{"email": {addr}, "account": {"staff"}, "csrf": {extractCSRF(t, page)}})
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != personHref(addr) {
		t.Fatalf("remove = %d %q", rec.Code, rec.Header().Get("Location"))
	}
}

// requireFreshSetup: addr has no authenticator, the old key opens nothing,
// and a new setup code is issued and pairs a new authenticator.
func requireFreshSetup(t *testing.T, srv *Server, sender *captureSender, issuer *client, addr, oldKey string) {
	t.Helper()
	if _, has, err := srv.store.GetTOTPSecret(context.Background(), store.StaffTOTPKey(addr)); err != nil || has {
		t.Fatalf("staff authenticator still stored (%v)", err)
	}
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, addr, nil)
	if c.get("/verify", guardFor("canteen")).Code == http.StatusOK {
		t.Fatal("email alone opened the app")
	}
	page := c.get("/totp", nil).Body.String()
	if !strings.Contains(page, `action="/totp/setup"`) {
		t.Fatal("the door does not ask for a setup code")
	}
	if rec := stepUp(t, c, totpNow(t, oldKey, time.Now()), ""); rec.Code == http.StatusFound {
		t.Fatal("the removed authenticator passed the step")
	}
	if c.get("/verify", guardFor("canteen")).Code == http.StatusOK {
		t.Fatal("the removed authenticator opened the app")
	}
	newKey := enrolStaff(t, issuer, c, addr)
	if newKey == oldKey {
		t.Fatal("the new setup reused the old key")
	}
}

// An administrator removes a staff member's lost authenticator: the
// person's sessions end, the removal is audited and other administrators
// told, and a new setup code pairs a replacement.
func TestStaffAuthenticatorRemoveThenReplace(t *testing.T) {
	srv, sender, issuer, staff := staffAuthenticatorServer(t)
	key := enrolStaff(t, issuer, staff, pkrAmy)
	if rec := issuer.postForm("/admin/totp/code", url.Values{"email": {pkrAmy}, "account": {"staff"}, "csrf": {adminCSRF(t, issuer, "/admin/totp")}}); rec.Code != http.StatusConflict {
		t.Fatalf("setup code over an existing authenticator = %d", rec.Code)
	}
	removeStaffAuthenticator(t, issuer, pkrAmy)
	if staff.get("/verify", guardFor("canteen")).Code == http.StatusOK {
		t.Fatal("the staff session survived the removal")
	}
	if e := findAudit(auditActions(t, srv), store.AdminActionTOTPRemove); e == nil || e.Target != pkrAmy {
		t.Fatal("the removal was not audited")
	}
	requireFreshSetup(t, srv, sender, issuer, pkrAmy, key)
}

// An offboarded staff member's authenticator can still be removed, so
// re-admission requires a fresh setup.
func TestStaffAuthenticatorOffboardingThenReadmission(t *testing.T) {
	srv, sender, issuer, staff := staffAuthenticatorServer(t)
	key := enrolStaff(t, issuer, staff, pkrAmy)
	unseedStaff(t, srv)
	if srv.staffAuthenticator(context.Background(), pkrAmy) {
		t.Fatal("still staff after offboarding")
	}
	removeStaffAuthenticator(t, issuer, pkrAmy)
	seedStaff(t, srv, "example.com")
	srv.forgetRoles()
	requireFreshSetup(t, srv, sender, issuer, pkrAmy, key)
}

// A suspended staff member's authenticator can be removed, so restoring
// access requires a fresh setup.
func TestStaffAuthenticatorSuspensionThenRemoval(t *testing.T) {
	srv, sender, issuer, staff := staffAuthenticatorServer(t)
	key := enrolStaff(t, issuer, staff, pkrAmy)
	stSuspend(t, issuer, pkrAmy)
	removeStaffAuthenticator(t, issuer, pkrAmy)
	stRestore(t, issuer, pkrAmy)
	requireFreshSetup(t, srv, sender, issuer, pkrAmy, key)
}

// A staff removal reaches only the staff authenticator: an administrator's
// credential for the same address, and the scope of a stale form, are kept.
func TestStaffAuthenticatorRemoveKeepsAdminCredential(t *testing.T) {
	srv, _, issuer, staff := staffAuthenticatorServer(t)
	key := enrolStaff(t, issuer, staff, pkrAmy)
	adminSecret := provisionTOTP(t, srv, pkrAmy)
	page := issuer.get(personHref(pkrAmy), nil).Body.String()
	if rec := issuer.postForm("/admin/totp/remove", url.Values{"email": {pkrAmy}, "account": {"admin"}, "csrf": {extractCSRF(t, page)}}); rec.Code != http.StatusBadRequest {
		t.Fatalf("admin-scoped removal for a staff member = %d", rec.Code)
	}
	if got, has := storedSecret(t, srv, store.StaffTOTPKey(pkrAmy)); !has || got != key {
		t.Fatal("a refused removal changed the staff authenticator")
	}
	removeStaffAuthenticator(t, issuer, pkrAmy)
	if got, has := storedSecret(t, srv, pkrAmy); !has || got != adminSecret {
		t.Error("staff removal changed the administrator credential")
	}
}
