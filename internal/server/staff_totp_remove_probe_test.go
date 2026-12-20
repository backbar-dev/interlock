package server

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/internal/store"
)

// Probe: an administrator's Remove does not reach a staff authenticator.
func TestProbeStaffAuthenticatorRemove(t *testing.T) {
	srv, _, issuer, staff := staffAuthenticatorServer(t)
	ctx := context.Background()
	setup := createSetupCode(t, issuer, pkrAmy)
	if rec := enterSetupCode(t, staff, setup); rec.Code != http.StatusSeeOther {
		t.Fatalf("setup %d", rec.Code)
	}
	page := staff.get("/totp", nil).Body.String()
	key := pendingKey(t, page)
	staff.postForm("/totp/setup/confirm", url.Values{"code": {totpNow(t, key, time.Now())}, "csrf": {extractCSRF(t, page)}})
	if staff.get("/verify", guardFor("canteen")).Code != http.StatusOK {
		t.Fatal("not enrolled")
	}
	issuer.postForm("/admin/totp/remove", url.Values{"email": {pkrAmy}, "csrf": {adminCSRF(t, issuer, "/admin/totp")}})
	_, has, _ := srv.store.GetTOTPSecret(ctx, store.StaffTOTPKey(pkrAmy))
	t.Logf("staff secret after Remove: %v; session still opens app: %d", has, staff.get("/verify", guardFor("canteen")).Code)
	rec := issuer.postForm("/admin/totp/code", url.Values{"email": {pkrAmy}, "csrf": {adminCSRF(t, issuer, "/admin/totp")}})
	t.Logf("new setup code after Remove: status %d", rec.Code)
	if has {
		t.Error("FINDING: Remove left the staff authenticator in place")
	}
}
