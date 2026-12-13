package server

// Second independent review of the @require passkey rule and the setup code
// (design-docs/proposals/verified-passkeys.md). Each test drives the real
// handlers and asserts a property from the design, not from the code.

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/internal/config"
	"github.com/backbar-dev/interlock/internal/passkey/passkeytest"
	"github.com/backbar-dev/interlock/internal/store"
)

// Design, "Settled by the owner": a role given to guests does not count at
// an app that requires a passkey, and the gateway leaves the grant out. A
// guests grant on such an app must not by itself open guest sign-in on the
// app's host, since no guest it lets in can be admitted by it. The control
// is the same grant on an app without the condition.
//
// EXPECTED TO FAIL against the change under review: guestsHold
// (app_roles_signin.go) counts the guests grant with roles.Held and no
// passkey filter, so openToGuests opens the host.
func TestPkReview2GuestsGrantDoesNotOpenGuestSignInAtAPasskeyApp(t *testing.T) {
	srv, _ := pkrServer(t)
	testGuardApp(t, srv, "plain")
	mustAssign(t, srv, store.RoleAssignment{App: "plain", Role: "user", Kind: store.AssignGuests})
	mustAssign(t, srv, store.RoleAssignment{App: "vault", Role: "user", Kind: store.AssignGuests})
	ctx := context.Background()
	if !srv.openToGuests(ctx, "plain.example.com") {
		t.Fatal("control: a guests grant on an app without the condition did not open guest sign-in")
	}
	if srv.openToGuests(ctx, "vault.example.com") {
		t.Error("a guests grant on an app that requires a passkey opened guest sign-in on its host, although the grant does not count there")
	}
}

// Design, point 4: the setup code does not stand in for an administrator's
// second factor. Driven end to end: an administrator who has not passed the
// second factor is given no setup challenge, no attempt is counted and the
// code is not spent; once the second factor is passed the code makes an
// approved, admin-grade passkey.
func TestPkReview2AdminSetupCodeNeedsTheSecondFactorEndToEnd(t *testing.T) {
	standardOnly(t)
	srv, sender := pkServer(t, func(c *config.Config) { c.TOTPEnabled = true })
	testGuardApp(t, srv, "vault")
	srv.appRoles.Apps["vault"].Passkey = true
	const admin = "admin@example.com"
	secret := provisionTOTP(t, srv, admin)
	start := time.Now()
	srv.now = func() time.Time { return start }
	ctx := context.Background()

	c := newClient(t, srv.Handler())
	phoneSignIn(t, c, sender, admin)
	pkrSaveCode(t, srv, admin, pkrCode)
	rec := pkrEnterCode(t, c, pkrCode)
	if strings.Contains(rec.Body.String(), msgPkSetupReady) || strings.Contains(rec.Body.String(), "data-challenge") {
		t.Fatalf("an administrator without the second factor was given a setup challenge: %d", rec.Code)
	}
	if _, ok, _ := srv.store.GetPasskeySetupCode(ctx, admin); !ok {
		t.Fatal("the refused step spent the administrator's setup code")
	}
	if all, _ := pkrVerified(t, srv, admin); all != 0 {
		t.Fatalf("%d passkeys stored", all)
	}

	// With the second factor passed, the code makes an approved,
	// admin-grade passkey.
	if r := stepUp(t, c, totpNow(t, secret, start), "https://vault.example.com/"); r.Code != http.StatusFound && r.Code != http.StatusOK {
		t.Fatalf("step up: %d", r.Code)
	}
	rec = pkrEnterCode(t, c, pkrCode)
	if !strings.Contains(rec.Body.String(), msgPkSetupReady) {
		t.Fatalf("an administrator with the second factor was refused the setup code: %d", rec.Code)
	}
	if r := register(t, c, passkeytest.New(), rec.Body.String(), nil); r.Code != http.StatusOK {
		t.Fatalf("register: %d", r.Code)
	}
	list, _ := srv.store.ListPasskeys(ctx, admin)
	if len(list) != 1 || !list[0].Verified || !list[0].AdminGrade {
		t.Fatalf("administrator's passkey after the setup code: %+v", list)
	}
}

// The second factor lapses between the page and the registration: nothing
// is stored and the code is not spent.
func TestPkReview2AdminStepLapsingMidwayStoresNothing(t *testing.T) {
	standardOnly(t)
	srv, sender := pkServer(t, func(c *config.Config) {
		c.TOTPEnabled = true
		// A session long enough to outlive the second factor.
		c.SessionTTL, c.SessionRememberTTL, c.SessionMaxAge = 24*time.Hour, 24*time.Hour, 48*time.Hour
	})
	testGuardApp(t, srv, "vault")
	srv.appRoles.Apps["vault"].Passkey = true
	const admin = "admin@example.com"
	secret := provisionTOTP(t, srv, admin)
	start := time.Now()
	srv.now = func() time.Time { return start }
	ctx := context.Background()

	c := newClient(t, srv.Handler())
	phoneSignIn(t, c, sender, admin)
	if r := stepUp(t, c, totpNow(t, secret, start), "https://vault.example.com/"); r.Code != http.StatusFound && r.Code != http.StatusOK {
		t.Fatalf("step up: %d", r.Code)
	}
	pkrSaveCode(t, srv, admin, pkrCode)
	// The code is entered a minute before the second factor lapses, and
	// the passkey is made two minutes later, inside the challenge's life.
	entered := start.Add(adminStepMaxAge - time.Minute)
	srv.now = func() time.Time { return entered }
	rec := pkrEnterCode(t, c, pkrCode)
	if !strings.Contains(rec.Body.String(), msgPkSetupReady) {
		t.Fatalf("setup code refused while the second factor was still fresh: %d", rec.Code)
	}
	srv.now = func() time.Time { return entered.Add(2 * time.Minute) }
	if 2*time.Minute >= passkeyChallengeTTL {
		t.Fatal("the challenge would expire first; the test proves nothing")
	}
	register(t, c, passkeytest.New(), rec.Body.String(), nil)
	if _, ok, _ := srv.store.GetPasskeySetupCode(ctx, admin); !ok {
		t.Error("the code was spent although the second factor had lapsed")
	}
	if all, _ := pkrVerified(t, srv, admin); all != 0 {
		t.Fatalf("%d passkeys stored after the second factor lapsed", all)
	}
}

// Design: "While no app is marked, no page changes, no handler answers, and
// no passkey is stored as verified." A pending code from an earlier marking
// changes nothing for a session that is not recent: no form, a 404 for the
// handler, and no ceremony.
func TestPkReview2NothingAnswersWhileNoAppIsMarked(t *testing.T) {
	standardOnly(t)
	srv, sender := pkServer(t, nil)
	testGuardApp(t, srv, "vault")
	if srv.verifiedPasskeysOn() {
		t.Fatal("the rule is on with no app marked")
	}
	start := time.Now()
	srv.now = func() time.Time { return start }
	c := newClient(t, srv.Handler())
	phoneSignIn(t, c, sender, pkrAmy)
	pkrSaveCode(t, srv, pkrAmy, pkrCode)
	srv.now = func() time.Time { return start.Add(passkeyFreshness + time.Minute) }
	page := c.get("/passkeys", phone)
	if strings.Contains(page.Body.String(), "/passkeys/setup-code") || strings.Contains(page.Body.String(), msgPkSetupLabel) {
		t.Error("the passkeys page shows the setup-code step with no app marked")
	}
	// The page shows no form now, so the token is read while the rule is
	// briefly on; the session's token is the same either way.
	srv.appRoles.Apps["vault"].Passkey = true
	m := pkrCSRF.FindStringSubmatch(c.get("/passkeys", phone).Body.String())
	srv.appRoles.Apps["vault"].Passkey = false
	if m == nil {
		t.Fatal("no CSRF token")
	}
	rec := c.postWith("/passkeys/setup-code", url.Values{"csrf": {m[1]}, "code": {pkrCode}}, phone)
	if rec.Code != http.StatusNotFound {
		t.Errorf("setup-code handler with no app marked: %d, want 404", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "data-challenge") {
		t.Error("a ceremony was offered to a stale session with no app marked")
	}
	if all, _ := pkrVerified(t, srv, pkrAmy); all != 0 {
		t.Fatalf("%d passkeys stored", all)
	}
	if _, ok, _ := srv.store.GetPasskeySetupCode(context.Background(), pkrAmy); !ok {
		t.Error("the pending code was spent while no app was marked")
	}
}

// A session that is not recent obtains a setup challenge, then the rule is
// switched off before the registration: the old rule (G18) holds exactly,
// so nothing at all is stored, ordinary or verified, and the code is kept.
func TestPkReview2StaleSessionGetsNothingWhenTheRuleGoesOffMidway(t *testing.T) {
	srv, sender := pkrServer(t)
	start := time.Now()
	srv.now = func() time.Time { return start }
	c := newClient(t, srv.Handler())
	phoneSignIn(t, c, sender, pkrAmy)
	srv.now = func() time.Time { return start.Add(passkeyFreshness + time.Minute) }
	pkrSaveCode(t, srv, pkrAmy, pkrCode)
	rec := pkrEnterCode(t, c, pkrCode)
	if !strings.Contains(rec.Body.String(), msgPkSetupReady) {
		t.Fatalf("setup code refused: %d", rec.Code)
	}
	srv.appRoles.Apps["vault"].Passkey = false
	register(t, c, passkeytest.New(), rec.Body.String(), nil)
	if all, _ := pkrVerified(t, srv, pkrAmy); all != 0 {
		t.Fatalf("a stale session stored %d passkeys after the rule went off", all)
	}
	if _, ok, _ := srv.store.GetPasskeySetupCode(context.Background(), pkrAmy); !ok {
		t.Error("the code was spent although nothing was stored")
	}
}

// A computer on a listed network is sent back before the code is compared
// or any attempt counted, so a wrong code there neither counts nor locks.
func TestPkReview2ComputerOnANetworkCountsNoAttempt(t *testing.T) {
	standardOnly(t)
	srv, sender := pkNetworkServer(t, nil)
	testGuardApp(t, srv, "vault")
	srv.appRoles.Apps["vault"].Passkey = true
	c := newClient(t, srv.Handler())
	computerSignIn(t, c, sender, pkrAmy)
	pkrSaveCode(t, srv, pkrAmy, pkrCode)
	// The page on the network shows no form; the token is the session's.
	m := pkrCSRF.FindStringSubmatch(c.get("/passkeys", phone).Body.String())
	if m == nil {
		t.Fatal("no CSRF token")
	}
	for range srv.cfg.OTPMaxAttempts + 1 {
		rec := c.postWith("/passkeys/setup-code", url.Values{"csrf": {m[1]}, "code": {"ZZZZZZZZZZZZZZZZZZZZZZZZZZ"}}, computerOnNet)
		if rec.Code != http.StatusFound {
			t.Fatalf("a computer on a listed network: %d, want a redirect", rec.Code)
		}
	}
	n, err := srv.store.ReserveTOTPAttempt(context.Background(), passkeySetupAttemptKey(pkrAmy), totpLockoutWindow, srv.now())
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("attempts counted from a computer on a listed network: %d", n-1)
	}
}
