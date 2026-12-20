package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/internal/config"
	"github.com/backbar-dev/interlock/internal/session"
	"github.com/backbar-dev/interlock/internal/store"
)

// Each address's cookie is renewed on the first admitted request after half
// of SESSION_TTL has passed since that cookie was set or last renewed, and at
// no other time, with one Set-Cookie whose Max-Age is SESSION_TTL (A10.3).
func TestCookieRenewsAtHalfTheIdleLimit(t *testing.T) {
	srv, sender := testServer(t)
	at := time.Now()
	onClock(srv, &at)
	ttl := srv.cfg.SessionTTL
	guard := anyGuard(t, srv)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)
	if rec := c.get("/verify", guard); rec.Code != http.StatusOK {
		t.Fatalf("first request: %d", rec.Code)
	}
	at = at.Add(ttl/2 - time.Second)
	if rec := c.get("/verify", guard); rec.Code != http.StatusOK || len(rec.Header().Values("Set-Cookie")) != 0 {
		t.Fatalf("just before half the idle limit: %d, Set-Cookie %q", rec.Code, rec.Header().Values("Set-Cookie"))
	}
	at = at.Add(2 * time.Second)
	rec := c.get("/verify", guard)
	sc := rec.Header().Values("Set-Cookie")
	if rec.Code != http.StatusOK || len(sc) != 1 || !strings.HasPrefix(sc[0], session.SessionCookie+"=") {
		t.Fatalf("just after half the idle limit: %d, Set-Cookie %q, want one session cookie", rec.Code, sc)
	}
	if !strings.Contains(sc[0], "Max-Age="+strconv.Itoa(int(ttl.Seconds()))+";") || !strings.Contains(sc[0], "Priority=High") {
		t.Errorf("the renewal %q lacks Max-Age=SESSION_TTL or Priority=High", sc[0])
	}
	at = at.Add(time.Second)
	if rec := c.get("/verify", guard); rec.Code != http.StatusOK || len(rec.Header().Values("Set-Cookie")) != 0 {
		t.Errorf("the request after the renewal: %d, Set-Cookie %q", rec.Code, rec.Header().Values("Set-Cookie"))
	}
	// The session lasts while it is used, past the first cookie's Max-Age.
	for range 4 {
		at = at.Add(ttl/2 + time.Second)
		if rec := c.get("/verify", guard); rec.Code != http.StatusOK || len(rec.Header().Values("Set-Cookie")) != 1 {
			t.Fatalf("in use after %s: %d, Set-Cookie %q", at.Sub(time.Now()).Round(time.Minute), rec.Code, rec.Header().Values("Set-Cookie"))
		}
	}
	// Unused for longer than SESSION_TTL, it has ended.
	at = at.Add(ttl + time.Second)
	if rec := c.get("/verify", guard); rec.Code == http.StatusOK {
		t.Error("a session unused for longer than SESSION_TTL was admitted")
	}
}

// A second address's cookie, set later, is renewed on its own time: a
// renewal at one address neither renews nor delays the other's.
func TestEachAddressRenewsOnItsOwnTime(t *testing.T) {
	srv, sender := testServer(t)
	at := time.Now()
	onClock(srv, &at)
	ttl := srv.cfg.SessionTTL
	one := anyGuard(t, srv)
	testGuardApp(t, srv, "other")
	mustAssign(t, srv, store.RoleAssignment{App: "other", Role: "user", Kind: store.AssignGuests})
	two := guardFor("other")
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)
	if rec := c.get("/verify", one); rec.Code != http.StatusOK {
		t.Fatalf("first address: %d", rec.Code)
	}
	at = at.Add(ttl / 4)
	if rec := c.get("/verify", two); rec.Code != http.StatusOK {
		t.Fatalf("second address: %d", rec.Code)
	}
	at = at.Add(ttl/4 + time.Second) // past half for the first cookie only
	if rec := c.get("/verify", one); len(rec.Header().Values("Set-Cookie")) != 1 {
		t.Errorf("the first address was not renewed at its time: %q", rec.Header().Values("Set-Cookie"))
	}
	if rec := c.get("/verify", two); rec.Code != http.StatusOK || len(rec.Header().Values("Set-Cookie")) != 0 {
		t.Errorf("the second address was renewed early: %d, %q", rec.Code, rec.Header().Values("Set-Cookie"))
	}
	at = at.Add(ttl / 4)
	if rec := c.get("/verify", two); len(rec.Header().Values("Set-Cookie")) != 1 {
		t.Errorf("the second address was not renewed at its time: %q", rec.Header().Values("Set-Cookie"))
	}
}

// Every health-class app requires a second factor (A10.4).
func TestHealthClassNeedsTheSecondFactor(t *testing.T) {
	standardOnly(t)
	srv, sender := rolesServerWith(t, func(c *config.Config) {
		c.PasskeysEnabled = true
		c.DataClass = config.DataClassHealth
	})
	for name, a := range srv.appRoles.Apps {
		if name == staffHarnessApp {
			continue // added by the test harness after the manifest was read
		}
		if !a.SecondFactor || len(a.CardPages) > 0 {
			t.Errorf("%s on a health-class server: second factor %v, %d card pages", name, a.SecondFactor, len(a.CardPages))
		}
	}
	mustAssign(t, srv, store.RoleAssignment{App: "canteen", Role: "user", Kind: store.AssignPerson, Ref: "amy@example.com", How: store.AssignedByAdmin})
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "amy@example.com", nil)
	if rec := c.get("/verify", guardFor("canteen")); rec.Code == http.StatusOK {
		t.Error("an emailed code alone was admitted on a health-class server")
	}
	var got struct{ Features []string }
	if err := json.Unmarshal(c.get("/features", nil).Body.Bytes(), &got); err != nil || strings.Join(got.Features, ",") != "second-factor" {
		t.Errorf("features %v (%v), want second-factor alone", got.Features, err)
	}
}

// "Keep me signed in" makes a kept session (A10.4): it has no idle limit
// and lasts until SESSION_MAX_AGE from sign-in, unless the person signs out.
// The address's cookie has a Max-Age reaching that expiry, and no request
// sends it again.
func TestKeptSessionHasNoIdleLimit(t *testing.T) {
	srv, sender := testServer(t)
	srv.cfg.SessionMaxAge = 48 * time.Hour
	start := time.Now()
	at := start
	onClock(srv, &at)
	ttl := srv.cfg.SessionTTL
	guard := anyGuard(t, srv)
	testGuardApp(t, srv, "other")
	mustAssign(t, srv, store.RoleAssignment{App: "other", Role: "user", Kind: store.AssignGuests})
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", url.Values{"remember": {"1"}})
	if rec := c.get("/verify", guard); rec.Code != http.StatusOK {
		t.Fatalf("first request: %d", rec.Code)
	}
	ck := c.cookieAt("any.example.com", session.SessionCookie)
	if ck == nil || ck.MaxAge != int(srv.cfg.SessionMaxAge.Seconds()) {
		t.Fatalf("the address's cookie = %v, want Max-Age of SESSION_MAX_AGE", ck)
	}
	// Unused for three times the idle limit, the session still admits, and
	// no request renews the cookie.
	for range 3 {
		at = at.Add(3*ttl + time.Second)
		rec := c.get("/verify", guard)
		if rec.Code != http.StatusOK {
			t.Fatalf("a kept session unused for %s: %d", 3*ttl, rec.Code)
		}
		if sc := setCookieLines(rec, session.SessionCookie); len(sc) != 0 {
			t.Errorf("a kept session's cookie was sent again: %q", sc)
		}
	}
	// A later hand-off gets only the time left on the original clock.
	c.handOff(t, "other.example.com")
	want := int((srv.cfg.SessionMaxAge - at.Sub(start)).Seconds())
	if other := c.cookieAt("other.example.com", session.SessionCookie); other == nil || other.MaxAge != want {
		t.Fatalf("second address cookie = %v, want Max-Age %d", other, want)
	}
	// At the absolute limit, it has ended.
	at = start.Add(srv.cfg.SessionMaxAge + time.Second)
	if rec := c.get("/verify", guard); rec.Code == http.StatusOK {
		t.Error("a kept session was admitted after SESSION_MAX_AGE")
	}
}

// A health-class server offers no "Keep me signed in", and a submitted
// choice to stay signed in leaves the idle limit in force (A10.4).
func TestHealthClassKeepsTheIdleLimit(t *testing.T) {
	standardOnly(t)
	srv, sender := rolesServerWith(t, func(c *config.Config) {
		c.PasskeysEnabled = true
		c.DataClass = config.DataClassHealth
		c.SessionMaxAge = 48 * time.Hour
	})
	c := newClient(t, srv.Handler())
	if body := c.get("/login", nil).Body.String(); strings.Contains(body, `type="checkbox" name="remember"`) {
		t.Error("a health-class server's sign-in page offers Keep me signed in")
	}
	loginAs(t, c, sender, "amy@example.com", url.Values{"remember": {"1"}})
	if ttl := time.Duration(sessionOf(t, srv, c).TTL) * time.Second; ttl != srv.cfg.SessionTTL {
		t.Errorf("a session asked to be kept on a health-class server lasts %s without use, want SESSION_TTL", ttl)
	}
	// Elsewhere the box is offered.
	other, _ := testServer(t)
	if body := newClient(t, other.Handler()).get("/login", nil).Body.String(); !strings.Contains(body, `type="checkbox" name="remember"`) {
		t.Error("the sign-in page does not offer Keep me signed in")
	}
}

// A session kept before the server became health-class is held to the idle
// limit from the next request (A10.4): sessionLive applies SESSION_TTL to
// every person's session there, whatever lifetime the session holds.
func TestHealthClassEndsASessionKeptEarlier(t *testing.T) {
	srv, sender := testServer(t)
	srv.cfg.SessionMaxAge = 48 * time.Hour
	at := time.Now()
	onClock(srv, &at)
	ttl := srv.cfg.SessionTTL
	guard := anyGuard(t, srv)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", url.Values{"remember": {"1"}})
	if rec := c.get("/verify", guard); rec.Code != http.StatusOK {
		t.Fatalf("first request: %d", rec.Code)
	}
	srv.cfg.DataClass = config.DataClassHealth
	at = at.Add(ttl / 4)
	if rec := c.get("/verify", guard); rec.Code != http.StatusOK {
		t.Fatalf("within the idle limit on a health-class server: %d", rec.Code)
	}
	at = at.Add(ttl)
	if rec := c.get("/verify", guard); rec.Code == http.StatusOK {
		t.Error("a session kept earlier outlived the idle limit on a health-class server")
	}
}

// The server's second factor does not replace a copy's stricter passkey
// condition. Exercise the actual email, authenticator and passkey handlers.
func TestHealthClassAcceptsEitherFactor(t *testing.T) {
	standardOnly(t)
	srv, sender := rolesServerWith(t, func(c *config.Config) {
		c.DataClass = config.DataClassHealth
		c.TOTPEnabled = true
		c.PasskeysEnabled = true
	})
	srv.appRoles.Apps["enquiries"].Passkey = true
	const admin = "admin@example.com"
	for _, app := range []string{"canteen", "enquiries"} {
		for _, who := range []string{admin, pkrAmy} {
			mustAssign(t, srv, store.RoleAssignment{App: app, Role: "user", Kind: store.AssignPerson, Ref: who, How: store.AssignedByAdmin})
		}
	}
	check := func(c *client, app string, want bool) {
		t.Helper()
		rec := c.get("/verify", guardFor(app))
		if (rec.Code == http.StatusOK) != want {
			t.Errorf("admission to %s = %d, want admitted %t", app, rec.Code, want)
		}
	}
	secret := provisionTOTP(t, srv, admin)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, admin, nil)
	headers := guardFor("canteen")
	headers["X-Forwarded-Uri"] = "/list?open=1"
	rec := c.get("/verify", headers)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != srv.stepUpURL("https://canteen.example.com/list?open=1") {
		t.Fatalf("emailed code should lead to the second step and back: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if rec := stepUp(t, c, totpNow(t, secret, time.Now()), ""); !sessionOf(t, srv, c).TOTP {
		t.Fatalf("authenticator step = %d", rec.Code)
	}
	check(c, "canteen", true)
	check(c, "enquiries", false)
	// A disabled step must never be mistaken for a fresh one. Test the
	// timestamp separately from the session lifetime.
	id := sessionOf(t, srv, c)
	srv.cfg.TOTPEnabled = false
	check(c, "canteen", false)
	srv.cfg.TOTPEnabled = true
	id.Step = srv.now().Add(-adminStepMaxAge - time.Second).Unix()
	req := httptest.NewRequest(http.MethodGet, "/verify", nil)
	if srv.decisionInput(req, id, false).Reader.AdminStep {
		t.Error("an expired step counted as a second factor")
	}

	plain, _ := addPasskeyFromPage(t, srv, sender, pkrAmy)
	ordinary, _ := passkeySignIn(t, srv, plain, "")
	check(ordinary, "canteen", false)

	approved := pkrEnrol(t, srv, sender, pkrAmy)
	person, rec := passkeySignIn(t, srv, approved, "")
	if rec.Code != http.StatusFound {
		t.Fatalf("passkey sign-in = %d", rec.Code)
	}
	check(person, "canteen", true)
	check(person, "enquiries", true)
	srv.cfg.PasskeysEnabled = false
	check(person, "canteen", false)
}
