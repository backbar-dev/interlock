package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/internal/config"
	"github.com/backbar-dev/interlock/internal/session"
	"github.com/backbar-dev/interlock/internal/store"
)

// The session cookie's name under TLS (A10.3).
const hostSessionName = "__Host-" + session.SessionCookie

// tlsServer is a test server with Secure cookies, as in production.
func tlsServer(t *testing.T) (*Server, *captureSender) {
	return testServerWith(t, func(c *config.Config) { c.CookieInsecure = false })
}

// setCookieLines returns the response's Set-Cookie lines for name.
func setCookieLines(rec *httptest.ResponseRecorder, name string) []string {
	var out []string
	for _, l := range rec.Header().Values("Set-Cookie") {
		if strings.HasPrefix(l, name+"=") {
			out = append(out, l)
		}
	}
	return out
}

// verifyWith asks /verify for guard with exactly the Cookie line given.
func verifyWith(srv *Server, guard map[string]string, cookie string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/verify", nil)
	for k, v := range guard {
		req.Header.Set(k, v)
	}
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	asGate(req)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

// Signing in under TLS sets __Host-backbar-session at the sign-in host:
// host-only, with no Domain, Secure and Path=/. No earlier name is written,
// not even to expire it.
func TestSignInSetsTheHostOnlySessionCookie(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := tlsServer(t)
	c := newClient(t, srv.Handler())
	sender.reset()
	c.postForm("/request", url.Values{"email": {"amy@example.com"}})
	rec := c.postForm("/verify-code", url.Values{"code": {sender.code()}})
	if rec.Code != http.StatusFound {
		t.Fatalf("sign-in: %d", rec.Code)
	}
	got := setCookieLines(rec, hostSessionName)
	if len(got) != 1 || strings.Contains(got[0], "Domain=") || !strings.Contains(got[0], "; Path=/;") || !strings.Contains(got[0], "; Secure;") {
		t.Errorf("session cookie: %q", got)
	}
	for _, l := range rec.Header().Values("Set-Cookie") {
		if strings.Contains(l, "vps_auth_session") {
			t.Errorf("an earlier session name was written: %q", l)
		}
	}
}

// Each app address holds its own host-only session cookie, given by the
// hand-off, naming the one session behind the sign-in host's. Neither the
// sign-in host's cookie nor another address's admits anyone at an address.
func TestEachAddressHoldsItsOwnSession(t *testing.T) {
	srv, sender := tlsServer(t)
	guard := anyGuard(t, srv)
	testGuardApp(t, srv, "other")
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "amy@example.com", nil)
	if rec := c.get("/verify", guard); rec.Code != http.StatusOK || rec.Header().Get("Remote-User") != "amy@example.com" {
		t.Fatalf("at the address after the hand-off: %d as %q", rec.Code, rec.Header().Get("Remote-User"))
	}
	signIn, addr := c.cookies[hostSessionName], c.cookieAt("any.example.com", hostSessionName)
	if signIn == nil || addr == nil || signIn.Value == addr.Value {
		t.Fatalf("sign-in host %v, address %v: want two cookies with different values", signIn, addr)
	}
	if addr.Domain != "" {
		t.Errorf("the address's cookie carries Domain=%q", addr.Domain)
	}
	if rec := verifyWith(srv, guard, hostSessionName+"="+signIn.Value); rec.Code == http.StatusOK {
		t.Error("the sign-in host's cookie admitted at an app address")
	}
	other := guardFor("other")
	if rec := verifyWith(srv, other, hostSessionName+"="+addr.Value); rec.Code == http.StatusOK {
		t.Error("one address's cookie admitted at another address")
	}
	if rec := verifyWith(srv, guard, hostSessionName+"="+addr.Value); rec.Code != http.StatusOK {
		t.Errorf("the address's own cookie: %d", rec.Code)
	}
}

// The session cookie's name is compared exactly. The earlier shared names
// admit nobody; a name in another case beside the real cookie is another
// cookie, neither read nor counted, and alone admits nobody; the name with
// white space before the = makes the request no session (A10.3, case 23).
func TestSessionCookieNameIsMatchedExactly(t *testing.T) {
	srv, sender := tlsServer(t)
	guard := anyGuard(t, srv)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "amy@example.com", nil)
	if rec := c.get("/verify", guard); rec.Code != http.StatusOK {
		t.Fatalf("hand-off: %d", rec.Code)
	}
	v := c.cookieAt("any.example.com", hostSessionName).Value
	cases := []struct {
		cookie string
		admit  bool
	}{
		{hostSessionName + "=" + v, true},
		{hostSessionName + "=" + v + "; __host-backbar-session=" + v, true},
		{"__HOST-backbar-session=" + v + "; " + hostSessionName + "=" + v, true},
		{"__host-backbar-session=" + v, false},
		{"__HOST-backbar-session=" + v, false},
		{"__Secure-vps_auth_session=" + v, false},
		{"vps_auth_session=" + v, false},
		{session.SessionCookie + "=" + v, false},
		{hostSessionName + " =" + v, false},
		{hostSessionName + "=" + v + "; " + hostSessionName + " =x", false},
		{hostSessionName + "=" + v + "; " + hostSessionName + "=" + v, false},
	}
	for _, k := range cases {
		rec := verifyWith(srv, guard, k.cookie)
		if got := rec.Code == http.StatusOK && rec.Header().Get("Remote-User") == "amy@example.com"; got != k.admit {
			t.Errorf("%q: %d as %q, want admitted %v", k.cookie, rec.Code, rec.Header().Get("Remote-User"), k.admit)
		}
	}
}

// Signing out at the sign-in host ends the one session behind every
// address, so no address's cookie admits anyone afterwards.
func TestSignOutEndsEveryAddress(t *testing.T) {
	srv, sender := tlsServer(t)
	guard := anyGuard(t, srv)
	testGuardApp(t, srv, "other")
	mustAssign(t, srv, store.RoleAssignment{App: "other", Role: "user", Kind: store.AssignGuests})
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "amy@example.com", nil)
	for _, g := range []map[string]string{guard, guardFor("other")} {
		if rec := c.get("/verify", g); rec.Code != http.StatusOK {
			t.Fatalf("%v before sign-out: %d", g, rec.Code)
		}
	}
	held := map[string]string{
		"any.example.com":   c.cookieAt("any.example.com", hostSessionName).Value,
		"other.example.com": c.cookieAt("other.example.com", hostSessionName).Value,
	}
	if rec := c.postForm("/_backbar/sign-out", url.Values{}); rec.Code != http.StatusFound {
		t.Fatalf("sign-out: %d", rec.Code)
	}
	for host, v := range held {
		g := guardFor(strings.TrimSuffix(host, ".example.com"))
		if rec := verifyWith(srv, g, hostSessionName+"="+v); rec.Code == http.StatusOK {
			t.Errorf("%s still admitted after sign-out", host)
		}
	}
}

// The sign-in host's own cookie lasts until the session's absolute expiry,
// because only a visit to the sign-in host renews it: a person who works at
// an app address for longer than the idle limit can still sign out at the
// sign-in host, and that sign-out ends the address's session.
func TestSignInHostCookieOutlastsTheIdleLimit(t *testing.T) {
	srv, sender := tlsServer(t)
	srv.cfg.SessionMaxAge = 7 * 24 * time.Hour
	clock := testClock(srv)
	guard := anyGuard(t, srv)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "amy@example.com", nil)
	host := c.cookies[hostSessionName]
	if host == nil || host.MaxAge < int((srv.cfg.SessionMaxAge-time.Minute).Seconds()) {
		t.Fatalf("the sign-in host's cookie = %v, want Max-Age near SESSION_MAX_AGE (%s)", host, srv.cfg.SessionMaxAge)
	}
	var used time.Duration
	for used <= 2*srv.cfg.SessionTTL {
		advance(clock, srv.cfg.SessionRenew+time.Second)
		used += srv.cfg.SessionRenew + time.Second
		if rec := c.get("/verify", guard); rec.Code != http.StatusOK {
			t.Fatalf("in use at the address after %s: %d", used, rec.Code)
		}
	}
	if time.Duration(host.MaxAge)*time.Second <= used {
		t.Fatalf("the sign-in host's cookie (Max-Age %ds) lapsed while the address was in use for %s", host.MaxAge, used)
	}
	held := c.cookieAt("any.example.com", hostSessionName).Value
	if rec := c.postForm("/_backbar/sign-out", url.Values{}); rec.Code != http.StatusFound {
		t.Fatalf("sign-out at the sign-in host: %d", rec.Code)
	}
	if rec := verifyWith(srv, guard, hostSessionName+"="+held); rec.Code == http.StatusOK {
		t.Error("the address was still admitted after the sign-out at the sign-in host")
	}
}
