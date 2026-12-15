package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/backbar-dev/interlock/internal/store"
)

// postSignOut posts to an address's /_backbar/sign-out with the headers
// given, carrying the client's cookies at that address.
func postSignOut(c *client, host string, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "https://"+host+signOutPath, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	return c.once(req)
}

// signedInAtTwo is a client signed in and handed off to any.example.com and
// other.example.com.
func signedInAtTwo(t *testing.T) (*Server, *client) {
	t.Helper()
	srv, sender := testServer(t)
	anyGuard(t, srv)
	testGuardApp(t, srv, "other")
	mustAssign(t, srv, store.RoleAssignment{App: "other", Role: "user", Kind: store.AssignGuests})
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "amy@example.com", nil)
	c.handOff(t, "any.example.com", "other.example.com")
	return srv, c
}

// admittedAt reports whether the client's own cookie at host still admits.
func admittedAt(srv *Server, c *client, host string) bool {
	ck := c.cookieAt(host, "backbar-session")
	if ck == nil {
		return false
	}
	g := guardFor(host[:len(host)-len(".example.com")])
	return verifyWith(srv, g, ck.Name+"="+ck.Value).Code == http.StatusOK
}

// A same-origin POST to /_backbar/sign-out on one address ends the one
// session behind every address and the sign-in host (A10.3 step 5).
func TestAddressSignOutEndsEveryAddress(t *testing.T) {
	for _, hdr := range []map[string]string{
		{"Origin": "https://any.example.com", "Sec-Fetch-Site": "same-origin"},
		{"Origin": "https://any.example.com"},
		{"Sec-Fetch-Site": "same-origin"},
		{"Origin": "null", "Sec-Fetch-Site": "same-origin"},
	} {
		srv, c := signedInAtTwo(t)
		held := c.cookieAt("other.example.com", "backbar-session")
		rec := postSignOut(c, "any.example.com", hdr)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "https://auth.example.com/login" {
			t.Fatalf("%v: sign-out = %d to %q", hdr, rec.Code, rec.Header().Get("Location"))
		}
		if got := setCookieLines(rec, "backbar-session"); len(got) != 1 {
			t.Errorf("%v: the address's cookie was not cleared: %q", hdr, rec.Header().Values("Set-Cookie"))
		}
		if markOn(t, rec) < 0 {
			t.Errorf("%v: no sign-out mark", hdr)
		}
		if verifyWith(srv, guardFor("other"), held.Name+"="+held.Value).Code == http.StatusOK {
			t.Errorf("%v: another address still admits", hdr)
		}
		if liveCount(srv, "amy@example.com") != 0 {
			t.Errorf("%v: the session is still live", hdr)
		}
	}
}

// A GET, a POST from another origin, and a POST from a sibling address on
// the same site end nothing.
func TestAddressSignOutRefusesOtherOrigins(t *testing.T) {
	srv, c := signedInAtTwo(t)
	get := c.once(httptest.NewRequest(http.MethodGet, "https://any.example.com"+signOutPath, nil))
	if get.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET: %d", get.Code)
	}
	for _, hdr := range []map[string]string{
		{"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"},
		{"Origin": "https://other.example.com", "Sec-Fetch-Site": "same-site"},
		{"Origin": "https://any.example.com", "Sec-Fetch-Site": "same-site"},
		{"Origin": "null", "Sec-Fetch-Site": "same-site"},
		{"Origin": "null"},
		{},
	} {
		if rec := postSignOut(c, "any.example.com", hdr); rec.Code != http.StatusForbidden {
			t.Errorf("%v: %d, want 403", hdr, rec.Code)
		}
	}
	for _, h := range []string{"any.example.com", "other.example.com"} {
		if !admittedAt(srv, c, h) {
			t.Errorf("a refused sign-out ended the session at %s", h)
		}
	}
}

// After signing in, the browser is sent on only to this server's own
// addresses: the sign-in host, or an app's address in the manifest, on the
// sign-in host's own port. Any other host on the domain gets the sign-in
// host's own page.
func TestReturnAddressIsLimitedToThisServer(t *testing.T) {
	srv, _ := testServer(t)
	anyGuard(t, srv)
	welcome := "https://auth.example.com/welcome"
	for rd, want := range map[string]string{
		"https://any.example.com/x":         "https://any.example.com" + startPath + "?rd=%2Fx",
		"https://auth.example.com/sessions": "https://auth.example.com/sessions",
		"https://other.example.com/":        welcome,
		"https://any.example.com:8443/":     welcome,
		"https://evil.example/":             welcome,
		"http://any.example.com/":           welcome,
		"https://example.com/":              welcome,
	} {
		if got := srv.loginRedirect(rd); got != want {
			t.Errorf("rd=%s: sent to %q, want %q", rd, got, want)
		}
	}
}
