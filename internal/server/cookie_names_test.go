package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/backbar-dev/interlock/internal/config"
	"github.com/backbar-dev/interlock/internal/session"
)

// The session cookie's names under TLS: the __Secure- name, and the plain
// name the release before set, which is no longer read under TLS.
const (
	newSessionName = "__Secure-" + session.SessionCookie
	oldSessionName = session.SessionCookie
)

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

// asOldRelease is a browser holding the session's token under the plain name
// only, as the release before the prefix left it, or as a sibling host could
// plant it.
func asOldRelease(t *testing.T, srv *Server, signedIn *client) *client {
	t.Helper()
	ck := signedIn.cookies[newSessionName]
	if ck == nil {
		t.Fatalf("no session under %s: %v", newSessionName, signedIn.cookies)
	}
	return clientWith(t, srv, &http.Cookie{Name: oldSessionName, Value: ck.Value})
}

// Signing in under TLS sets the session under the __Secure- name alone.
func TestSignInSetsTheSecureName(t *testing.T) {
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
	if got := setCookieLines(rec, newSessionName); len(got) != 1 || !strings.Contains(got[0], "; Domain=example.com;") || !strings.Contains(got[0], "; Secure;") {
		t.Errorf("new name: %q", got)
	}
	if got := setCookieLines(rec, oldSessionName); len(got) != 0 {
		t.Errorf("plain name: %q, want none", got)
	}
}

// Finding 2 of the source review of 15 December 2026: under TLS a live
// session's token under the plain name, which any host on the cookie domain
// can set, even over plain HTTP, is no session. /verify sends the browser to
// sign in with no Remote-User, and the sign-in host does not read it either.
func TestPlainSessionNameIsNoSessionUnderTLS(t *testing.T) {
	// Your sessions is closed in the demonstration build.
	standardOnly(t)
	srv, sender := tlsServer(t)
	guard := anyGuard(t, srv)
	signedIn := newClient(t, srv.Handler())
	loginAs(t, signedIn, sender, "amy@example.com", nil)
	if rec := signedIn.get("/verify", guard); rec.Code != http.StatusOK {
		t.Fatalf("the __Secure- name: %d", rec.Code)
	}
	old := asOldRelease(t, srv, signedIn)
	rec := old.get("/verify", guard)
	if rec.Code != http.StatusFound || rec.Header().Get("Remote-User") != "" {
		t.Errorf("the plain name alone: %d as %q, want sign-in", rec.Code, rec.Header().Get("Remote-User"))
	}
	if rec := old.get("/sessions", nil); rec.Code == http.StatusOK {
		t.Error("Your sessions read the plain name")
	}
}

// A cookie under the plain name beside one under the __Secure- name is
// ignored, whoever planted it and whatever it holds: the request is read by
// the __Secure- name, in either order, and is not made ambiguous. Two under
// the __Secure- name are still no session.
func TestOldSessionNameBesideTheNewIsIgnored(t *testing.T) {
	srv, sender := tlsServer(t)
	guard := anyGuard(t, srv)
	amy, eve := newClient(t, srv.Handler()), newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	loginAs(t, eve, sender, "eve@example.com", nil)
	real, planted := amy.cookies[newSessionName].Value, eve.cookies[newSessionName].Value

	verifyAs := func(cookie string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/verify", nil)
		for k, v := range guard {
			req.Header.Set(k, v)
		}
		req.Header.Set("Cookie", cookie)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	for _, cookie := range []string{
		oldSessionName + "=" + planted + "; " + newSessionName + "=" + real,
		newSessionName + "=" + real + "; " + oldSessionName + "=" + planted,
		oldSessionName + "=" + planted + "; " + newSessionName + "=" + real + "; " + oldSessionName + "=garbage",
	} {
		if rec := verifyAs(cookie); rec.Code != http.StatusOK || rec.Header().Get("Remote-User") != "amy@example.com" {
			t.Errorf("%s: %d as %q, want amy", cookie, rec.Code, rec.Header().Get("Remote-User"))
		}
	}
	// Two under the new name: no session, and the clear is held back.
	rec := verifyAs(newSessionName + "=" + real + "; " + newSessionName + "=" + planted)
	if rec.Code != http.StatusFound || len(rec.Header().Values("Set-Cookie")) != 0 {
		t.Errorf("two under the new name: %d, %q; want sign-in and no clear", rec.Code, rec.Header().Values("Set-Cookie"))
	}
	// Two under the old name and none under the new: the same.
	rec = verifyAs(oldSessionName + "=" + real + "; " + oldSessionName + "=" + planted)
	if rec.Code != http.StatusFound || len(rec.Header().Values("Set-Cookie")) != 0 {
		t.Errorf("two under the old name: %d, %q; want sign-in and no clear", rec.Code, rec.Header().Values("Set-Cookie"))
	}
	// An empty cookie under the new name, beside a plain one, is no session.
	if rec := verifyAs(newSessionName + "=; " + oldSessionName + "=" + planted); rec.Code != http.StatusFound {
		t.Errorf("an empty new cookie beside an old one: %d, want sign-in", rec.Code)
	}
}

// Signing out under TLS clears the session under the __Secure- name, and
// sets the sign-out mark under both names, so the sites that read only the
// old mark still see it.
func TestSignOutClearsTheSessionAndMarksBothNames(t *testing.T) {
	srv, sender := tlsServer(t)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "amy@example.com", nil)
	rec := c.postForm("/logout", url.Values{})
	if rec.Code != http.StatusFound {
		t.Fatalf("sign-out %d", rec.Code)
	}
	got := setCookieLines(rec, newSessionName)
	if len(got) != 1 || !strings.HasPrefix(got[0], newSessionName+"=;") || !strings.Contains(got[0], "Max-Age=0") || !strings.Contains(got[0], "; Path=/; Domain=example.com;") {
		t.Errorf("%s cleared as %q", newSessionName, got)
	}
	if got := setCookieLines(rec, oldSessionName); len(got) != 0 {
		t.Errorf("the plain name was written: %q", got)
	}
	for _, name := range []string{"__Secure-" + session.SignedOutCookie, session.SignedOutCookie} {
		if got := setCookieLines(rec, name); len(got) != 1 || strings.Contains(got[0], "Max-Age=0") {
			t.Errorf("mark %s set as %q", name, got)
		}
	}
	if c.cookies[newSessionName] != nil {
		t.Errorf("the browser still holds %v", c.cookies)
	}
	if rec := verifyAny(t, srv, c); rec.Code != http.StatusFound {
		t.Errorf("after sign-out /verify = %d", rec.Code)
	}
}
