package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/backbar-dev/interlock/internal/session"
	"github.com/backbar-dev/interlock/internal/store"
)

// get sends one GET to an absolute URL with the client's cookies for its
// host, following nothing.
func (c *client) getURL(raw string) *httptest.ResponseRecorder {
	return c.once(httptest.NewRequest(http.MethodGet, raw, nil))
}

// runToCode runs a hand-off for a signed-in client from the address's
// start up to the code, and returns the URL of the address's
// /_backbar/session with it.
func runToCode(t *testing.T, c *client, host, rd string) string {
	t.Helper()
	start := c.getURL("https://" + host + startPath + "?rd=" + url.QueryEscape(rd))
	if start.Code != http.StatusFound || len(setCookieLines(start, session.HandoffCookie)) != 1 {
		t.Fatalf("start: %d %q, cookies %q", start.Code, start.Header().Get("Location"), start.Header().Values("Set-Cookie"))
	}
	to := start.Header().Get("Location")
	if !strings.HasPrefix(to, "https://auth.example.com"+handoffPath+"?") {
		t.Fatalf("start sent the browser to %q", to)
	}
	h := c.getURL(to)
	code := h.Header().Get("Location")
	if h.Code != http.StatusFound || !strings.HasPrefix(code, "https://"+host+sessionPath+"?code=") {
		t.Fatalf("hand-off: %d to %q", h.Code, code)
	}
	return code
}

// A hand-off's code gives the address its cookie once, and sends the browser
// to the path the hand-off began from, written in full on the address.
func TestHandoffCodeWorksOnce(t *testing.T) {
	srv, sender := testServer(t)
	anyGuard(t, srv)
	c := newClient(t, srv.Handler())
	c.noHandoff = true
	loginAs(t, c, sender, "amy@example.com", nil)
	code := runToCode(t, c, "any.example.com", "/notes/1?x=2")
	rec := c.getURL(code)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "https://any.example.com/notes/1?x=2" {
		t.Fatalf("session: %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	if got := setCookieLines(rec, session.SessionCookie); len(got) != 1 || strings.Contains(got[0], "Domain=") {
		t.Fatalf("address cookie: %q", got)
	}
	// The same code again, in a browser with no cookie at the address.
	fresh := newClient(t, srv.Handler())
	if rec := fresh.getURL(code); rec.Code != http.StatusBadRequest || len(setCookieLines(rec, session.SessionCookie)) != 0 {
		t.Errorf("a spent code: %d, %q", rec.Code, rec.Header().Values("Set-Cookie"))
	} else if !strings.Contains(rec.Body.String(), msgHandoffRefused) {
		t.Errorf("a spent code's page: %q", rec.Body.String())
	}
}

// A code is refused without the state cookie of the browser that began the
// hand-off, so a code taken from one browser signs no other browser in
// (case 8), and it is refused at any address but its own.
func TestHandoffCodeIsBoundToItsBrowserAndAddress(t *testing.T) {
	srv, sender := testServer(t)
	anyGuard(t, srv)
	testGuardApp(t, srv, "other")
	c := newClient(t, srv.Handler())
	c.noHandoff = true
	loginAs(t, c, sender, "amy@example.com", nil)

	code := runToCode(t, c, "any.example.com", "/")
	victim := newClient(t, srv.Handler())
	if rec := victim.getURL(code); rec.Code == http.StatusFound || len(setCookieLines(rec, session.SessionCookie)) != 0 {
		t.Errorf("a code in a browser without the state: %d, %q", rec.Code, rec.Header().Values("Set-Cookie"))
	}
	// The code was spent by the refusal: the browser that began it cannot
	// use it either.
	if rec := c.getURL(code); len(setCookieLines(rec, session.SessionCookie)) != 0 {
		t.Error("a code refused once was accepted afterwards")
	}

	code = runToCode(t, c, "any.example.com", "/")
	// Begin a hand-off at the other address too, so the browser holds a
	// state there, then present any.example.com's code to it.
	_ = runToCode(t, c, "other.example.com", "/")
	moved := strings.Replace(code, "https://any.example.com", "https://other.example.com", 1)
	if rec := c.getURL(moved); len(setCookieLines(rec, session.SessionCookie)) != 0 {
		t.Error("a code was accepted at another address")
	}
}

// A return path that could leave the address, such as //evil.example,
// /\evil.example or /%2F%2Fevil.example, becomes the address's first page;
// a path on the address is kept (case 21).
func TestHandoffReturnPathStaysOnTheAddress(t *testing.T) {
	srv, sender := testServer(t)
	anyGuard(t, srv)
	c := newClient(t, srv.Handler())
	c.noHandoff = true
	loginAs(t, c, sender, "amy@example.com", nil)
	for rd, want := range map[string]string{
		"/notes/7":             "https://any.example.com/notes/7",
		"//evil.example":       "https://any.example.com/",
		`/\evil.example`:       "https://any.example.com/",
		"/%2F%2Fevil.example":  "https://any.example.com/",
		"/%5Cevil.example":     "https://any.example.com/",
		"/\tx":                 "https://any.example.com/",
		"https://evil.example": "https://any.example.com/",
		"":                     "https://any.example.com/",
	} {
		rec := c.getURL(runToCode(t, c, "any.example.com", rd))
		if got := rec.Header().Get("Location"); rec.Code != http.StatusFound || got != want {
			t.Errorf("rd=%q: %d to %q, want %q", rd, rec.Code, got, want)
		}
	}
}

// The sign-in host's hand-off refuses a return address that is not one of
// this server's app addresses: a signed-in browser goes to the sign-in
// host's own page, and nothing is sent elsewhere.
func TestHandoffRefusesAnAddressElsewhere(t *testing.T) {
	srv, sender := testServer(t)
	anyGuard(t, srv)
	c := newClient(t, srv.Handler())
	c.noHandoff = true
	loginAs(t, c, sender, "amy@example.com", nil)
	state := session.StateHash("x")
	for _, rd := range []string{"https://evil.example/", "https://example.com/", "https://auth.example.com/", "https://any.example.com:8443/", "//any.example.com/", "https://u@any.example.com/"} {
		rec := c.getURL("https://auth.example.com" + handoffPath + "?rd=" + url.QueryEscape(rd) + "&state=" + state)
		if loc := rec.Header().Get("Location"); !strings.HasPrefix(loc, "https://auth.example.com/") {
			t.Errorf("rd=%q: sent to %q", rd, loc)
		}
	}
}

// A browser not signed in at the sign-in host is sent to sign in, with the
// role guard's hints, and from there back through a fresh hand-off.
func TestHandoffSendsAStrangerToSignIn(t *testing.T) {
	srv, _ := testServer(t)
	g := anyGuard(t, srv)
	g["X-Forwarded-Uri"] = "/notes"
	c := newClient(t, srv.Handler())
	guard := c.get("/verify", g)
	start := c.getURL(guard.Header().Get("Location"))
	h := c.getURL(start.Header().Get("Location"))
	loc, err := url.Parse(h.Header().Get("Location"))
	if err != nil || h.Code != http.StatusFound || loc.Path != "/login" {
		t.Fatalf("hand-off for a stranger: %d to %q", h.Code, h.Header().Get("Location"))
	}
	// The hand-off names the address's origin alone, and the sign-in
	// returns the browser to the same hand-off, whose state cookie names
	// the path.
	hand, _ := url.Parse(start.Header().Get("Location"))
	if q := hand.Query(); q.Get("rd") != "https://any.example.com" || q.Get("state") == "" || hand.Path != handoffPath {
		t.Errorf("start sent the browser to %q, want the origin alone and the state", hand)
	}
	if q := loc.Query(); q.Get("rd") != "https://auth.example.com"+handoffPath+"?rd="+url.QueryEscape("https://any.example.com")+"&state="+hand.Query().Get("state") || q.Get("rqr") != "1" {
		t.Errorf("login query: %v", q)
	}
	if got := srv.loginRedirect(loc.Query().Get("rd")); got != loc.Query().Get("rd") {
		t.Errorf("after sign-in the browser goes to %q, want the hand-off again", got)
	}
	if got := srv.loginRedirect("https://any.example.com/notes"); got != "https://any.example.com"+startPath+"?rd=%2Fnotes" {
		t.Errorf("after sign-in the browser goes to %q, want the address's hand-off", got)
	}
}

// Every path under /_backbar is answered by the gateway by host: the
// hand-off only on the sign-in host, the start and the cookie only on an
// app address, by GET; anything else is 404, and other methods 405.
func TestBackbarPathsAreAnsweredByHost(t *testing.T) {
	srv, _ := testServer(t)
	anyGuard(t, srv)
	c := newClient(t, srv.Handler())
	for _, k := range []struct {
		method, url string
		want        int
	}{
		{"GET", "https://any.example.com" + startPath + "?rd=/", http.StatusFound},
		{"GET", "https://any.example.com/_backbar/unknown", http.StatusNotFound},
		{"GET", "https://any.example.com/_backbar", http.StatusNotFound},
		{"GET", "https://any.example.com/_BACKBAR/start", http.StatusNotFound},
		{"GET", "https://any.example.com/%5Fbackbar/x", http.StatusNotFound},
		{"GET", "https://any.example.com" + handoffPath, http.StatusNotFound},
		{"POST", "https://any.example.com" + startPath, http.StatusMethodNotAllowed},
		{"GET", "https://auth.example.com" + startPath, http.StatusNotFound},
		{"GET", "https://auth.example.com" + sessionPath, http.StatusNotFound},
		{"GET", "https://nope.example.com" + startPath, http.StatusNotFound},
	} {
		req := httptest.NewRequest(k.method, k.url, nil)
		if rec := c.once(req); rec.Code != k.want {
			t.Errorf("%s %s: %d, want %d", k.method, k.url, rec.Code, k.want)
		}
	}
	// A request whose X-Forwarded-Host names another host is refused.
	req := httptest.NewRequest("GET", "https://any.example.com"+startPath, nil)
	req.Header.Set("X-Forwarded-Host", "auth.example.com")
	if rec := c.once(req); rec.Code != http.StatusNotFound {
		t.Errorf("a forwarded host that differs: %d", rec.Code)
	}
}

// A guard's request with no session at an app address is sent to the
// address's own /_backbar/start, never straight to the sign-in host.
func TestVerifyStartsAHandoff(t *testing.T) {
	srv, _ := testServer(t)
	g := anyGuard(t, srv)
	g["X-Forwarded-Uri"] = "/notes/3?a=b"
	rec := newClient(t, srv.Handler()).get("/verify", g)
	if want := "https://any.example.com" + startPath + "?rd=" + url.QueryEscape("/notes/3?a=b"); rec.Code != http.StatusFound || rec.Header().Get("Location") != want {
		t.Errorf("/verify: %d to %q, want %q", rec.Code, rec.Header().Get("Location"), want)
	}
	if len(rec.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("/verify wrote a cookie before the start")
	}
}

// Visits by another browser at the same address must never affect a hint.
// An app may list only its card pages, so an unrecorded guard can need
// either role. Even a request for the same path cannot supply a role.
func TestHandoffRoleHints(t *testing.T) {
	server := func(manifest string) *Server {
		t.Helper()
		srv, _ := serverWithRoles(t, "", manifest)
		assignDomains(t, srv, "enquiries", "admin", "staff", "staff.example")
		mustAssign(t, srv, store.RoleAssignment{App: "enquiries", Role: "user", Kind: store.AssignGuests})
		return srv
	}
	srv := server(testAppRoles)
	start := func(path, want string) {
		t.Helper()
		origin := "https://enquiries.example.com"
		raw := origin + startPath + "?rd=" + url.QueryEscape(path) + "&rqd=wrong.example&rqr=0&rhd=wrong.example"
		res := newClient(t, srv.Handler()).get(raw, roleGuard("enquiries", "admin"))
		u, err := url.Parse(res.Header().Get("Location"))
		if err != nil || res.Code != http.StatusFound || u.Path != handoffPath || u.Query().Get("rd") != origin || !session.ValidStateHash(u.Query().Get("state")) {
			t.Fatalf("start %q failed", path)
		}
		if got := hintParams(u.Query()); got != want {
			t.Errorf("start %q: hint %q, want %q", path, got, want)
		}
	}
	const path = "/inbox?view=mine"
	start(path, "&rqr=1")
	for _, role := range []string{"user", "admin"} {
		g := roleGuard("enquiries", role)
		g["X-Forwarded-Uri"] = path
		rec := newClient(t, srv.Handler()).get("/verify", g)
		if want := "https://enquiries.example.com" + startPath + "?rd=" + url.QueryEscape(path); rec.Code != 302 || rec.Header().Get("Location") != want {
			t.Fatalf("%s guard: %d to %q", role, rec.Code, rec.Header().Get("Location"))
		}
		start(path, "&rqr=1")
	}
	// The declaration supplies the hint, even on a fresh browser.
	const routes = testAppRoles +
		"@path\tenquiries\t/admin/*\tuser\n@open\tenquiries\t/public\twelcome\n" +
		"@path\tenquiries\t*\tadmin\n"
	srv = server(routes)
	start(path, "&rqd=staff.example")
	for _, path := range []string{"/admin/x?a=1", "/ADMIN/x", "/ad%6Din/x", "/q/../admin/x", "/q//admin/x", "/public", "//invalid.example"} {
		start(path, "&rqr=1")
	}
	srv = server(strings.Replace(routes, "/admin/*", "/Admin/*", 1))
	start("/admin/x", "&rqr=1")
	// A legacy proxy can read this as a glob and serve the guest route.
	srv = server(strings.Replace(routes, "/admin/*", "/room[12]", 1))
	start("/room1", "&rqr=1")
	srv = server(strings.ReplaceAll(routes, "canteen.{$DOMAIN}", "enquiries.{$DOMAIN}"))
	start(path, "&rqr=1")
}
