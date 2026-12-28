//go:build demo

package server

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/internal/config"
	"github.com/backbar-dev/interlock/internal/ratelimit"
	"github.com/backbar-dev/interlock/internal/session"
	"github.com/backbar-dev/interlock/internal/store"
)

const (
	testRD      = "https://enquiries.demo.test/"
	testRoleMap = "admin\tenquiries\tadmin\nadmin\tenquiries\tuser\nmember\tenquiries\tuser\n"
	adminAddr   = "admin@example.com"
	memberAddr  = "member@example.com"
)

// demoWorld is a demonstration server with the two shared accounts' roles,
// on the demonstration's domain.
type demoWorld struct {
	srv *Server
	st  *store.SQLite
}

func newDemoWorld(t *testing.T) *demoWorld {
	t.Helper()
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	srv, _ := testServerNoStaff(t, func(c *config.Config) {
		c.PublicURL = "https://auth.demo.test"
		c.Domain = "demo.test"
		c.DemoDomain = "demo.test"
		c.CookieDomain = ".demo.test"
		c.DefaultRedirect = testRD
		c.AdminEmails = nil
		c.EmailBackend = "capture"
		c.EmailFrom = ""
		c.AppRolesFile = write("app-roles.tsv", testAppRoles)
		c.DemoPersonaRolesFile = write("persona-roles.tsv", testRoleMap)
		c.SessionTTL, c.SessionRenew, c.SessionMaxAge = time.Hour, 30*time.Minute, 12*time.Hour
	})
	withSigner(t, srv)
	st, ok := srv.store.(*store.SQLite)
	if !ok {
		t.Fatalf("the test server's store is %T", srv.store)
	}
	if err := srv.StartDemo(st); err != nil {
		t.Fatal(err)
	}
	return &demoWorld{srv: srv, st: st}
}

// csrfOf is the form token a browser's cookie holds, as the page's hidden
// field carries it.
func demoCSRF(c *client) string {
	for name, ck := range c.cookies {
		if strings.Contains(name, session.CSRFCookie) {
			return ck.Value
		}
	}
	return ""
}

// ownPost posts a form from the sign-in host's own page.
func (w *demoWorld) ownPost(c *client, path string, form url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Host = w.srv.authHost()
	req.Header.Set("Origin", w.srv.publicOrigin())
	return c.do(req)
}

// signIn gives a browser a session of the account as, through the button of
// the switch's page.
func (w *demoWorld) signIn(t *testing.T, c *client, as string) {
	t.Helper()
	tok := formValue(c.get("/demo/switch?as="+as, nil).Body.String(), "csrf")
	if rec := w.ownPost(c, "/demo/switch", url.Values{"csrf": {tok}, "as": {as}, "rd": {testRD}}); rec.Code != http.StatusSeeOther {
		t.Fatalf("/demo/switch: %d %.300s", rec.Code, rec.Body)
	}
}

// sessionsOf is how many live sessions carry address.
func (w *demoWorld) sessionsOf(address string) int {
	w.srv.live.mu.Lock()
	defer w.srv.live.mu.Unlock()
	n := 0
	for _, x := range w.srv.live.byID {
		if x.Email == address {
			n++
		}
	}
	return n
}

// guardAsks is what the gateway answers a role guard on the app's host.
func guardAsks(c *client, role string) *httptest.ResponseRecorder {
	return c.get("/verify", map[string]string{"X-Auth-App": "enquiries", "X-Auth-Role": role,
		"X-Forwarded-Host": "enquiries.demo.test", "X-Forwarded-Proto": "https", "X-Forwarded-Uri": "/"})
}

// visitor is a browser on the demonstration, with its proxy: it keeps
// cookies by host, follows at most twenty redirects as browsers do, and asks
// /verify before an app's page, as Caddy does.
type visitor struct {
	t         testing.TB
	h         http.Handler
	jar       http.CookieJar // nil keeps no cookies
	ip        string
	trail     []string // every address asked for in the last visit
	appRefuse bool     // the app sends every page back to the hand-off
	verified  http.Header
}

func (w *demoWorld) visitor(t testing.TB) *visitor {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &visitor{t: t, h: w.srv.Handler(), jar: jar, ip: "192.0.2.7"}
}

// pageLoad is the fetch metadata of an address the visitor typed.
var pageLoad = map[string]string{"Sec-Fetch-Site": "none", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Sec-Fetch-User": "?1"}

func with(h map[string]string, kv ...string) map[string]string {
	out := map[string]string{}
	for k, v := range h {
		out[k] = v
	}
	for i := 0; i < len(kv); i += 2 {
		out[kv[i]] = kv[i+1]
	}
	return out
}

// one asks for a single address. An app's page is answered "app" with 200
// once /verify admits the request.
func (v *visitor) one(method, raw string, hdr map[string]string, form url.Values) *httptest.ResponseRecorder {
	v.t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		v.t.Fatal(err)
	}
	ask, verify := u.RequestURI(), false
	if u.Host != "auth.demo.test" && !underBackbar(u.Path) {
		ask, verify = "/verify", true
	}
	m := method
	if verify {
		m = http.MethodGet
	}
	req := httptest.NewRequest(m, ask, strings.NewReader(form.Encode()))
	req.Host = u.Host
	req.RemoteAddr = v.ip + ":1234"
	if strings.Contains(v.ip, ":") {
		req.RemoteAddr = "[" + v.ip + "]:1234"
	}
	for k, x := range hdr {
		req.Header.Set(k, x)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if verify {
		for k, x := range map[string]string{"X-Auth-App": "enquiries", "X-Auth-Role": "user", "X-Forwarded-Host": u.Host,
			"X-Forwarded-Proto": "https", "X-Forwarded-Uri": u.RequestURI(), "X-Forwarded-Method": method} {
			req.Header.Set(k, x)
		}
		if strings.HasPrefix(u.Path, "/admin") {
			req.Header.Set("X-Auth-Role", "admin")
		}
	}
	if v.jar != nil {
		for _, c := range v.jar.Cookies(u) {
			req.AddCookie(c)
		}
	}
	rec := httptest.NewRecorder()
	v.h.ServeHTTP(rec, req)
	if v.jar != nil {
		v.jar.SetCookies(u, rec.Result().Cookies())
	}
	if verify && rec.Code == http.StatusOK {
		v.verified = rec.Header()
		page := httptest.NewRecorder()
		if v.appRefuse {
			page.Header().Set("Location", "https://"+u.Host+startPath+"?rd="+url.QueryEscape(u.RequestURI()))
			page.WriteHeader(http.StatusFound)
			return page
		}
		page.WriteString("app " + method + " " + u.RequestURI())
		return page
	}
	return rec
}

// open follows an address to the page it ends at, as a browser does.
func (v *visitor) open(raw string, hdr map[string]string) *httptest.ResponseRecorder {
	v.t.Helper()
	return v.follow(http.MethodGet, raw, hdr, nil)
}

func (v *visitor) follow(method, raw string, hdr map[string]string, form url.Values) *httptest.ResponseRecorder {
	v.t.Helper()
	v.trail = nil
	for range 21 {
		v.trail = append(v.trail, method+" "+raw)
		rec := v.one(method, raw, hdr, form)
		if rec.Code != http.StatusFound && rec.Code != http.StatusSeeOther {
			return rec
		}
		from, _ := url.Parse(raw)
		to, err := from.Parse(rec.Header().Get("Location"))
		if err != nil {
			v.t.Fatal(err)
		}
		method, raw, form = http.MethodGet, to.String(), nil
	}
	v.t.Fatalf("too many redirects:\n%s", strings.Join(v.trail, "\n"))
	return nil
}

// at asserts that the visit ended on the app's page at path as address.
func (v *visitor) at(rec *httptest.ResponseRecorder, path, address string) {
	v.t.Helper()
	if rec.Code != http.StatusOK || rec.Body.String() != "app GET "+path || v.verified.Get("Remote-Email") != address {
		v.t.Fatalf("the visit ended at %d %.300q as %q:\n%s", rec.Code, rec.Body, v.verified.Get("Remote-Email"), strings.Join(v.trail, "\n"))
	}
}

// sidOf is the session behind the visitor's cookie at the app.
func (w *demoWorld) sidOf(v *visitor) int64 {
	u, _ := url.Parse(pageURL)
	req := httptest.NewRequest(http.MethodGet, pageURL, nil)
	for _, c := range v.jar.Cookies(u) {
		req.AddCookie(c)
	}
	if x, _ := w.srv.resolveSession(withAddress(req, u.Host), w.srv.now()); x != nil {
		return x.ID
	}
	return 0
}

func (w *demoWorld) sessions() int { return w.sessionsOf(adminAddr) + w.sessionsOf(memberAddr) }

const (
	authURL = "https://auth.demo.test"
	pageURL = "https://enquiries.demo.test/list?page=2"
	page2   = "/list?page=2"
)

// 1: a visitor who opens an app's page is given the member's session by
// redirects alone, and lands on that page. A second page asks for nothing.
func TestDemoVisitIsRedirectsOnly(t *testing.T) {
	w := newDemoWorld(t)
	v := w.visitor(t)
	v.at(v.open(pageURL, pageLoad), page2, memberAddr)
	if len(v.trail) != 8 || w.sessions() != 1 {
		t.Errorf("%d sessions, %d addresses:\n%s", w.sessions(), len(v.trail), strings.Join(v.trail, "\n"))
	}
	if got := v.verified.Get("Remote-Roles"); got != "user" {
		t.Errorf("the member's roles: %q", got)
	}
	if v.verified.Get("Remote-Assertion") == "" {
		t.Error("no signed assertion")
	}
	v.at(v.open(pageURL, pageLoad), page2, memberAddr)
	if len(v.trail) != 1 || w.sessions() != 1 {
		t.Errorf("a second page: %d sessions, %v", w.sessions(), v.trail)
	}
	// The sign-in host itself, opened directly, goes to the front page.
	d := w.visitor(t)
	d.at(d.open(authURL+"/", pageLoad), "/", memberAddr)
	// The deploy check's bare request is answered 200 and starts nothing.
	before := w.sessions()
	if rec := w.visitor(t).one(http.MethodGet, authURL+"/login", nil, nil); rec.Code != http.StatusOK || w.sessions() != before || len(rec.Result().Cookies()) != 0 ||
		!strings.Contains(rec.Body.String(), msgDemoGoIn) {
		t.Errorf("the deploy check: %d %.300s", rec.Code, rec.Body)
	}
	// A browser too old to send fetch metadata gets in as well.
	old := w.visitor(t)
	old.at(old.open(pageURL, nil), page2, memberAddr)
}

// 1: the session is not renewed past its longest life, and the visitor is
// given the next one without noticing, as they are after a reset, which
// ends every session at once.
func TestDemoVisitorsReturnAfterAResetOrExpiry(t *testing.T) {
	w := newDemoWorld(t)
	v := w.visitor(t)
	v.at(v.open(pageURL, pageLoad), page2, memberAddr)
	later := time.Now().Add(12*time.Hour + time.Minute)
	w.srv.now = func() time.Time { return later }
	v.at(v.open(pageURL, pageLoad), page2, memberAddr)
	// The reset: the same browser, a new server with an empty database.
	w2 := newDemoWorld(t)
	v.h = w2.srv.Handler()
	v.at(v.open(pageURL, pageLoad), page2, memberAddr)
	if w2.sessions() != 1 {
		t.Errorf("%d sessions after the reset", w2.sessions())
	}
}

// 1: a form sent after the session has gone returns the visitor to the
// page the form was on, never to an address that takes only a POST, and
// tells htmx to load the page again.
func TestDemoFormAfterTheSessionHasGone(t *testing.T) {
	w := newDemoWorld(t)
	own := with(pageLoad, "Sec-Fetch-Site", "same-origin")
	for referer, want := range map[string]string{
		"https://enquiries.demo.test/new?kind=a": "/new?kind=a", "": "/", "https://evil.example/x": "/", "https://auth.demo.test/x": "/",
	} {
		v := w.visitor(t)
		v.at(v.follow(http.MethodPost, "https://enquiries.demo.test/save", with(own, "Referer", referer), url.Values{"a": {"b"}}), want, memberAddr)
	}
	v := w.visitor(t)
	rec := v.follow(http.MethodPost, "https://enquiries.demo.test/save", map[string]string{"HX-Request": "true", "Sec-Fetch-Mode": "cors"}, url.Values{"a": {"b"}})
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("HX-Refresh") != "true" {
		t.Errorf("htmx is told %d %v", rec.Code, rec.Header())
	}
	// With a session, the form goes through.
	v.open(pageURL, pageLoad)
	if rec := v.one(http.MethodPost, "https://enquiries.demo.test/save", own, url.Values{"a": {"b"}}); rec.Code != http.StatusOK || rec.Body.String() != "app POST /save" {
		t.Errorf("a form with a session: %d %q", rec.Code, rec.Body)
	}
}

// 2: a browser that keeps no cookies is told so after one try, and no
// session is made for it.
func TestDemoWithoutCookies(t *testing.T) {
	w := newDemoWorld(t)
	v := w.visitor(t)
	v.jar = nil
	rec := v.open(pageURL, pageLoad)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), msgDemoCookiesTitle) || len(v.trail) != 5 {
		t.Errorf("%d %.300q after\n%s", rec.Code, rec.Body, strings.Join(v.trail, "\n"))
	}
	if w.sessions() != 0 {
		t.Errorf("%d sessions for a browser with no cookies", w.sessions())
	}
}

// sessionless is a cookie jar that drops the sign-in host's session.
type sessionless struct{ http.CookieJar }

func (j sessionless) SetCookies(u *url.URL, cs []*http.Cookie) {
	var kept []*http.Cookie
	for _, c := range cs {
		if !strings.Contains(c.Name, session.SessionCookie) {
			kept = append(kept, c)
		}
	}
	j.CookieJar.SetCookies(u, kept)
}

// 2: a browser that drops the session is stopped after one, and each press
// of the page's button is one more try. An app that refuses the session is
// stopped before the browser gives up.
func TestDemoStopsGoingRound(t *testing.T) {
	w := newDemoWorld(t)
	v := w.visitor(t)
	v.jar = sessionless{v.jar}
	for try := 1; try <= 3; try++ {
		rec := v.open(pageURL, pageLoad)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), msgDemoStoppedTitle) || w.sessions() != try {
			t.Fatalf("try %d: %d %.200q, %d sessions, after\n%s", try, rec.Code, rec.Body, w.sessions(), strings.Join(v.trail, "\n"))
		}
	}
	r := w.visitor(t)
	r.appRefuse = true
	before := w.sessions()
	rec := r.open(pageURL, pageLoad)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), msgDemoStoppedTitle) || w.sessions() != before+1 {
		t.Errorf("an app that refuses: %d, %d sessions more", rec.Code, w.sessions()-before)
	}
}

// 6: HEAD, prefetches, frames, images and scripts start no session and set
// no cookie.
func TestDemoOnlyAPageLoadStartsASession(t *testing.T) {
	w := newDemoWorld(t)
	trying := func() *visitor {
		v := w.visitor(t)
		v.one(http.MethodGet, authURL+"/login", pageLoad, nil)
		return v
	}
	for name, hdr := range map[string]map[string]string{
		"a prefetch":          with(pageLoad, "Sec-Purpose", "prefetch"),
		"a prerender":         with(pageLoad, "Sec-Purpose", "prefetch;prerender"),
		"an old prefetch":     {"Purpose": "prefetch"},
		"Firefox's prefetch":  {"X-Moz": "prefetch"},
		"Safari's preview":    {"X-Purpose": "preview"},
		"an image":            {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "image"},
		"a frame":             with(pageLoad, "Sec-Fetch-Dest", "iframe"),
		"a script's own call": {"Sec-Fetch-Site": "same-site", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"},
	} {
		for _, p := range []string{"/login", "/demo/enter", "/demo/switch?as=admin"} {
			if rec := trying().one(http.MethodGet, authURL+p, hdr, nil); rec.Code < 400 || len(rec.Result().Cookies()) != 0 {
				t.Errorf("%s of %s: %d %v", name, p, rec.Code, rec.Result().Cookies())
			}
		}
	}
	for _, p := range []string{"/login", "/demo/enter", "/demo/switch?as=admin"} {
		if rec := trying().one(http.MethodHead, authURL+p, with(pageLoad, "Sec-Fetch-Site", "same-site"), nil); rec.Code != http.StatusOK || len(rec.Result().Cookies()) != 0 {
			t.Errorf("HEAD %s: %d %v", p, rec.Code, rec.Result().Cookies())
		}
	}
	if w.sessions() != 0 {
		t.Errorf("%d sessions", w.sessions())
	}
}

// 3: one press on an app's own link switches account and back, and returns
// to the page.
func TestDemoSwitchIsOnePress(t *testing.T) {
	w := newDemoWorld(t)
	v := w.visitor(t)
	v.open(pageURL, pageLoad)
	press := with(pageLoad, "Sec-Fetch-Site", "same-site")
	link := authURL + "/demo/switch?rd=" + url.QueryEscape(pageURL) + "&as="
	v.at(v.open(link+"admin", press), page2, adminAddr)
	if got := v.verified.Get("Remote-Roles"); got != "admin,user" {
		t.Errorf("the administrator's roles: %q", got)
	}
	if w.sessionsOf(memberAddr) != 0 || w.sessionsOf(adminAddr) != 1 {
		t.Errorf("sessions: %d member, %d administrator", w.sessionsOf(memberAddr), w.sessionsOf(adminAddr))
	}
	v.at(v.open(link+"member", press), page2, memberAddr)
	if w.sessionsOf(memberAddr) != 1 || w.sessionsOf(adminAddr) != 0 {
		t.Errorf("sessions after going back: %d member, %d administrator", w.sessionsOf(memberAddr), w.sessionsOf(adminAddr))
	}
	// A visitor whose session has expired switches with the same press.
	n := w.visitor(t)
	n.at(n.open(link+"admin", press), page2, adminAddr)
	// The member at an administrator's page is offered the switch there.
	m := w.visitor(t)
	rec := m.open("https://enquiries.demo.test/admin", pageLoad)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `href="https://auth.demo.test/demo/switch?as=admin&amp;rd=https%3A%2F%2Fenquiries.demo.test%2Fadmin"`) {
		t.Fatalf("the member at the administrator's page: %d %.1200s", rec.Code, rec.Body)
	}
	m.at(m.open(authURL+"/demo/switch?as=admin&rd=https%3A%2F%2Fenquiries.demo.test%2Fadmin", with(pageLoad, "Sec-Fetch-Site", "same-origin")), "/admin", adminAddr)
}

// 3: nothing but that press, or the button of the gateway's own page,
// switches: not another site, not a browser that does not say where the
// request came from, and not a post without the form token.
func TestDemoSwitchNeedsAPress(t *testing.T) {
	w := newDemoWorld(t)
	v := w.visitor(t)
	v.open(pageURL, pageLoad)
	unmoved := func(what string) {
		t.Helper()
		if w.sessionsOf(memberAddr) != 1 || w.sessionsOf(adminAddr) != 0 {
			t.Fatalf("%s switched the visitor", what)
		}
	}
	for name, hdr := range map[string]map[string]string{
		"another site":          with(pageLoad, "Sec-Fetch-Site", "cross-site"),
		"a typed address":       pageLoad,
		"a browser that is old": nil,
		"half the metadata":     {"Sec-Fetch-Site": "same-site"},
	} {
		rec := v.one(http.MethodGet, authURL+"/demo/switch?as=admin&rd="+url.QueryEscape(pageURL), hdr, nil)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `name="as" value="admin"`) || !strings.Contains(rec.Body.String(), fmt.Sprintf(msgDemoSwitchStay, memberAddr)) {
			t.Errorf("%s is shown %d %.300s", name, rec.Code, rec.Body)
		}
		unmoved(name)
	}
	tok := formValue(v.one(http.MethodGet, authURL+"/demo/switch?as=admin", pageLoad, nil).Body.String(), "csrf")
	form := func(kv ...string) url.Values {
		f := url.Values{"csrf": {tok}, "as": {"admin"}, "rd": {pageURL}}
		for i := 0; i < len(kv); i += 2 {
			f[kv[i]] = strings.Split(kv[i+1], "|")
		}
		return f
	}
	own := map[string]string{"Origin": authURL, "Sec-Fetch-Site": "same-origin"}
	for name, tc := range map[string]struct {
		hdr  map[string]string
		form url.Values
		want int
	}{
		"another site":          {map[string]string{"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"}, form(), 403},
		"another site, old":     {map[string]string{"Origin": "https://evil.example"}, form(), 403},
		"a look-alike":          {map[string]string{"Origin": "https://auth.demo.test.evil.example"}, form(), 403},
		"a sibling's page":      {map[string]string{"Origin": "https://enquiries.demo.test", "Sec-Fetch-Site": "same-site"}, form(), 403},
		"no origin, cross-site": {map[string]string{"Origin": "null", "Sec-Fetch-Site": "cross-site"}, form(), 403},
		"no form token":         {own, form("csrf", ""), 403},
		"a forged token":        {own, form("csrf", "forged"), 403},
		"no such account":       {own, form("as", "owner"), 400},
		"an address":            {own, form("as", adminAddr), 400},
		"two accounts":          {own, form("as", "admin|member"), 400},
		"two destinations":      {own, form("rd", testRD+"|https://evil.example/"), 400},
	} {
		if rec := v.one(http.MethodPost, authURL+"/demo/switch", tc.hdr, tc.form); rec.Code != tc.want {
			t.Errorf("%s: %d, want %d", name, rec.Code, tc.want)
		}
		unmoved(name)
	}
	press := with(pageLoad, "Sec-Fetch-Site", "same-site")
	for _, q := range []string{"as=owner", "as=", "", "as=member&as=admin", "as=admin&x=1", "as=Admin", "as=admin@example.com", "rd=" + url.QueryEscape(testRD), "as=admin&rd=a&rd=b"} {
		if rec := v.one(http.MethodGet, authURL+"/demo/switch?"+q, press, nil); rec.Code != http.StatusBadRequest {
			t.Errorf("/demo/switch?%s: %d", q, rec.Code)
		}
		unmoved(q)
	}
	v.at(v.follow(http.MethodPost, authURL+"/demo/switch", own, form()), page2, adminAddr)
}

// 4: signing out ends on a page that says so, on either host, and the
// visitor is signed in again only by its link. Another site cannot sign
// anyone out.
func TestDemoSignOutStays(t *testing.T) {
	w := newDemoWorld(t)
	v := w.visitor(t)
	own := map[string]string{"Origin": authURL, "Sec-Fetch-Site": "same-origin"}
	foreign := map[string]string{"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"}
	v.open(pageURL, pageLoad)
	for _, host := range []string{authURL, "https://enquiries.demo.test"} {
		if rec := v.one(http.MethodPost, host+signOutPath, foreign, url.Values{}); rec.Code != http.StatusForbidden || w.sessions() != 1 {
			t.Fatalf("another site's sign-out at %s: %d", host, rec.Code)
		}
	}
	rec := v.follow(http.MethodPost, authURL+signOutPath, own, url.Values{"rd": {pageURL}})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), msgDemoSignedOutTitle) || w.sessions() != 0 ||
		!strings.Contains(rec.Body.String(), `href="`+authURL+`/login?rd=`+url.QueryEscape(pageURL)+`"`) {
		t.Fatalf("after a sign-out: %d, %d sessions, %.600s\n%s", rec.Code, w.sessions(), rec.Body, strings.Join(v.trail, "\n"))
	}
	v.at(v.open(authURL+"/login?rd="+url.QueryEscape(pageURL), with(pageLoad, "Sec-Fetch-Site", "same-origin")), page2, memberAddr)
	// The app's own sign-out answers on the app's host.
	rec = v.one(http.MethodPost, "https://enquiries.demo.test"+signOutPath, map[string]string{"Origin": "https://enquiries.demo.test", "Sec-Fetch-Site": "same-origin"}, url.Values{})
	if rec.Code != http.StatusOK || w.sessions() != 0 || !strings.Contains(rec.Body.String(), `href="`+authURL+`/login">`+msgDemoGoBackIn+"<") ||
		!strings.Contains(rec.Body.String(), msgDemoSignedOutTitle) {
		t.Fatalf("an app's sign-out: %d, %d sessions, %.600s", rec.Code, w.sessions(), rec.Body)
	}
	v.at(v.open(authURL+"/login", with(pageLoad, "Sec-Fetch-Site", "same-site")), "/", memberAddr)
}

// 7: no destination outside the demonstration's own domain is followed.
func TestDemoNoOpenRedirect(t *testing.T) {
	w := newDemoWorld(t)
	press := with(pageLoad, "Sec-Fetch-Site", "same-site")
	for _, rd := range []string{"https://evil.example/", "//evil.example", "https://demo.test.evil.example/", "https://evildemo.test/", "javascript:alert(1)",
		"http://enquiries.demo.test/", "https://enquiries.demo.test@evil.example/", "https://other.demo.test/", "\\\\evil.example"} {
		for _, p := range []string{"/login?rd=", "/demo/enter?rd=", "/demo/switch?as=admin&rd=", "/demo/signed-out?rd="} {
			v := w.visitor(t)
			v.one(http.MethodGet, authURL+"/login", pageLoad, nil)
			for next, i := authURL+p+url.QueryEscape(rd), 0; i < 12; i++ {
				rec := v.one(http.MethodGet, next, press, nil)
				if strings.Contains(rec.Body.String(), `href="`+rd) {
					t.Errorf("%s%s: a link to it", p, rd)
				}
				loc := rec.Header().Get("Location")
				if loc == "" {
					break
				}
				u, err := url.Parse(loc)
				if err != nil || (u.Host != "auth.demo.test" && u.Host != "enquiries.demo.test") {
					t.Errorf("%s%s goes to %q", p, rd, loc)
					break
				}
				next = loc
			}
		}
	}
}

// 7: only the two shared accounts can ever hold a session.
func TestDemoOnlyTheTwoAccounts(t *testing.T) {
	w := newDemoWorld(t)
	for _, a := range []string{"someone@example.com", "Admin@example.com", "x@demo.example.invalid", ""} {
		if err := w.srv.startSession(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), session.Identity{Email: a}, time.Hour, w.srv.now()); err == nil {
			t.Errorf("%q was given a session", a)
		}
	}
	if rec := httptest.NewRecorder(); w.srv.demoAccountFor(rec, &session.State{Email: memberAddr}) || rec.Code != http.StatusNotFound {
		t.Error("an emailed code would sign someone in")
	}
}

// 6: one address is refused past its share while its neighbours and other
// networks get in, and a hospital's visitors behind one address all do.
func TestDemoEntriesAreLimited(t *testing.T) {
	w := newDemoWorld(t)
	enter := func(ip string) int {
		v := w.visitor(t)
		v.ip = ip
		return v.open(pageURL, pageLoad).Code
	}
	for i := range demoEntriesPerClient {
		if code := enter("192.0.2.7"); code != http.StatusOK {
			t.Fatalf("visitor %d behind one address: %d", i+1, code)
		}
	}
	if code := enter("192.0.2.7"); code != http.StatusTooManyRequests {
		t.Errorf("past the address's share: %d", code)
	}
	for _, ip := range []string{"192.0.2.8", "2001:db8::1"} {
		if code := enter(ip); code != http.StatusOK {
			t.Errorf("a visitor at %s: %d", ip, code)
		}
	}
	// One IPv6 /48 has a network's share, however many /56s it uses.
	in := 0
	for i := range demoEntriesPerNetwork + 100 {
		if enter(fmt.Sprintf("2001:db8:ab:%02x00::1", i%256)) == http.StatusOK {
			in++
		}
	}
	if in != demoEntriesPerNetwork {
		t.Errorf("one /48 started %d sessions, not %d", in, demoEntriesPerNetwork)
	}
}

// 6: a browser that keeps its session but drops each app's cookie cannot
// make the database grow: the session ends at demoMaxAddresses.
func TestDemoAppCookiesAreBounded(t *testing.T) {
	w := newDemoWorld(t)
	v := w.visitor(t)
	v.open(pageURL, pageLoad)
	most := 0
	w.srv.demo.rounds = ratelimit.New(1000, time.Minute)
	for range 200 {
		v.open("https://enquiries.demo.test/_backbar/start?rd=%2F", pageLoad)
		u, _ := url.Parse("https://enquiries.demo.test/")
		v.jar.SetCookies(u, []*http.Cookie{{Name: session.SessionCookie, MaxAge: -1, Path: "/", Secure: true}})
		w.srv.live.mu.RLock()
		most = max(most, len(w.srv.live.addrs))
		w.srv.live.mu.RUnlock()
	}
	if most < demoMaxAddresses || most > demoMaxAddresses+1 || w.sessions() > 1 {
		t.Errorf("at most %d app cookies, %d sessions", most, w.sessions())
	}
}

// 6: ten thousand visits by robots, from many networks: half keep no
// cookies, half keep them. The sessions stay within their number, the
// database and memory within bounds, and a person who reads on meanwhile
// keeps the session they began with. The visits are an hour's.
func TestDemoTenThousandRobots(t *testing.T) {
	w := newDemoWorld(t)
	person := w.visitor(t)
	person.at(person.open(pageURL, pageLoad), page2, memberAddr)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	refused, base, mine := 0, time.Now(), w.sidOf(person)
	for i := range 10000 {
		now := base.Add(time.Duration(i) * 360 * time.Millisecond)
		w.srv.now = func() time.Time { return now }
		if i%200 == 0 {
			person.at(person.open(pageURL, pageLoad), page2, memberAddr)
		}
		v := w.visitor(t)
		v.ip = fmt.Sprintf("10.%d.%d.%d", i%40, i%7, i%200)
		if i%2 == 0 {
			v.jar = nil
		}
		if rec := v.open(pageURL, nil); rec.Code != http.StatusOK {
			refused++
		}
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	if n := w.sessions(); n > demoMaxSessions || n < demoMaxSessions/2 {
		t.Errorf("%d sessions are kept, the most is %d", n, demoMaxSessions)
	}
	var size int64
	path, _ := testDBPaths.Load(w.srv)
	for _, suffix := range []string{"", "-wal"} {
		if fi, err := os.Stat(path.(string) + suffix); err == nil {
			size += fi.Size()
		}
	}
	grown := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	t.Logf("%d refused, %d sessions, database %d KiB, heap grown by %d KiB", refused, w.sessions(), size>>10, grown>>10)
	if size == 0 || size > 32<<20 {
		t.Errorf("the database is %d bytes", size)
	}
	if grown > 32<<20 {
		t.Errorf("the heap grew by %d bytes", grown)
	}
	person.at(person.open(pageURL, pageLoad), page2, memberAddr)
	if got := w.sidOf(person); got != mine {
		t.Errorf("the reader's session is %d, and was %d", got, mine)
	}
}

// formValue is a hidden field's value in a page.
func formValue(page, name string) string {
	i := strings.Index(page, `name="`+name+`" value="`)
	if i < 0 {
		return ""
	}
	rest := page[i+len(`name="`+name+`" value="`):]
	return rest[:strings.Index(rest, `"`)]
}

// 5: Your sessions is closed, and "Sign out on every device" signs out this
// browser alone, so one visitor can neither see nor end another's session.
func TestDemoSessionsAreClosed(t *testing.T) {
	w := newDemoWorld(t)
	a, b := newClient(t, w.srv.Handler()), newClient(t, w.srv.Handler())
	w.signIn(t, a, "admin")
	w.signIn(t, b, "admin")
	if w.sessionsOf(adminAddr) != 2 {
		t.Fatalf("sessions: %d", w.sessionsOf(adminAddr))
	}
	for _, p := range []string{"/sessions", "/sessions/end-one", "/sessions/end-others"} {
		if rec := a.get(p, nil); rec.Code != http.StatusNotFound {
			t.Errorf("GET %s: %d", p, rec.Code)
		}
		if rec := w.ownPost(a, p, url.Values{"csrf": {demoCSRF(a)}}); rec.Code != http.StatusNotFound || w.sessionsOf(adminAddr) != 2 {
			t.Errorf("POST %s: %d", p, rec.Code)
		}
	}
	if welcome := a.get("/welcome", nil).Body.String(); strings.Contains(welcome, `href="/sessions"`) {
		t.Error("the welcome page links to Your sessions")
	}
	out := a.get("/account/session", nil).Body.String()
	if strings.Contains(out, "everywhere") || strings.Contains(out, "every device") || !strings.Contains(out, fmt.Sprintf(msgDemoSignOutBody, adminAddr)) {
		t.Errorf("the sign-out page: %.600s", out)
	}
	// A crafted "every device" signs out A alone.
	if rec := w.ownPost(a, "/_backbar/sign-out", url.Values{"everywhere": {"1"}}); rec.Code/100 != 3 && rec.Code != http.StatusOK {
		t.Fatalf("sign out: %d", rec.Code)
	}
	if w.sessionsOf(adminAddr) != 1 {
		t.Errorf("A's sign-out on every device left %d sessions, want B's alone", w.sessionsOf(adminAddr))
	}
	if v := guardAsks(b, "user"); v.Code != http.StatusOK {
		t.Errorf("B after A's sign-out: %d", v.Code)
	}
}

// Every route that takes a typed address, enrols a credential or lists
// sessions answers as an unknown path. A new route of that kind fails here
// until it is decided on.
func TestDemoClosedRoutes(t *testing.T) {
	w := newDemoWorld(t)
	answersAsUnknown(t, "public listener", w.srv.Handler(), []string{
		"/request", "/invite/sometoken", "/invite/send", "/invite/done",
		"/passkey/login", "/passkey.js", "/passkeys", "/passkeys/confirm", "/passkeys/register", "/passkeys/1/remove",
		"/break", "/break/sometoken", "/break/activate", "/card-logo/1",
		"/account/delete", "/totp", "/totp/setup", "/totp/setup/confirm",
		"/admin", "/admin/", "/admin/people", "/admin/apps", "/visit",
		"/sessions", "/sessions/end-one", "/sessions/end-others",
		"/verify-code", "/resend-code", "/code.js", "/pow-worker.js",
		"/demo/start", "/demo/frame.js", "/demo/panel.js", "/demo/send", "/demo/code",
	})
	decided := map[string]bool{}
	for _, p := range []string{"GET /verify", "GET /login",
		"GET /account/session", "GET /healthz", "GET /features", "/smoke-session", "GET /denied", "GET /welcome", "GET " + signedInPath,
		"GET /logo.img", "GET /favicon.ico", "GET /icon/{version}/icon.svg", "/",
		"GET /demo/enter", "GET /demo/signed-out", "GET /demo/switch", "POST /demo/switch"} {
		decided[p] = true
	}
	for _, p := range registeredRoutes(t) {
		path := p
		if _, rest, ok := strings.Cut(p, " "); ok {
			path = rest
		}
		concrete := strings.NewReplacer("{token}", "x", "{id}", "1").Replace(path)
		if !decided[p] && !demoClosed(concrete) {
			t.Errorf("route %q is neither closed nor decided on for the demonstration build", p)
		}
	}
}

// registeredRoutes are the patterns routes and demoRoutes register, read
// from the source, so that a route added anywhere is seen.
func registeredRoutes(t *testing.T) []string {
	t.Helper()
	fset := token.NewFileSet()
	var out []string
	for _, f := range []string{"server.go", "signin_demo.go"} {
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || (fn.Name.Name != "routes" && fn.Name.Name != "demoRoutes") {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || len(call.Args) != 2 {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || (sel.Sel.Name != "HandleFunc" && sel.Sel.Name != "Handle") {
					return true
				}
				if lit, ok := call.Args[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
					v, _ := strconv.Unquote(lit.Value)
					out = append(out, v)
					return true
				}
				if bin, ok := call.Args[0].(*ast.BinaryExpr); ok {
					lit, lok := bin.X.(*ast.BasicLit)
					id, iok := bin.Y.(*ast.Ident)
					if lok && iok && lit.Value == `"GET "` && id.Name == "signedInPath" {
						out = append(out, "GET "+signedInPath)
						return true
					}
				}
				t.Errorf("%s: a route whose pattern is not a string literal, which this check cannot read", fset.Position(call.Pos()))
				return true
			})
		}
	}
	if len(out) < 30 {
		t.Fatalf("found only %d routes; the walk is not seeing them", len(out))
	}
	return out
}

// 7: no page of the demonstration build may be framed, and its own pages
// run no script.
func TestDemoFraming(t *testing.T) {
	w := newDemoWorld(t)
	c := newClient(t, w.srv.Handler())
	w.signIn(t, newClient(t, w.srv.Handler()), "admin")
	for _, p := range registeredRoutes(t) {
		method, path, ok := strings.Cut(p, " ")
		if !ok {
			method, path = http.MethodGet, p
		}
		path = strings.NewReplacer("{token}", "x", "{id}", "1", "{version}", "1").Replace(path)
		if strings.HasSuffix(path, "/") && path != "/" {
			path += "x"
		}
		req := httptest.NewRequest(method, path, strings.NewReader(""))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := c.do(req)
		csp := rec.Header().Get("Content-Security-Policy")
		if rec.Header().Get("X-Frame-Options") != "DENY" || !strings.Contains(csp, "frame-ancestors 'none'") || strings.Count(csp, "frame-ancestors") != 1 {
			t.Errorf("%s %s may be framed: %q %q", method, path, rec.Header().Get("X-Frame-Options"), csp)
		}
		if strings.HasPrefix(path, "/demo/") && strings.Contains(csp, "script-src") {
			t.Errorf("%s %s allows a script", method, path)
		}
	}
	files, _ := fs.Glob(demoTemplatesFS, "templates_demo/*.html")
	for _, f := range files {
		b, _ := fs.ReadFile(demoTemplatesFS, f)
		for _, bad := range []string{"_top", "_parent", "<script", "<iframe"} {
			if bytes.Contains(b, []byte(bad)) {
				t.Errorf("%s holds %q", f, bad)
			}
		}
	}
}

// The role map gives each account only declared app roles, never a card
// role, and only to the two accounts.
func TestDemoRoleMapIsChecked(t *testing.T) {
	for name, m := range map[string]string{
		"an undeclared app":    "admin\tnosuch\tuser\nmember\tcanteen\tuser\n",
		"an undeclared role":   "admin\tcanteen\towner\nmember\tcanteen\tuser\n",
		"a card role":          "admin\tcanteen\temergency\nmember\tcanteen\tuser\n",
		"not an account":       "boss\tcanteen\tadmin\nadmin\tcanteen\tadmin\nmember\tcanteen\tuser\n",
		"an account with none": "admin\tcanteen\tadmin\n",
		"the old personas":     "volunteer\tcanteen\tuser\nadmin\tcanteen\tadmin\nmember\tcanteen\tuser\n",
	} {
		dir := t.TempDir()
		manifest := filepath.Join(dir, "app-roles.tsv")
		os.WriteFile(manifest, []byte(testAppRoles+"canteen\temergency\tEmergency\tcanteen.{$DOMAIN}\n@card-role\tcanteen\temergency\n"), 0o600)
		srv, _ := testServerNoStaff(t, func(c *config.Config) { c.AppRolesFile = manifest; c.AdminEmails = nil })
		path := filepath.Join(dir, "roles.tsv")
		os.WriteFile(path, []byte(m), 0o600)
		srv.cfg.DemoPersonaRolesFile = path
		if err := srv.StartDemo(srv.store.(*store.SQLite)); err == nil {
			t.Errorf("%s: the role map was accepted", name)
		}
	}
}

// demoCapKey counts IPv4 by address and IPv6 by /56, and demoNetworkKey
// counts IPv4 by /24 and IPv6 by /48; the rate limits keep their /64.
func TestDemoCapKey(t *testing.T) {
	for ip, want := range map[string]string{
		"192.0.2.7":             "192.0.2.0/24",
		"::ffff:192.0.2.7":      "192.0.2.0/24",
		"2001:db8:0:a5::1":      "2001:db8::/48",
		"2001:db8:ab:3100::1":   "2001:db8:ab::/48",
		"2001:db8:1:ff:1:2:3:4": "2001:db8:1::/48",
		"fe80::1%eth0":          "fe80::/48",
		"not an address":        "not an address",
	} {
		if got := demoNetworkKey(ip); got != want {
			t.Errorf("demoNetworkKey(%q) = %q, want %q", ip, got, want)
		}
	}
	for ip, want := range map[string]string{
		"192.0.2.7":             "192.0.2.7",
		"::ffff:192.0.2.7":      "192.0.2.7",
		"2001:db8:0:a5::1":      "2001:db8::/56",
		"2001:db8:0:ff:1:2:3:4": "2001:db8::/56",
		"2001:db8:0:100::1":     "2001:db8:0:100::/56",
		"fe80::1%eth0":          "fe80::/56",
		"not an address":        "not an address",
	} {
		if got := demoCapKey(ip); got != want {
			t.Errorf("demoCapKey(%q) = %q, want %q", ip, got, want)
		}
	}
	if got := limitKey("2001:db8:0:a5::1"); got != "2001:db8:0:a5::/64" {
		t.Errorf("limitKey changed: %q", got)
	}
}

// L1 (the review of #26): every demonstration route has the 64 KiB body
// ceiling, including the ones demoFilter answers itself.
func TestDemoRoutesHaveTheBodyCeiling(t *testing.T) {
	w := newDemoWorld(t)
	c := newClient(t, w.srv.Handler())
	big := "rd=&pad=" + strings.Repeat("a", 2<<20)
	for _, p := range []string{"/_backbar/sign-out", "/demo/switch"} {
		req := httptest.NewRequest(http.MethodPost, p, strings.NewReader(big))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Host = w.srv.authHost()
		req.Header.Set("Origin", w.srv.publicOrigin())
		if rec := c.do(req); rec.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("a 2 MiB POST to %s: %d", p, rec.Code)
		}
	}
}
