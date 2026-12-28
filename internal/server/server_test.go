package server

import (
	"context"
	"database/sql"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/internal/authz"
	"github.com/backbar-dev/interlock/internal/config"
	"github.com/backbar-dev/interlock/internal/email"
	"github.com/backbar-dev/interlock/internal/session"
	"github.com/backbar-dev/interlock/internal/store"
)

var reDigits = regexp.MustCompile(`\d{6}`)

// captureSender records the last message so tests can read back the OTP code.
// Sends now happen on a detached goroutine (see sendCode), so code() blocks
// briefly for a message to arrive rather than assuming one is already present.
// testDataKey is the test servers' DATA_ENCRYPTION_KEY.
var testDataKey = []byte("fedcba9876543210fedcba9876543210")

type captureSender struct {
	mu      sync.Mutex
	last    *email.Message
	sent    chan email.Message
	notices []email.Message // messages with no code (the passkey notice)
}

func newCaptureSender() *captureSender {
	return &captureSender{sent: make(chan email.Message, 16)}
}

func (c *captureSender) Send(_ context.Context, msg email.Message) error {
	c.mu.Lock()
	if !reDigits.MatchString(msg.Text) {
		c.notices = append(c.notices, msg)
		c.mu.Unlock()
		return nil
	}
	// The message is recorded and queued under the lock, so reset cannot
	// run between the two and leave a stale message queued for the next
	// code() to take as its own.
	m := msg
	c.last = &m
	select {
	case c.sent <- m:
	default:
	}
	c.mu.Unlock()
	return nil
}

func (c *captureSender) code() string {
	c.mu.Lock()
	last := c.last
	c.mu.Unlock()
	if last != nil {
		return reDigits.FindString(last.Text)
	}
	select {
	case m := <-c.sent:
		return reDigits.FindString(m.Text)
	case <-time.After(2 * time.Second):
		return ""
	}
}

func (c *captureSender) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.last = nil
	for {
		select {
		case <-c.sent:
		default:
			return
		}
	}
}

// client threads cookies across requests like a browser would.
//
// A browser keeps each host's cookies apart, and so does the client: cookies
// holds the sign-in host's, and at holds each app address's, by host. A
// request to /verify is a guard's question about the address it names in
// X-Forwarded-Host, so it carries that address's cookies, as the browser's
// request to the address did; a request to an address's /_backbar/start or
// /_backbar/session carries the cookies of its own Host. Every other request
// is to the sign-in host.
//
// When /verify sends the browser to an address's /_backbar/start and the
// client is signed in at the sign-in host, the client walks the hand-off
// there and back, as a browser does (handoff.go), and asks /verify again:
// the answer returned is the second. noHandoff turns the walk off, for a
// test of the hand-off itself.
type client struct {
	t         testing.TB
	h         http.Handler
	cookies   map[string]*http.Cookie
	at        map[string]map[string]*http.Cookie
	noHandoff bool
	// everywhere, when set, is the one jar every request carries and
	// fills, whatever its host.
	everywhere map[string]*http.Cookie
}

func newClient(t testing.TB, h http.Handler) *client {
	return &client{t: t, h: h, cookies: map[string]*http.Cookie{}, at: map[string]map[string]*http.Cookie{}}
}

// jar is the cookie jar a request carries and fills (see client).
func (c *client) jar(req *http.Request) map[string]*http.Cookie {
	host := ""
	switch req.URL.Path {
	case "/verify":
		host = req.Header.Get("X-Forwarded-Host")
	case startPath, sessionPath, signOutPath:
		host = req.Host
		if req.URL.Path == signOutPath && (host == "auth.example.com" || host == "auth.demo.test") {
			return c.cookies
		}
	default:
		return c.cookies
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(host)
	if c.at == nil {
		c.at = map[string]map[string]*http.Cookie{}
	}
	if c.at[host] == nil {
		c.at[host] = map[string]*http.Cookie{}
	}
	return c.at[host]
}

// cookieAt is the cookie name holds at the app address host.
func (c *client) cookieAt(host, name string) *http.Cookie { return c.at[host][name] }

func (c *client) do(req *http.Request) *httptest.ResponseRecorder {
	rec := c.once(req)
	if c.noHandoff || goesTo(rec) == "" || !holdsSession(c.cookies) {
		return rec
	}
	start, err := url.Parse(goesTo(rec))
	if err != nil || start.Path != startPath {
		return rec
	}
	// A browser follows the redirect: a guard's, or the sign-in host's
	// after a sign-in or a scan. Only a guard's request is asked again.
	if !c.walkHandoff(start.String()) || req.URL.Path != "/verify" {
		return rec
	}
	again := req.Clone(req.Context())
	again.Header.Del("Cookie")
	return c.once(again)
}

// handOff gives the client's session to each app address by a hand-off, as
// a browser's first visit to each would, without asking /verify.
func (c *client) handOff(t testing.TB, hosts ...string) {
	t.Helper()
	for _, h := range hosts {
		if !c.walkHandoff("https://" + h + startPath + "?rd=%2F") {
			t.Fatalf("no hand-off to %s", h)
		}
	}
}

// holdsSession reports whether a jar holds the session cookie, under its
// name with TLS or without.
func holdsSession(jar map[string]*http.Cookie) bool {
	return jar[session.SessionCookie] != nil || jar["__Host-"+session.SessionCookie] != nil
}

// walkHandoff follows a hand-off from an address's /_backbar/start, and
// reports whether it ended with the address's cookie set.
func (c *client) walkHandoff(target string) bool {
	for range 4 {
		rec := c.once(httptest.NewRequest(http.MethodGet, target, nil))
		if goesTo(rec) == "" {
			return false
		}
		next, err := url.Parse(goesTo(rec))
		if err != nil {
			return false
		}
		switch next.Path {
		case handoffPath, sessionPath:
			target = next.String()
		default:
			return next.Host != "" && holdsSession(c.at[next.Hostname()])
		}
	}
	return false
}

// signInTarget is where a guard's redirect to sign in ends: a redirect to
// an address's /_backbar/start is followed, for a browser with no session
// at the sign-in host, through the hand-off to the login page. Any other
// redirect is returned as it is.
func (c *client) signInTarget(rec *httptest.ResponseRecorder) string {
	loc := rec.Header().Get("Location")
	for range 3 {
		u, err := url.Parse(loc)
		if err != nil || (u.Path != startPath && u.Path != handoffPath) {
			return loc
		}
		next := c.once(httptest.NewRequest(http.MethodGet, loc, nil))
		if goesTo(next) == "" {
			return loc
		}
		loc = goesTo(next)
	}
	return loc
}

// isSignIn reports whether a Location sends the browser to sign in: to the
// login page, or to an address's hand-off, which goes there.
func isSignIn(loc string) bool {
	return strings.Contains(loc, "/login") || strings.Contains(loc, startPath+"?")
}

// noReaders, as a guard's X-Auth-Readers in a test, sends the request
// without the header.
const noReaders = "test-sends-none"

// asGate gives a guarded request the X-Auth-Readers that the catalogue's
// gates send, when the test set none: every kind at a role gate, and person
// at the person gate. A test of a request without the header sets
// noReaders.
func asGate(req *http.Request) {
	switch {
	case req.URL.Path != "/verify" || req.Header.Get(headerApp) == "":
	case req.Header.Get(headerReaders) == noReaders:
		req.Header.Del(headerReaders)
	case len(req.Header.Values(headerReaders)) > 0:
	case requiresPerson(req):
		req.Header.Set(headerReaders, "person")
	default:
		req.Header.Set(headerReaders, allReaders)
	}
}

// once sends one request with its jar's cookies and keeps the cookies the
// answer sets.
func (c *client) once(req *http.Request) *httptest.ResponseRecorder {
	// Relative form actions belong to the test sign-in page.
	if req.URL.Path == signOutPath && req.Host == "example.com" && req.URL.Host == "" {
		req.Host = "auth.example.com"
	}
	// As behind Caddy: the client's address arrives as the last
	// X-Forwarded-For entry. A request that sets its own keeps it.
	req.RemoteAddr = "10.0.0.1:1234"
	if len(req.Header.Values("X-Forwarded-For")) == 0 {
		req.Header.Set("X-Forwarded-For", "10.0.0.1")
	}
	asGate(req)
	jar := c.jar(req)
	if c.everywhere != nil {
		jar = c.everywhere
	}
	for _, ck := range jar {
		req.AddCookie(ck)
	}
	rec := httptest.NewRecorder()
	c.h.ServeHTTP(rec, req)
	staysAtHome(c.t, req, rec)
	for _, ck := range rec.Result().Cookies() {
		if ck.MaxAge < 0 {
			delete(jar, ck.Name)
		} else {
			jar[ck.Name] = ck
		}
	}
	return rec
}

// staysAtHome fails the test when the sign-in host answers a request with a
// redirect to another origin (onwardPages), in whichever test meets it.
func staysAtHome(t testing.TB, req *http.Request, rec *httptest.ResponseRecorder) {
	t.Helper()
	if req.URL.Path == "/verify" || rec.Code < 300 || rec.Code > 399 {
		return
	}
	if host := strings.ToLower(req.Host); underBackbar(req.URL.Path) && host != "example.com" && !strings.HasPrefix(host, "auth.") && !strings.HasPrefix(host, "signin.") {
		return // at an app's address
	}
	if to, err := url.Parse(strings.ToLower(rec.Header().Get("Location"))); err != nil || to.Host != "" && !strings.HasPrefix(to.Host, "auth.") && !strings.HasPrefix(to.Host, "signin.") {
		t.Errorf("%s %s answers %d to %q, want no redirect to another origin", req.Method, req.URL.Path, rec.Code, rec.Header().Get("Location"))
	}
}

func (c *client) get(target string, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	return c.do(req)
}

func (c *client) postForm(target string, form url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
	if req.URL.Path == signOutPath {
		req.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return c.do(req)
}

// scan does what a person does with a card: opens its address, then, if the
// page offers the button, presses it. It returns the last response.
func (c *client) scan(token string) *httptest.ResponseRecorder {
	rec := c.get("/break/"+token, nil)
	if rec.Code != http.StatusOK {
		return rec
	}
	return c.postForm("/break", url.Values{"token": {token}})
}

// withoutViews drops the "viewed" rows a scan's first step records, for tests
// about what the button then did.
func withoutViews(events []store.BreakGlassEvent, err error) ([]store.BreakGlassEvent, error) {
	var out []store.BreakGlassEvent
	for _, e := range events {
		if e.Outcome != store.OutcomeViewed {
			out = append(out, e)
		}
	}
	return out, err
}

func testServer(t testing.TB) (*Server, *captureSender) {
	t.Helper()
	return testServerWith(t, nil)
}

// testServerWith builds the standard test server, letting the caller adjust
// the config before construction (some settings, like the CSP, are precomputed).
// Staff are everyone at example.com: a domain group, staffHarnessGroup, holds
// the User role of an app of its own (staffHarnessApp, on
// harness.example.com), as a server's department domain group would. A test
// that decides who is staff itself uses testServerNoStaff.
func testServerWith(t testing.TB, adjust func(*config.Config)) (*Server, *captureSender) {
	t.Helper()
	srv, sender := testServerNoStaff(t, adjust)
	seedStaff(t, srv, "example.com")
	return srv, sender
}

// The harness's own staff domain group and the app it holds a role in.
const (
	staffHarnessGroup = "harness-staff"
	staffHarnessApp   = "harness"
)

// seedStaff makes the addresses at domains staff, through staffHarnessGroup
// and staffHarnessApp, which no test otherwise names.
func seedStaff(t testing.TB, srv *Server, domains ...string) {
	t.Helper()
	testGuardApp(t, srv, staffHarnessApp)
	mustDomainGroup(t, srv, staffHarnessGroup, domains...)
	mustAssign(t, srv, store.RoleAssignment{App: staffHarnessApp, Role: "user", Kind: store.AssignDomainGroup, Ref: staffHarnessGroup})
}

// unseedStaff takes staffHarnessGroup's role away, so nobody at its domains
// is staff any longer.
func unseedStaff(t *testing.T, srv *Server) {
	t.Helper()
	if err := removeRoleAssignment(context.Background(), srv.store, staffHarnessApp, "user", store.AssignDomainGroup, staffHarnessGroup); err != nil {
		t.Fatal(err)
	}
	srv.forgetRoles()
}

// testServerNoStaff is testServerWith without the harness's staff: only the
// administrators in ADMIN_EMAILS, and whoever the test gives a role, may
// sign in.
func testServerNoStaff(t testing.TB, adjust func(*config.Config)) (*Server, *captureSender) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "auth.db")
	st, err := store.OpenSQLite(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	cfg := &config.Config{
		PublicURL:         "https://auth.example.com",
		Domain:            "example.com",
		DefaultRedirect:   "https://app.example.com/",
		AdminEmails:       []string{"admin@example.com"},
		SessionSecret:     []byte("0123456789abcdef0123456789abcdef"),
		DataEncryptionKey: testDataKey,
		CookieDomain:      ".example.com",
		CookieInsecure:    true,
		SessionTTL:        time.Hour,
		SessionRenew:      30 * time.Minute,
		OTPTTL:            10 * time.Minute,
		OTPLength:         6,
		OTPMaxAttempts:    5,
		EmailBackend:      "log",
		EmailFrom:         "auth@example.com",
		RateLimitPerEmail: config.RateLimit{Count: 100, Window: time.Minute},
		RateLimitPerIP:    config.RateLimit{Count: 100, Window: time.Minute},
	}
	if adjust != nil {
		adjust(cfg)
	}
	// The gateway refuses to start without a manifest that declares an app,
	// so a test that names none gets one declaring only staffHarnessApp.
	// Tests add apps of their own in memory (testGuardApp).
	if cfg.AppRolesFile == "" {
		cfg.AppRolesFile = filepath.Join(t.TempDir(), "app-roles.tsv")
		if err := os.WriteFile(cfg.AppRolesFile, []byte(staffHarnessApp+"\tuser\tUser\t"+staffHarnessApp+".{$DOMAIN}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sender := newCaptureSender()
	srv, err := New(cfg, st, sender)
	if err != nil {
		t.Fatal(err)
	}
	// The transitional rule (carriedOverAsGuest) is off unless a test turns
	// it on, so a session a test starts on a fake clock is never taken for
	// one from before the release.
	srv.guestsReleasedAt = time.Time{}
	testServers.Store(sender, srv)
	testDBPaths.Store(srv, dbPath)
	// Both registries are package-wide, so an entry that outlived its test
	// would keep the whole server (every parsed template) alive to the end of
	// the run.
	t.Cleanup(func() {
		testServers.Delete(sender)
		testDBPaths.Delete(srv)
	})
	return srv, sender
}

// testDBPaths records each test server's database file, for a test that
// writes rows the gateway itself never would (testRawSQL).
var testDBPaths sync.Map

// testRawSQL runs statements directly on srv's database, as an operator's
// manual SQL would.
func testRawSQL(t testing.TB, srv *Server, stmts ...string) {
	t.Helper()
	p, ok := testDBPaths.Load(srv)
	if !ok {
		t.Fatal("no database path recorded for this server")
	}
	db, err := sql.Open("sqlite", "file:"+p.(string)+"?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range stmts {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
}

func TestAdminGetsAdminGroup(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	c.postForm("/request", url.Values{"email": {"admin@example.com"}})
	c.postForm("/verify-code", url.Values{"code": {sender.code()}})
	if got := groupsAfter(t, srv, c, anyGuard(t, srv)); got != "admin" {
		t.Errorf("groups = %q, want admin", got)
	}
}

func TestHealthz(t *testing.T) {
	srv, _ := testServer(t)
	c := newClient(t, srv.Handler())
	rec := c.get("/healthz", nil)
	if rec.Code != http.StatusOK {
		t.Errorf("healthz status = %d", rec.Code)
	}
}

// An administrator removed from ADMIN_EMAILS loses the admin UI at once, not
// at cookie expiry: the admin gate re-checks the current policy.
func TestRemovedAdminLosesAdminUI(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	if rec := c.get("/admin/groups", nil); rec.Code != http.StatusOK {
		t.Fatalf("admin before removal = %d, want 200", rec.Code)
	}
	srv.policy = authz.NewPolicy(nil)
	if rec := c.get("/admin/groups", nil); rec.Code != http.StatusFound {
		t.Errorf("admin after removal = %d, want 302 to login", rec.Code)
	}
	if body := c.get("/welcome", nil).Body.String(); strings.Contains(body, `href="/admin`) {
		t.Error("/welcome still offers the Admin link after removal")
	}
}

// Someone signed in who is not an administrator is shown the no-access page,
// naming the address they used, rather than the email page: the email page
// looked as though the sign-in had failed. A visitor with no session is still
// sent to sign in.
func TestNonAdminSeesNoAccessOnAdminPages(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	user := newClient(t, srv.Handler())
	loginAs(t, user, sender, "user@example.com", nil)
	rec := user.get("/admin/groups", nil)
	loc := rec.Header().Get("Location")
	if rec.Code != http.StatusFound || !strings.Contains(loc, "/denied?rd=") || !strings.Contains(loc, "%2Fadmin%2Fgroups") {
		t.Fatalf("non-admin on an admin page = %d to %q, want the no-access page", rec.Code, loc)
	}
	page := user.get(strings.TrimPrefix(loc, "https://auth.example.com"), nil)
	if !strings.Contains(page.Body.String(), "user@example.com") {
		t.Errorf("no-access page does not name the address signed in")
	}
	anon := newClient(t, srv.Handler())
	if rec := anon.get("/admin/groups", nil); !strings.Contains(rec.Header().Get("Location"), "/login?") {
		t.Errorf("visitor on an admin page = %q, want sign in", rec.Header().Get("Location"))
	}
}
