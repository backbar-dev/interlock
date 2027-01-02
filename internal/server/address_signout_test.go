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
		checkAddressResult(t, rec)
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

// A link to the former endpoint goes to the page that asks, signed in or
// not, and carries only a return address that page accepts.
func TestFormerLogoutLinkGoesToTheConfirmation(t *testing.T) {
	srv, in := signedInAtTwo(t)
	const auth = "https://auth.example.com"
	const page = auth + sessionOptionsPath
	app := "https://any.example.com/x?a=1&b=2"
	for name, c := range map[string]*client{"signed in": in, "signed out": newClient(t, srv.Handler())} {
		for query, want := range map[string]string{
			"":                                               page,
			"?rd=" + url.QueryEscape(app):                    page + "?rd=" + url.QueryEscape(app),
			"?next=" + url.QueryEscape(app):                  page,
			"?rd=https://evil.example/":                      page,
			"?rd=http://any.example.com/":                    page,
			"?rd=//evil.example/":                            page,
			"?rd=/%5Cevil.example/":                          page,
			"?rd=javascript:alert(1)":                        page,
			"?rd=https://any.example.com@evil.org":           page,
			"?rd=https://any.example.com.evil.org":           page,
			"?rd=https://x.example.com/%0d%0aSet-Cookie:a=b": page,
		} {
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				res := c.once(httptest.NewRequest(method, auth+"/logout"+query, nil))
				if res.Code != http.StatusSeeOther || res.Header().Get("Location") != want || res.Header().Get("Cache-Control") != "no-store" || len(res.Header().Values("Set-Cookie")) != 0 {
					t.Errorf("%s: %s /logout%s: %d %v, want %s", name, method, query, res.Code, res.Header(), want)
				}
			}
		}
	}
	if !admittedAt(srv, in, "any.example.com") || !admittedAt(srv, in, "other.example.com") {
		t.Error("a link to /logout ended the session")
	}
	if res := in.get(page, nil); res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `action="/_backbar/sign-out"`) {
		t.Errorf("the page that asks: %d", res.Code)
	}
}

// Any other method at the former endpoint, and a navigation to the button's
// target, must leave this browser signed in.
func TestRetiredLogoutRoutes(t *testing.T) {
	srv, c := signedInAtTwo(t)
	const auth = "https://auth.example.com"
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		req := httptest.NewRequest(method, auth+"/logout?rd=https://any.example.com/", nil)
		req.Header.Set("Origin", auth)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		if res := c.once(req); res.Code != http.StatusNotFound || len(res.Header().Values("Set-Cookie")) != 0 {
			t.Errorf("%s /logout: %d, want 404 without a cookie", method, res.Code)
		}
	}
	if res := c.get(auth+signOutPath, nil); res.Code != http.StatusMethodNotAllowed || res.Header().Get("Allow") != "POST" {
		t.Errorf("GET sign-out: %d, want 405 and Allow POST", res.Code)
	}
	for _, header := range []map[string]string{
		{"Origin": "https://any.example.com", "Sec-Fetch-Site": "same-site"},
		{"Origin": auth, "Sec-Fetch-Site": "cross-site"},
		{"Origin": "null"}, {},
	} {
		res := postSignOut(c, "auth.example.com", header)
		if res.Code != http.StatusForbidden || len(res.Header().Values("Set-Cookie")) != 0 ||
			!strings.Contains(res.Body.String(), "Please start from the sign-in page") {
			t.Errorf("unproved origin %v: %d, want 403 without a cookie", header, res.Code)
		}
	}
	if !admittedAt(srv, c, "any.example.com") || !admittedAt(srv, c, "other.example.com") {
		t.Fatal("a refused request ended a session")
	}
	if res := postSignOut(c, "auth.example.com", map[string]string{"Origin": "null", "Sec-Fetch-Site": "same-origin"}); res.Code != http.StatusFound {
		t.Fatalf("same-origin sign-out: %d", res.Code)
	}
	if admittedAt(srv, c, "any.example.com") || admittedAt(srv, c, "other.example.com") || holdsSession(c.cookies) {
		t.Error("a session survived a same-origin sign-out")
	}
}

// With form-action 'self' a browser can block a redirect to the sign-in
// host. The result must be visible on the app without fetching app assets.
func checkAddressResult(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	body := rec.Body.String()
	ended, back := "The session has ended.", "Back to sign in"
	if config.Build != "standard" {
		ended, back = "You are signed out", "Return to the demonstration"
	}
	if rec.Code != http.StatusOK || rec.Header().Get("Location") != "" ||
		!strings.Contains(body, ended) ||
		!strings.Contains(body, `href="https://auth.example.com/login"`) ||
		!strings.Contains(body, back) {
		t.Fatalf("expected a local sign-out result and a sign-in link, got %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	checkAddressDocument(t, rec)
}

func checkAddressDocument(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Header().Get("Cache-Control") != "no-store" || !strings.Contains(rec.Header().Get("Content-Security-Policy"), "form-action 'self'") {
		t.Error("missing local sign-out response policy")
	}
	for _, item := range []string{"<style", " style=", "<script", "<img", `src="/`, `href="/`} {
		if strings.Contains(rec.Body.String(), item) {
			t.Errorf("the app result includes %q", item)
		}
	}
}

// Ending this app's session works even after losing the sign-in cookie.
// A form at the app has no authority to end another device's session or
// choose a destination on behalf of the sign-in host.
func TestAddressSignOutWithLapsedSignInCookie(t *testing.T) {
	srv, c := signedInAtTwo(t)
	other := mintSession(t, srv, session.Identity{Email: "amy@example.com", Groups: "user"}, time.Hour)
	other.handOff(t, "other.example.com")
	delete(c.cookies, session.SessionCookie)
	if !admittedAt(srv, c, "other.example.com") || !admittedAt(srv, other, "other.example.com") {
		t.Fatal("both devices must be admitted before sign-out")
	}
	req := httptest.NewRequest(http.MethodPost, "https://any.example.com"+signOutPath,
		strings.NewReader("everywhere=1&rd=https://other.example.com/forged"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://any.example.com")
	rec := c.once(req)
	checkAddressResult(t, rec)
	if strings.Contains(rec.Body.String(), "forged") || admittedAt(srv, c, "other.example.com") ||
		!admittedAt(srv, other, "other.example.com") || liveCount(srv, "amy@example.com") != 1 {
		t.Error("sign-out did not stay within this session")
	}
}

func TestAddressSignOutNeedsAWorkingCookie(t *testing.T) {
	srv, c := signedInAtTwo(t)
	delete(c.at["any.example.com"], "backbar-session")
	rec := postSignOut(c, "any.example.com", map[string]string{"Origin": "https://any.example.com"})
	checkAddressDocument(t, rec)
	body := rec.Body.String()
	if rec.Code != http.StatusOK || strings.Contains(body, "The session has ended.") ||
		!strings.Contains(body, `href="https://auth.example.com/account/session"`) ||
		markOn(t, rec) >= 0 || !admittedAt(srv, c, "other.example.com") {
		t.Error("a stale app must offer the sign-in host's own session options without claiming success")
	}
}

func TestAddressSignOutFailureKeepsTheCookie(t *testing.T) {
	srv, c := signedInAtTwo(t)
	fs := &deleteFailStore{Store: srv.store}
	srv.store = fs
	fs.fail.Store(true)
	h := map[string]string{"Origin": "https://any.example.com"}
	rec := postSignOut(c, "any.example.com", h)
	if rec.Code != http.StatusServiceUnavailable || len(rec.Header().Values("Set-Cookie")) != 0 ||
		rec.Header().Get("Location") != "" || rec.Header().Get("Referrer-Policy") != "same-origin" {
		t.Errorf("failed sign-out = %d, want a retry on the same host without changing cookies", rec.Code)
	}
	checkAddressDocument(t, rec)
	for _, text := range []string{msgSignOutFailedTitle, msgSignOutFailed, `method="post" action="/_backbar/sign-out"`, "Try again"} {
		if !strings.Contains(rec.Body.String(), text) {
			t.Errorf("failed sign-out lacks %q", text)
		}
	}
	if !admittedAt(srv, c, "any.example.com") || !admittedAt(srv, c, "other.example.com") {
		t.Fatal("failed sign-out ended the session")
	}
	// Even a misplaced cookie must not turn it into a sign-out mark.
	req := httptest.NewRequest(http.MethodPost, "https://other.example.com"+signOutPath, nil)
	req.Header.Set("Origin", "https://other.example.com")
	req.AddCookie(c.cookieAt("any.example.com", session.SessionCookie))
	misplaced := httptest.NewRecorder()
	srv.Handler().ServeHTTP(misplaced, req)
	if misplaced.Code != http.StatusOK || markOn(t, misplaced) >= 0 {
		t.Error("the live app cookie acquired a sign-out mark at another address")
	}
	fs.fail.Store(false)
	checkAddressResult(t, postSignOut(c, "any.example.com", h))
	if admittedAt(srv, c, "other.example.com") || storedSessions(t, srv, "amy@example.com") != 0 {
		t.Error("the retry left a session live")
	}
}

func TestSignOutReturnDefaultPort(t *testing.T) {
	for _, port := range []string{"", ":443"} {
		srv, _ := testServerWith(t, func(c *config.Config) { c.PublicURL = "https://auth.example.com" + port })
		anyGuard(t, srv)
		for _, p := range []string{"", ":443"} {
			target := "https://any.example.com" + p + "/x"
			if got := srv.loginRedirect(target); got != "https://any.example.com"+startPath+"?rd=%2Fx" {
				t.Errorf("auth port %q, target %s redirected to %s", port, target, got)
			}
		}
		if _, ok := srv.servedTarget("https://any.example.com:8443/x"); ok {
			t.Error("accepted a different port")
		}
	}
}

// A revoked app cookie can be the last evidence a browser holds for
// clearing saved pages. Preserve the time of revocation, not this POST.
func TestAddressSignOutMarksRemoteEnding(t *testing.T) {
	srv, c := signedInAtTwo(t)
	delete(c.cookies, session.SessionCookie)
	ended := time.Now().Add(time.Minute).Truncate(time.Second)
	srv.now = func() time.Time { return ended }
	if err := srv.endSessions(t.Context(), "amy@example.com", ended); err != nil {
		t.Fatal(err)
	}
	srv.now = func() time.Time { return ended.Add(time.Minute) }
	rec := postSignOut(c, "any.example.com", map[string]string{"Origin": "https://any.example.com"})
	if got := markOn(t, rec); got != ended.Unix() {
		t.Errorf("mark at app sign-out = %d, want %d", got, ended.Unix())
	}
	if rec.Code != http.StatusOK || c.cookieAt("any.example.com", "backbar-session") != nil {
		t.Error("the app did not clear the ended session's cookie")
	}
}

// A retry can take a different path. Signing out every other device
// rotates this browser's token. Old tabs must not clear this browser's
// saved pages because an earlier sign-out failed.
func TestAddressSignOutFailureThenRotation(t *testing.T) {
	standardOnly(t)
	srv, sender := testServer(t)
	anyGuard(t, srv)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "amy@example.com", nil)
	c.handOff(t, anyHost)
	real := srv.store
	other := newClient(t, srv.Handler())
	loginAs(t, other, sender, "amy@example.com", nil)
	other.handOff(t, anyHost)
	stale := addressCopy(t, srv, c)
	srv.store = &rotationFailStore{Store: real, failDelete: true}
	const host = anyHost
	h := map[string]string{"Origin": "https://" + host}
	if rec := postSignOut(c, host, h); rec.Code != http.StatusServiceUnavailable {
		t.Fatal("sign-out did not fail")
	}
	srv.store = real
	if xs, err := real.ListEndedSessions(t.Context(), srv.now()); err != nil || len(xs) != 0 {
		t.Errorf("a failed sign-out left %d endings: %v", len(xs), err)
	}
	csrf := adminCSRF(t, c, "/sessions?confirm=others")
	c.postForm("/sessions/end-others", url.Values{"csrf": {csrf}})
	if admittedAt(srv, stale, host) || admittedAt(srv, other, host) || liveCount(srv, "amy@example.com") != 1 {
		t.Fatal("the rotation did not replace this session and end the other one")
	}
	restarted, err := New(srv.cfg, real, srv.sender)
	if err != nil {
		t.Fatal(err)
	}
	testGuardApp(t, restarted, anyApp)
	after := addressCopy(t, restarted, stale)
	if rec := postSignOut(after, host, h); rec.Code != http.StatusOK || markOn(t, rec) != -1 {
		t.Error("a failed sign-out marked a rotated token after restart")
	}
	if rec := postSignOut(stale, host, h); rec.Code != http.StatusOK || markOn(t, rec) != -1 {
		t.Error("a failed sign-out marked a rotated token")
	}
	if markOn(t, postSignOut(other, host, h)) < 0 {
		t.Error("missing mark on the ended device")
	}
}

// With no Fetch Metadata, a browser that sends Origin: null can still
// submit the sign-in host's own forms under its no-referrer policy.
func TestSignOutFromPrivatePage(t *testing.T) {
	srv, c := signedInAtTwo(t)
	page := c.get(sessionOptionsPath, nil)
	if page.Code != http.StatusOK || page.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("need the sign-in host's private confirmation page")
	}
	token := extractCSRF(t, page.Body.String())
	want := 1
	if allowSignOutEverywhere {
		want++
	}
	if token == "" || strings.Count(page.Body.String(), `name="csrf" value="`+token+`"`) != want {
		t.Fatal("all sign-out forms must carry the session's token")
	}
	if csrfOf(t, c, "/welcome") != token {
		t.Fatal("the welcome page lost this session's form token")
	}
	form := url.Values{"csrf": {token}}
	for _, h := range []map[string]string{
		{"Origin": "https://other.example.com"},
		{"Origin": "https://external.example"},
		{"Origin": "null", "Sec-Fetch-Site": "same-site"},
		{"Origin": "https://auth.example.com", "Sec-Fetch-Site": "cross-site"},
	} {
		if res := c.postWith(signOutPath, form, h); res.Code != http.StatusForbidden {
			t.Errorf("a token with conflicting origin %v returned %d", h, res.Code)
		}
	}
	h := map[string]string{"Origin": "null"}
	if res := c.postWith(signOutPath, url.Values{"csrf": {token + "x"}}, h); res.Code != http.StatusForbidden {
		t.Errorf("wrong token returned %d", res.Code)
	}
	// Even if the app receives both halves of the token and the session
	// cookie, only the sign-in host may use this fallback.
	c.everywhere = c.cookies
	res := c.postWith("https://any.example.com"+signOutPath, form, h)
	c.everywhere = nil
	if res.Code != http.StatusForbidden {
		t.Errorf("an app accepted the sign-in host's token, status %d", res.Code)
	}
	for key, values := range map[string][]string{
		"Origin":         {"https://auth.example.com", "https://other.example.com"},
		"Sec-Fetch-Site": {"same-origin", "same-site"},
	} {
		req := httptest.NewRequest(http.MethodPost, signOutPath, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for _, value := range values {
			req.Header.Add(key, value)
		}
		if res := c.once(req); res.Code != http.StatusForbidden {
			t.Errorf("conflicting %s returned %d", key, res.Code)
		}
	}
	if !admittedAt(srv, c, "any.example.com") {
		t.Fatal("a refused post ended the session")
	}
	if res := c.postWith(signOutPath, form, h); res.Code != http.StatusFound {
		t.Fatalf("sign-out without Fetch Metadata returned %d", res.Code)
	}
	if admittedAt(srv, c, "any.example.com") || holdsSession(c.cookies) {
		t.Fatal("sign-out left the browser signed in")
	}
}

func TestSignOutFormTokenIsOnlyForSignOut(t *testing.T) {
	// The shared demonstration accounts cannot manage other sessions.
	standardOnly(t)
	srv, sender := testServer(t)
	anyGuard(t, srv)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "amy@example.com", nil)
	c.handOff(t, anyHost)
	loginAs(t, newClient(t, srv.Handler()), sender, "amy@example.com", nil)
	const confirm = "/sessions?confirm=others"
	signOut := csrfOf(t, c, sessionOptionsPath)
	manage := csrfOf(t, c, confirm)
	if manage == signOut {
		t.Error("sign-out and session management share a token")
	}
	if res := c.postWith("/sessions/end-others", url.Values{"csrf": {signOut}}, map[string]string{"Sec-Fetch-Site": "same-origin"}); res.Code != http.StatusForbidden || liveCount(srv, "amy@example.com") != 2 {
		t.Errorf("sign-out token on session management returned %d", res.Code)
	}
	h := map[string]string{"Origin": "null"}
	if res := c.postWith(signOutPath, url.Values{"csrf": {manage}}, h); res.Code != http.StatusForbidden || !admittedAt(srv, c, anyHost) {
		t.Fatalf("management token as sign-out evidence returned %d or ended the session", res.Code)
	}
	// Opening either page must leave forms in the other tab usable.
	if csrfOf(t, c, sessionOptionsPath) != signOut || csrfOf(t, c, confirm) != manage {
		t.Fatal("switching forms invalidated an open tab")
	}
	if res := c.postWith(signOutPath, url.Values{"csrf": {signOut}}, h); res.Code != http.StatusFound || admittedAt(srv, c, anyHost) {
		t.Fatalf("sign-out returned %d or left the session active", res.Code)
	}
}

func TestSignOutTokenRequiresTheCurrentSession(t *testing.T) {
	srv, sender := testServer(t)
	h := map[string]string{"Origin": "null"}
	c := newClient(t, srv.Handler())
	token := mintCSRF(t, srv, c)
	if res := c.postWith(signOutPath, url.Values{"csrf": {token}}, h); res.Code != http.StatusForbidden {
		t.Fatalf("a pre-login form token proved a sign-out, status %d", res.Code)
	}
	loginAs(t, c, sender, "amy@example.com", nil)
	other := newClient(t, srv.Handler())
	loginAs(t, other, sender, "amy@example.com", nil)
	token = csrfOf(t, other, sessionOptionsPath)
	c.cookies[session.CSRFCookie] = other.cookies[session.CSRFCookie]
	if res := c.postWith(signOutPath, url.Values{"csrf": {token}}, h); res.Code != http.StatusForbidden || liveCount(srv, "amy@example.com") != 2 {
		t.Fatalf("another session's matching token and cookie returned %d", res.Code)
	}
}

func TestSignOutRetryWithoutFetchMetadata(t *testing.T) {
	srv, c := signedInAtTwo(t)
	fs := &deleteFailStore{Store: srv.store}
	srv.store = fs
	fs.fail.Store(true)
	form := url.Values{"csrf": {csrfOf(t, c, sessionOptionsPath)}}
	res := c.postWith(signOutPath, form, nil)
	if res.Code != http.StatusServiceUnavailable || len(res.Header().Values("Set-Cookie")) != 0 || !admittedAt(srv, c, "any.example.com") {
		t.Fatalf("failed sign-out returned %d or ended the session", res.Code)
	}
	fs.fail.Store(false)
	form.Set("csrf", extractCSRF(t, res.Body.String()))
	if res := c.postWith(signOutPath, form, nil); res.Code != http.StatusFound || admittedAt(srv, c, "any.example.com") {
		t.Fatalf("retry returned %d or left the session active", res.Code)
	}
}
