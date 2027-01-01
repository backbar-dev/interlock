//go:build demo

package server

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/internal/demo"
	"github.com/backbar-dev/interlock/internal/ratelimit"
	"github.com/backbar-dev/interlock/internal/session"
)

var (
	ownPress  = with(pageLoad, "Sec-Fetch-Site", "same-site")
	ownPage   = with(pageLoad, "Sec-Fetch-Site", "same-origin")
	ownForm   = with(ownPage, "Origin", authURL)
	switchURL = authURL + "/demo/switch?as=admin&rd=" + url.QueryEscape(pageURL)
	codeURL   = authURL + "/demo/code?rd=" + url.QueryEscape(pageURL)
	inMail    = regexp.MustCompile(`<div class="cm-code">(\d+)</div>`)
	inField   = regexp.MustCompile(`name="code" class="code"[^>]* value="(\d+)"`)
)

// codeShown is the code in a page's sidebar.
func codeShown(page string) string {
	if m := inMail.FindStringSubmatch(page); m != nil {
		return m[1]
	}
	return ""
}

func (v *visitor) sendCode(code, rd string) *httptest.ResponseRecorder {
	v.t.Helper()
	return v.follow(http.MethodPost, authURL+"/verify-code", ownForm, url.Values{"code": {code}, "rd": {rd}})
}

// admin switches to the administrator as a visitor does: the app's link,
// "Use this code" and "Sign in". It ends early at a page without a code.
func (v *visitor) admin(rd string) *httptest.ResponseRecorder {
	v.t.Helper()
	rec := v.open(authURL+"/demo/switch?as=admin&rd="+url.QueryEscape(rd), ownPress)
	if codeShown(rec.Body.String()) == "" {
		return rec
	}
	page := v.open(authURL+"/demo/code?use=1&rd="+url.QueryEscape(rd), ownPage).Body.String()
	filled := inField.FindStringSubmatch(page)
	if filled == nil {
		v.t.Fatalf("\"Use this code\" fills in nothing: %s", page[strings.Index(page, "<body"):])
	}
	return v.sendCode(filled[1], rd)
}

// wrongFor is a code of the right form that is not code.
func wrongFor(code string) string {
	if code[0] == '9' {
		return "0" + code[1:]
	}
	return string(code[0]+1) + code[1:]
}

func (w *demoWorld) member(t *testing.T, v *visitor) {
	t.Helper()
	v.at(v.open(pageURL, pageLoad), page2, memberAddr)
}

// The press shows the sign-in page with the administrator's address fixed
// and the email open beside it. The visitor is the member until the code is
// accepted, and goes back with one press. The code is in no address, header
// or log.
func TestDemoAdministratorNeedsTheCode(t *testing.T) {
	var log bytes.Buffer
	was := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(was)
	w := newDemoWorld(t)
	v := w.visitor(t)
	w.member(t, v)
	mine := w.sidOf(v)
	rec := v.open(switchURL, ownPress)
	page, code := rec.Body.String(), codeShown(rec.Body.String())
	if rec.Code != http.StatusOK || len(code) != w.srv.cfg.OTPLength || inField.MatchString(page) || strings.Join(v.trail, "\n") != "GET "+switchURL+"\nGET "+codeURL {
		t.Fatalf("%d %.200s\n%s", rec.Code, page, strings.Join(v.trail, "\n"))
	}
	for _, want := range []string{`<details class="cm-mail" open>`, `type="email" value="` + adminAddr + `" readonly`, msgCodeHeading, "auth.demo.test",
		`href="` + strings.ReplaceAll(switchURL, "&", "&amp;") + `"`, `href="` + authURL + `/login?rd=` + url.QueryEscape(pageURL) + `"`, fmt.Sprintf(msgDemoCodeStay, memberAddr)} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if strings.Contains(csp, "script-src") || strings.Contains(page, "<script") || !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Errorf("the page's policy: %q", csp)
	}
	if !strings.Contains(rec.Header().Get("Cache-Control"), "no-store") {
		t.Errorf("the page may be stored: %q", rec.Header().Get("Cache-Control"))
	}
	if strings.Contains(page, "mailbox.invalid") {
		t.Error("the page names the mailbox's address")
	}
	// Giving up: the visitor is still the member, in the same session.
	v.at(v.open(authURL+"/login?rd="+url.QueryEscape(pageURL), ownPage), page2, memberAddr)
	if w.sidOf(v) != mine || w.sessionsOf(adminAddr) != 0 {
		t.Error("asking for a code changed the visitor's session")
	}
	// The page can be loaded again and still shows the same code.
	if got := codeShown(v.open(codeURL, pageLoad).Body.String()); got != code {
		t.Errorf("the page loaded again shows %q, not %q", got, code)
	}
	headers := ""
	see := func(rec *httptest.ResponseRecorder) *httptest.ResponseRecorder {
		headers += fmt.Sprint(rec.Header(), v.trail)
		return rec
	}
	see(v.open(authURL+"/demo/code?use=1&rd="+url.QueryEscape(pageURL), ownPage))
	bad := see(v.sendCode(wrongFor(code), pageURL))
	if bad.Code != http.StatusUnauthorized || !strings.Contains(bad.Body.String(), "Incorrect code") || codeShown(bad.Body.String()) != code || strings.Contains(bad.Body.String(), "<script") || w.sessionsOf(adminAddr) != 0 {
		t.Errorf("a wrong code: %d %.200s", bad.Code, bad.Body)
	}
	v.at(see(v.sendCode(code, pageURL)), page2, adminAddr)
	if w.sessions() != 1 {
		t.Errorf("%d sessions after the switch", w.sessions())
	}
	if strings.Contains(headers, code) {
		t.Error("the code is in an address or a header")
	}
	if strings.Contains(log.String(), code) || strings.Contains(log.String(), "mailbox.invalid") {
		t.Errorf("the log names the code or its address:\n%s", log.String())
	}
	w.srv.demo.rounds = ratelimit.New(10, time.Minute)
	// A second press of "Sign in" goes on as the administrator.
	v.at(v.sendCode(code, pageURL), page2, adminAddr)
	v.at(v.open(codeURL, pageLoad), page2, adminAddr)
	v.at(v.open(switchURL, ownPress), page2, adminAddr)
}

// A code works once, in the browser that asked for it, until it is replaced
// or expires, and for a few attempts.
func TestDemoCodeIsGenuine(t *testing.T) {
	w := newDemoWorld(t)
	gone := func(what string, rec *httptest.ResponseRecorder) {
		t.Helper()
		page := rec.Body.String()
		if rec.Code < 400 || !strings.Contains(page, msgDemoGoneTitle) || !strings.Contains(page, `href="`+strings.ReplaceAll(switchURL, "&", "&amp;")+`"`) || w.sessionsOf(adminAddr) != 0 {
			t.Errorf("%s: %d %.300s", what, rec.Code, page)
		}
	}
	a, b := w.visitor(t), w.visitor(t)
	w.member(t, a)
	w.member(t, b)
	first := codeShown(a.open(switchURL, ownPress).Body.String())
	// Another visitor has neither the message nor a use for the code.
	gone("another browser's page", b.open(codeURL, pageLoad))
	gone("another browser's code", b.sendCode(first, pageURL))
	other := codeShown(b.open(switchURL, ownPress).Body.String())
	for other == first {
		other = codeShown(b.open(switchURL, ownPress).Body.String())
	}
	if rec := b.sendCode(first, pageURL); rec.Code != http.StatusUnauthorized {
		t.Errorf("the first visitor's code in the second's page: %d", rec.Code)
	}
	// A new code replaces the old one in this browser.
	held := v2(a)
	second := codeShown(a.open(switchURL, ownPress).Body.String())
	gone("the page of a replaced code", held.open(codeURL, pageLoad))
	gone("a replaced code", held.sendCode(first, pageURL))
	// Its attempts are few.
	for range w.srv.cfg.OTPMaxAttempts - 1 {
		if rec := a.sendCode(wrongFor(second), pageURL); rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "Incorrect code") {
			t.Fatalf("a wrong code: %d", rec.Code)
		}
	}
	kept := v2(a)
	gone("the last wrong code", a.sendCode(wrongFor(second), pageURL))
	gone("the right code after it", a.sendCode(second, pageURL))
	gone("the right code after it, from a browser that kept its cookies", kept.sendCode(second, pageURL))
	w.member(t, a)
	// It expires.
	third := codeShown(a.open(switchURL, ownPress).Body.String())
	base := time.Now()
	w.srv.now = func() time.Time { return base.Add(w.srv.cfg.OTPTTL + time.Second) }
	gone("an expired code", a.sendCode(third, pageURL))
	gone("an expired code's page", a.open(codeURL, pageLoad))
	// It works once: a copy of the browser as it was before signing in, with
	// the member's session, gets nothing for the same code.
	fourth := codeShown(a.open(switchURL, ownPress).Body.String())
	early := v2(a)
	a.at(a.sendCode(fourth, pageURL), page2, adminAddr)
	if rec := early.sendCode(fourth, pageURL); rec.Code != http.StatusGone || w.sessionsOf(adminAddr) != 1 {
		t.Errorf("a used code: %d, %d administrators", rec.Code, w.sessionsOf(adminAddr))
	}
}

// v2 is a second copy of a browser, with the cookies it holds now.
func v2(v *visitor) *visitor {
	c := *v
	auth, _ := url.Parse(authURL + "/")
	app, _ := url.Parse(pageURL)
	jar := &fixedJar{auth: v.jar.Cookies(auth), app: v.jar.Cookies(app)}
	c.jar = jar
	return &c
}

// fixedJar holds cookies that never change.
type fixedJar struct{ auth, app []*http.Cookie }

func (j *fixedJar) SetCookies(*url.URL, []*http.Cookie) {}
func (j *fixedJar) Cookies(u *url.URL) []*http.Cookie {
	if u.Host == "auth.demo.test" {
		return j.auth
	}
	return j.app
}

// Another site can neither ask for a code, send one in nor use up a
// visitor's limits, and it cannot put its own sign-in into a visitor's
// browser.
func TestDemoCodeFromAnotherSite(t *testing.T) {
	w := newDemoWorld(t)
	v := w.visitor(t)
	w.member(t, v)
	for name, hdr := range map[string]map[string]string{"another site": with(pageLoad, "Sec-Fetch-Site", "cross-site"), "a typed address": pageLoad, "an old browser": nil} {
		if rec := v.one(http.MethodGet, switchURL, hdr, nil); rec.Code != http.StatusOK || codeShown(rec.Body.String()) != "" || w.srv.demo.mail.Len() != 0 {
			t.Errorf("%s began a sign-in: %d", name, rec.Code)
		}
	}
	code := codeShown(v.open(switchURL, ownPress).Body.String())
	w.srv.demo.codes = ratelimit.New(1, time.Hour)
	for name, hdr := range map[string]map[string]string{
		"another site":    {"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"},
		"an app's page":   {"Origin": "https://enquiries.demo.test", "Sec-Fetch-Site": "same-site"},
		"a hidden origin": {"Origin": "null", "Sec-Fetch-Site": "cross-site"},
	} {
		v.one(http.MethodPost, authURL+"/verify-code", hdr, url.Values{"code": {code}, "rd": {pageURL}})
		if w.sessionsOf(adminAddr) != 0 || w.sessionsOf(memberAddr) != 1 {
			t.Fatalf("%s finished the sign-in", name)
		}
	}
	// The one attempt that is left is still the visitor's.
	v.at(v.sendCode(code, pageURL), page2, adminAddr)

	// The state cookie belongs to the sign-in host alone (browser.py checks
	// its __Host- name).
	w.srv.demo.codes = ratelimit.New(1, time.Hour)
	x := w.visitor(t)
	rec := x.one(http.MethodGet, switchURL, ownPress, nil)
	found := false
	for _, c := range rec.Result().Cookies() {
		if strings.HasSuffix(c.Name, session.StateCookie) {
			found = c.HttpOnly && c.Domain == "" && c.SameSite == http.SameSiteLaxMode
		}
	}
	if !found {
		t.Errorf("the state cookie: %v", rec.Header()["Set-Cookie"])
	}
	if rec := v.one(http.MethodGet, authURL+"/verify-code", ownPage, nil); rec.Code != http.StatusNotFound {
		t.Errorf("GET /verify-code: %d", rec.Code)
	}
}

// One visitor's wrong codes and new codes keep nobody else out, at another
// address or at the same one, though all sign in as one administrator. The
// standard limits, 200 wrong codes a day for the whole site and 60 in a
// quarter of an hour for one address, are passed here.
func TestDemoOneVisitorLocksNobodyOut(t *testing.T) {
	w := newDemoWorld(t)
	bad := w.visitor(t)
	w.member(t, bad)
	for range 60 {
		code := codeShown(bad.open(switchURL, ownPress).Body.String())
		if code == "" {
			t.Fatal("no code")
		}
		for range w.srv.cfg.OTPMaxAttempts {
			if rec := bad.sendCode(wrongFor(code), pageURL); rec.Code != http.StatusUnauthorized {
				t.Fatalf("a wrong code: %d", rec.Code)
			}
		}
	}
	for _, ip := range []string{"192.0.2.7", "192.0.2.8", "2001:db8::1"} {
		v := w.visitor(t)
		v.ip = ip
		w.member(t, v)
		v.at(v.admin(pageURL), page2, adminAddr)
	}
	bad.at(bad.admin(pageURL), page2, adminAddr)
}

// The codes asked for and sent in are limited by address and by network.
func TestDemoCodesAreLimited(t *testing.T) {
	w := newDemoWorld(t)
	w.srv.demo.codes = ratelimit.New(3, time.Hour)
	v := w.visitor(t)
	w.member(t, v)
	v.at(v.admin(pageURL), page2, adminAddr)
	v.at(v.open(authURL+"/demo/switch?as=member&rd="+url.QueryEscape(pageURL), ownPress), page2, memberAddr)
	code := codeShown(v.open(switchURL, ownPress).Body.String())
	for what, rec := range map[string]*httptest.ResponseRecorder{"a code sent in": v.sendCode(code, pageURL), "a code asked for": v.open(switchURL, ownPress)} {
		if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), msgDemoBusyTitle) {
			t.Errorf("%s past the limit: %d", what, rec.Code)
		}
	}
	w.member(t, v)
	w.srv.demo.codes = ratelimit.New(100, time.Hour)
	w.srv.demo.codeNetworks = ratelimit.New(2, time.Hour)
	for i := range 3 {
		n := w.visitor(t)
		n.ip = fmt.Sprintf("198.51.100.%d", i)
		if rec := n.open(switchURL, ownPress); (rec.Code == http.StatusOK) != (i < 2) {
			t.Errorf("the network's request %d: %d", i+1, rec.Code)
		}
	}
}

// Codes sent in at once from one browser give one session, and no more
// attempts than the code has.
func TestDemoParallelCodes(t *testing.T) {
	w := newDemoWorld(t)
	v := w.visitor(t)
	w.member(t, v)
	send := func(code string) (status map[int]int) {
		status = map[int]int{}
		var mu sync.Mutex
		var wg sync.WaitGroup
		for range 100 {
			c := v2(v)
			wg.Add(1)
			go func() {
				defer wg.Done()
				rec := c.one(http.MethodPost, authURL+"/verify-code", ownForm, url.Values{"code": {code}, "rd": {pageURL}})
				mu.Lock()
				defer mu.Unlock()
				if strings.Contains(rec.Body.String(), "Incorrect code") {
					status[0]++
				}
				if goesTo(rec) != "" {
					status[1]++ // sent on to the app
				}
				status[rec.Code]++
			}()
		}
		wg.Wait()
		return status
	}
	if got := send(codeShown(v.open(switchURL, ownPress).Body.String())); got[1] != 1 || w.sessionsOf(adminAddr) != 1 || w.sessions() != 1 {
		t.Errorf("the right code a hundred times: %v, %d sessions", got, w.sessions())
	}
	v = w.visitor(t)
	if got := send(wrongFor(codeShown(v.open(switchURL, ownPress).Body.String()))); got[0] != w.srv.cfg.OTPMaxAttempts-1 || w.sessionsOf(adminAddr) != 1 {
		t.Errorf("a wrong code a hundred times: %v", got)
	}
}

// A reset, or the end of the member's session, between the code and signing
// in: the visitor is told that the code is gone and is offered a new one, or
// signs in all the same.
func TestDemoResetBeforeTheCodeIsUsed(t *testing.T) {
	w := newDemoWorld(t)
	v := w.visitor(t)
	w.member(t, v)
	code := codeShown(v.open(switchURL, ownPress).Body.String())
	w2 := newDemoWorld(t)
	v.h = w2.srv.Handler()
	for _, rec := range []*httptest.ResponseRecorder{v.open(authURL+"/demo/code?use=1&rd="+url.QueryEscape(pageURL), ownPage), v.sendCode(code, pageURL)} {
		if rec.Code != http.StatusGone || !strings.Contains(rec.Body.String(), msgDemoGoneTitle) {
			t.Fatalf("after the reset: %d %.300s", rec.Code, rec.Body)
		}
	}
	if w2.sessions() != 0 {
		t.Errorf("%d sessions after the reset", w2.sessions())
	}
	v.at(v.admin(pageURL), page2, adminAddr)
	// Only the member's session has gone.
	x := w2.visitor(t)
	w2.member(t, x)
	code = codeShown(x.open(switchURL, ownPress).Body.String())
	w2.srv.demoForget(t.Context(), []int64{w2.sidOf(x)})
	x.at(x.sendCode(code, pageURL), page2, adminAddr)
	// A browser that keeps no cookies is told what to do.
	n := w2.visitor(t)
	n.jar = nil
	if rec := n.open(switchURL, ownPress); rec.Code != http.StatusGone || !strings.Contains(rec.Body.String(), "allow cookies") {
		t.Errorf("without cookies: %d", rec.Code)
	}
}

// Before the email has arrived, and if it never does, the page says so.
func TestDemoCodeNotArrived(t *testing.T) {
	w := newDemoWorld(t)
	for range cap(w.srv.mailSlots) {
		w.srv.mailSlots <- struct{}{}
	}
	rec := w.visitor(t).open(switchURL, ownPress)
	if rec.Code != http.StatusOK || codeShown(rec.Body.String()) != "" || !strings.Contains(rec.Body.String(), "The email has not arrived.") || strings.Contains(rec.Body.String(), "Use this code") {
		t.Errorf("%d %.300s", rec.Code, rec.Body)
	}
}

// Ten thousand requests for a code, from many networks: the messages stay
// within their number, memory and the database within bounds, and a visitor
// in another network finds the code they were given.
func TestDemoTenThousandCodes(t *testing.T) {
	w := newDemoWorld(t)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	base, most := time.Now(), 0
	for i := range 10000 {
		now := base.Add(time.Duration(i) * 360 * time.Millisecond)
		w.srv.now = func() time.Time { return now }
		v := w.visitor(t)
		v.jar = nil
		v.ip = fmt.Sprintf("10.%d.%d.%d", i%40, i%7, i%200)
		v.one(http.MethodGet, switchURL, with(ownPress, "User-Agent", strings.Repeat("A", 8<<10)), nil)
		most = max(most, w.srv.demo.mail.Len())
		if i == 9500 {
			person := w.visitor(t)
			code := codeShown(person.open(switchURL, ownPress).Body.String())
			defer func() { person.at(person.sendCode(code, pageURL), page2, adminAddr) }()
		}
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	grown := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	t.Logf("at most %d messages, heap grown by %d KiB", most, grown>>10)
	if most > demo.MaxMessages || grown > 16<<20 {
		t.Errorf("%d messages, %d bytes", most, grown)
	}
	if n := w.sessions(); n != 0 {
		t.Errorf("%d sessions", n)
	}
}

// The log names a sign-in's address in the mailbox only as the mailbox.
func TestDemoRedactsTheMailbox(t *testing.T) {
	address := demo.NewMailbox().Open("c", "n", time.Minute, time.Now())
	if got := logValue("code to " + address); strings.Contains(got, "@") || got == "" {
		t.Errorf("the log says %q", got)
	}
	if got := logValue(adminAddr); got != adminAddr {
		t.Errorf("the account is logged as %q", got)
	}
}

// The sidebar's style puts no text into the page: a screen reader would read
// it as part of the name "Club mail".
func TestDemoSidebarStyleAddsNoText(t *testing.T) {
	b, err := demoTemplatesFS.ReadFile("templates_demo/demo_mail.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`[{;\s]content:\s*([^;]+);`).FindAllStringSubmatch(string(b), -1) {
		if m[1] != "none" && m[1] != `""` {
			t.Errorf("the style adds %s", m[1])
		}
	}
	if !strings.Contains(string(b), `<span class="cm-label">Club mail</span>`) || !strings.Contains(string(b), `aria-hidden="true"`) {
		t.Error("the sidebar's heading is not named by its label alone")
	}
}

// Every page a visitor meets has the club's masthead once, outside the main
// part, and the club's style after the base layout's own. The base layout
// itself, which the standard build draws, names none of it.
func TestDemoPagesHaveTheClubsLook(t *testing.T) {
	w := newDemoWorld(t)
	for _, name := range []string{"demo_page", "demo_switch", "demo_code", "demo_session_options", "message", "welcome", "denied", "address_stop"} {
		rec := httptest.NewRecorder()
		w.srv.render(rec, http.StatusOK, name, pageData{Title: "A page", Demo: &demoView{Mail: &demoMail{}}})
		page := rec.Body.String()
		head, main := strings.Index(page, `<header class="club-masthead">`), strings.Index(page, `<main class="card">`)
		if strings.Count(page, `<header class="club-masthead">`) != 1 || head > main {
			t.Errorf("%s: the masthead is not once before the main part", name)
		}
		if base, club := strings.Index(page, "--accent: #2563eb"), strings.Index(page, "--accent: #102f46"); base < 0 || club < base || club > strings.Index(page, "</style>") {
			t.Errorf("%s: the club's colours do not follow the base layout's", name)
		}
		if strings.Contains(page, "url(") || strings.Contains(page, "@import") {
			t.Errorf("%s: the style asks for a file", name)
		}
	}
	b, err := templatesFS.ReadFile("templates/base.html")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("club")) || bytes.Contains(b, []byte("demo-")) {
		t.Error("the base layout names the demonstration's look")
	}
}
