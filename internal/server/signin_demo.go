//go:build demo

// The demonstration build's way in. A visitor with no session who opens an
// app goes through the ordinary hand-off (handoff.go) to /login, which in
// this build is only a redirect: it leaves a short-lived cookie and goes to
// /demo/enter, which starts a session of the shared member account and sends
// the visitor back to the page they asked for. Nothing is pressed, typed or
// sent. A browser that keeps no cookies is told so at /demo/enter, and no
// session is made for it.
//
// /demo/switch moves this browser between the member and the administrator,
// the two shared accounts and the only addresses that can ever hold a
// session here (demoSignInAllowed). A press on an app's own link acts at
// once; any other request for it, such as another site's, only shows a page
// with a button. The way back to the member needs nothing more. The way to
// the administrator is a sign-in with an emailed code: sendCode makes the
// code and /verify-code checks it, as for anyone, and the email stays in the
// gateway's own mailbox (demo.Mailbox), from where /demo/code shows it beside
// the form. The visitor is still the member until the code is accepted.
//
// Every visitor signs in as the same administrator, so no code is stored,
// counted or limited under the administrator's address. Each sign-in has an
// address of its own in the mailbox, which only the signed sign-in state of
// the browser that began it names.
//
// Anyone can start a session with a few requests, so the sessions are few,
// short and counted: see the limits below. Visitors share the two accounts,
// so /sessions and "Sign out on every device", which would show or end other
// visitors' sessions, are closed. No page may be framed.

package server

import (
	"context"
	"crypto/rand"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/backbar-dev/interlock/internal/authz"
	"github.com/backbar-dev/interlock/internal/demo"
	"github.com/backbar-dev/interlock/internal/ratelimit"
	"github.com/backbar-dev/interlock/internal/restoreguard"
	"github.com/backbar-dev/interlock/internal/session"
	"github.com/backbar-dev/interlock/internal/store"
)

//go:embed templates_demo/*.html
var demoTemplatesFS embed.FS

// The restore guard's kinds of the retired visits, "demo-team" and its
// earlier name "demo-workspace", which a ledger written by an earlier // retired-term-ok
// demonstration release may still hold, in lines that are never rewritten.
// Visits, their personas and their tables are gone, and no address they
// held can sign in (demoSignInAllowed), so a replay of either makes nothing.
// Nothing writes either kind any more.
func init() {
	// The title of the page an app's own sign-out ends on
	// (handleAddressSignOut). This build has no admin pages to show it.
	adminNotices["session-ended"] = msgDemoSignedOutTitle
	// The code page runs no script: code.js would send the form as soon as
	// the code is filled in, and here the visitor presses the button.
	delete(codePages, "code")
	for _, kind := range []string{"demo-team", "demo-workspace"} { // retired-term-ok
		restoreguard.RegisterReplay(kind, 1, func(context.Context, restoreguard.DB, []string) error { return nil })
	}
}

// What a stranger's sessions may cost. A session's lifetime is bounded in
// the configuration (internal/config/build_demo.go).
const (
	// demoMaxSessions is how many sessions are kept. A newcomer past it
	// takes the place of the session seen least recently, whose visitor is
	// given a new one at their next page.
	demoMaxSessions = 2000
	// demoMaxAddresses is how many app addresses' cookies one session may
	// hold before it is ended and the browser starts again.
	demoMaxAddresses = 20
	// demoEntriesPerClient and demoEntriesPerNetwork are the sessions that
	// one visitor's address (demoCapKey) and one wider network
	// (demoNetworkKey) may start in demoEntriesWindow. A visitor starts one
	// at the first page, after a reset and after a sign-out. Past the limit
	// everyone behind the address waits.
	demoEntriesPerClient  = 300
	demoEntriesPerNetwork = 900
	// demoSwitchesPerClient and demoSwitchesPerNetwork are how many live
	// sessions the same two may replace by switching in demoEntriesWindow. A
	// switch adds no session, but it writes to the database, and the ending
	// it records is kept until the ended session would have expired.
	demoSwitchesPerClient  = 1000
	demoSwitchesPerNetwork = 3000
	// demoCodesPerClient and demoCodesPerNetwork are how many times the same
	// two may ask for a code or send one in, together, in demoEntriesWindow.
	demoCodesPerClient  = 1000
	demoCodesPerNetwork = 3000
	demoEntriesWindow   = time.Hour
	// demoMaxWays is how many ways in are remembered at once (demoWay).
	demoMaxWays = 10000
	// demoRounds is how often one session may begin again at an app that
	// has already accepted it, in demoRoundsWindow. Browsers give up after
	// about twenty redirects, and a third round would reach that before our
	// own page could answer.
	demoRounds       = 2
	demoRoundsWindow = time.Minute
	// demoMaxPath is the longest path that travels with a hand-off. Beyond
	// it, a tab that loses its place ends at the app's first page.
	demoMaxPath = 1024
)

// demoSignIn is the demonstration's state: its limiters and its mailbox.
type demoSignIn struct {
	clients, networks, switches, switchNetworks, codes, codeNetworks, rounds, ways *ratelimit.Limiter

	mail *demo.Mailbox
}

// StartDemo starts the demonstration over the raw store st. Each shared
// account is given exactly the roles DEMO_PERSONA_ROLES_FILE names, each an
// app role APP_ROLES_FILE declares and never a card role. The server's mail
// transport must be the demonstration's mailbox.
func (s *Server) StartDemo(st *store.SQLite) error {
	mail, ok := s.sender.(*demo.Mailbox)
	if !ok {
		return errors.New("the demonstration's mail transport must be its own mailbox")
	}
	f, err := os.Open(s.cfg.DemoPersonaRolesFile)
	if err != nil {
		return fmt.Errorf("DEMO_PERSONA_ROLES_FILE: %w", err)
	}
	defer f.Close()
	rm, err := demo.ParseRoleMap(f)
	if err != nil {
		return fmt.Errorf("DEMO_PERSONA_ROLES_FILE: %w", err)
	}
	var addresses []string
	var grants []store.RoleAssignment
	for _, a := range demo.Accounts {
		addresses = append(addresses, a.Address)
		for _, gr := range rm[a.Key] {
			if !s.appRoles.Has(gr.App, gr.Role) {
				return fmt.Errorf("DEMO_PERSONA_ROLES_FILE: %s is given %s in %s, which APP_ROLES_FILE does not declare", a.Key, gr.Role, gr.App)
			}
			if s.appRoles.CardRole(gr.App, gr.Role) {
				return fmt.Errorf("DEMO_PERSONA_ROLES_FILE: %s is given %s in %s, which is a card role", a.Key, gr.Role, gr.App)
			}
			grants = append(grants, store.RoleAssignment{App: gr.App, Role: gr.Role, Kind: store.AssignPerson, Ref: a.Address})
		}
	}
	if err := st.SetDemoAccountRoles(context.Background(), addresses, grants, s.now()); err != nil {
		return err
	}
	s.forgetRoles()
	// Two of the standard limits on wrong codes are shared by strangers: the
	// day's budget for the whole site, and a small one for each address. One
	// visitor could use up either and keep the others out. They protect
	// accounts, and here each visitor is shown their own code. A code still
	// takes only its own few attempts, and demoCodesPerClient and
	// demoCodesPerNetwork bound the rest.
	s.cfg.OTPMaxDailyWrongSite = math.MaxInt
	s.wrongCodes = ratelimit.New(demoCodesPerClient, demoEntriesWindow, ratelimit.WithName("demo-wrong-codes"))
	s.demo = &demoSignIn{
		mail:           mail,
		clients:        ratelimit.New(demoEntriesPerClient, demoEntriesWindow, ratelimit.WithName("demo-client")),
		networks:       ratelimit.New(demoEntriesPerNetwork, demoEntriesWindow, ratelimit.WithName("demo-network")),
		switches:       ratelimit.New(demoSwitchesPerClient, demoEntriesWindow, ratelimit.WithName("demo-switch")),
		switchNetworks: ratelimit.New(demoSwitchesPerNetwork, demoEntriesWindow, ratelimit.WithName("demo-switch-network")),
		codes:          ratelimit.New(demoCodesPerClient, demoEntriesWindow, ratelimit.WithName("demo-code")),
		codeNetworks:   ratelimit.New(demoCodesPerNetwork, demoEntriesWindow, ratelimit.WithName("demo-code-network")),
		ways:           ratelimit.New(1, demoVisitTTL, ratelimit.WithMaxKeys(demoMaxWays), ratelimit.WithName("demo-way")),
		rounds:         ratelimit.New(demoRounds, demoRoundsWindow, ratelimit.WithName("demo-rounds")),
	}
	return nil
}

// demoSignInAllowed refuses, under the lock a sign-in takes to start a
// session, a session for any address but the two shared accounts'. Before
// StartDemo there is no way in (demoBegin), and the tests that this build
// shares with the standard one sign in their own addresses.
func (s *Server) demoSignInAllowed(_ context.Context, email string) error {
	if _, ok := demo.AccountByAddress(email); !ok && s.demo != nil {
		return errGrantGone
	}
	return nil
}

// demoAccountFor takes over once /verify-code has accepted the code of this
// browser's sign-in: it starts the administrator's session in place of the
// browser's own, under the limits of any switch. It always returns false, so
// the standard sign-in goes no further.
func (s *Server) demoAccountFor(w http.ResponseWriter, r *http.Request, st *session.State) bool {
	s.sessions.ClearState(w)
	rd := s.demoPostedRD(r)
	if s.demo == nil || !s.demo.mail.Close(st.Email) {
		s.demoGone(w, rd)
		return false
	}
	admin, _ := demo.AccountByKey("admin")
	s.demoBegin(w, r, admin, rd)
	return false
}

// demoRedact keeps a sign-in's address in the mailbox out of the log. The
// two shared accounts are no one's own address and are left as they are.
func demoRedact(v string) string {
	if demo.IsDelivery(v) {
		return "(the demonstration's mailbox)"
	}
	return v
}

// demoView is a demonstration page's text.
type demoView struct {
	Title, Body, Button, Note, Stay string
	As                              string // the account a switch is to

	// The page that takes the administrator's code.
	Mail  *demoMail
	Again string // the address that sends a new code
	Fill  bool   // the visitor pressed "Use this code"
}

// demoMail is what the email sidebar shows (demo_mail.html): the message's
// text, with its first line as the title. It is empty before the message has
// arrived.
type demoMail struct {
	Title, Code string
	Paragraphs  []string
}

// loadDemoTemplates adds the demonstration pages, each on a clone of base,
// and gives every page of this build the club's look (demoClubBase).
func loadDemoTemplates(out pages, base *template.Template) error {
	for _, name := range []string{"demo_page", "demo_switch", "demo_code", "demo_session_options"} {
		t, err := base.Clone()
		if err != nil {
			return err
		}
		if _, err := t.ParseFS(demoTemplatesFS, "templates_demo/"+name+".html", "templates_demo/demo_mail.html"); err != nil {
			return err
		}
		out[name] = t
	}
	if _, err := out["message"].ParseFS(demoTemplatesFS, "templates_demo/demo_message.html"); err != nil {
		return err
	}
	layout, err := demoClubBase()
	if err != nil {
		return err
	}
	for name, t := range out {
		if _, err := t.Parse(layout); err != nil {
			return fmt.Errorf("the club's layout of %s: %w", name, err)
		}
		if _, err := t.ParseFS(demoTemplatesFS, "templates_demo/demo_club.html"); err != nil {
			return err
		}
	}
	return nil
}

// demoClubBase is the base layout with the club's style after its own, the
// club's masthead before the page's main part and the sea after it
// (demo_club.html). The layout's file is the standard build's too, so the
// parts are put in here and the file does not name them.
func demoClubBase() (string, error) {
	b, err := templatesFS.ReadFile("templates/base.html")
	if err != nil {
		return "", err
	}
	layout := string(b)
	for _, part := range []struct{ name, before string }{
		{"demo-club-style", "</style>\n</head>"},
		{"demo-masthead", `  <main class="card">`},
		{"demo-sea", "</body>"},
	} {
		if n := strings.Count(layout, part.before); n != 1 {
			return "", fmt.Errorf("the base layout holds %q %d times, and %s needs it once", part.before, n, part.name)
		}
		layout = strings.Replace(layout, part.before, `{{template "`+part.name+`" .}}`+part.before, 1)
	}
	return layout, nil
}

// demoPage draws the demonstration's own pages in place of the standard
// ones.
func (s *Server) demoPage(page string, data *pageData) string {
	switch page {
	case "code":
		if s.demo != nil {
			s.demoFillCode(data)
			return "demo_code"
		}
	case "login":
		// /verify-code ends here when a code has expired or has had all its
		// attempts. /login itself is never drawn (demoFilter).
		if s.demo != nil {
			data.LinkHref = s.demoSwitchURL("admin", data.Redirect)
			data.Demo = &demoView{Title: msgDemoGoneTitle, Body: msgDemoGone, Button: msgDemoNewCode, Note: msgDemoShared}
			return "demo_page"
		}
	case "session_options":
		data.Demo = &demoView{Title: msgDemoSignOutTitle, Body: fmt.Sprintf(msgDemoSignOutBody, data.Identity)}
		return "demo_session_options"
	case "denied":
		// The standard page offers a sign-in with another account, which
		// here is the switch.
		if a, ok := demo.AccountByAddress(data.Identity); ok && a.Key == "member" {
			data.LinkHref = s.demoSwitchURL("admin", data.Redirect)
			data.Demo = &demoView{Title: msgDemoDeniedTitle, Body: fmt.Sprintf(msgDemoDenied, a.Address), Button: msgDemoToAdmin, Note: msgDemoShared}
			return "demo_page"
		}
	case "welcome":
		// Your sessions is closed: visitors share the accounts.
		data.SessionsLink = false
	}
	return page
}

// demoScripts is empty: no demonstration page runs a script.
func (s *Server) demoScripts(pageData) []string { return nil }

// The routes the demonstration build closes: every page that takes a typed
// address or enrols a credential, and Your sessions, which would
// show or end the sessions of other visitors sharing an account. Each
// answers as an unknown path does.
var demoClosedExact = map[string]bool{
	"/request": true, "/resend-code": true, "/code.js": true, "/pow-worker.js": true,
	"/passkey/login": true, "/passkey.js": true, "/passkeys": true,
	"/break": true, "/account/delete": true, "/totp": true, "/admin": true, "/sessions": true,
}

var demoClosedPrefixes = []string{"/invite/", "/passkeys/", "/break/", "/totp/", "/admin/", "/card-logo/", "/sessions/"}

// demoClosed reports whether the demonstration build closes path.
func demoClosed(path string) bool {
	if demoClosedExact[path] {
		return true
	}
	for _, p := range demoClosedPrefixes {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

// demoFilter answers a closed route as an unknown path and /login with the
// demonstration's own redirect, and stands before the hand-off and /verify.
func (s *Server) demoFilter(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case underBackbar(r.URL.Path):
			s.demoBackbar(next, w, r)
		case demoClosed(r.URL.Path):
			http.NotFound(w, r)
		case r.URL.Path == "/login":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				http.NotFound(w, r)
				return
			}
			s.handleDemoLogin(w, r)
		case r.URL.Path == "/verify":
			s.demoVerify(next, w, r)
		case r.URL.Path == "/verify-code":
			s.demoVerifyCode(next, w, r)
		default:
			next.ServeHTTP(w, r)
		}
	})
}

// demoBackbar stands before the hand-off and the sign-out.
//
// Several tabs of one app that open at once, as after a reset, overwrite
// each other's hand-off cookie, which also holds only four. So here each
// hand-off carries its page (demoTo) as well, and a tab whose own hand-off
// is lost goes on to that page with the session another tab was given.
//
// A hand-off also carries when the browser was sent to begin it (demoAt). A
// session that an app has already accepted, and that begins again after
// that, is going round, and is stopped at demoRounds. Tabs that began before
// the first of them arrived are not counted, however many there are.
//
// A session that holds too many app cookies is forgotten. A sign-out ends on
// a page of its own, since /login would sign the visitor in again at once.
func (s *Server) demoBackbar(next http.Handler, w http.ResponseWriter, r *http.Request) {
	host, hostPort, ok := requestHost(r)
	if !ok || (s.demo == nil && r.URL.Path != signOutPath) {
		next.ServeHTTP(w, r)
		return
	}
	now, q := s.now(), r.URL.Query()
	carried := demoCarried(q.Get(demoTo), q.Get(demoAt))
	onAuth := host == s.authHost()
	switch {
	case onAuth && r.URL.Path == signOutPath:
		w = &demoRedirect{w, func(to string) string {
			if rest, ok := strings.CutPrefix(to, s.loginURL("")); ok {
				return s.cfg.PublicURL + "/demo/signed-out" + rest
			}
			return to
		}}
	case onAuth && r.URL.Path == handoffPath && r.Method == http.MethodGet:
		origin, app, ok := s.handoffOrigin(q.Get("rd"))
		if !ok {
			break
		}
		if id, signedIn := s.readSession(r, now); signedIn {
			if s.demoAcceptedBefore(id.SID, app, q.Get(demoAt)) && !s.demo.rounds.Allow(strconv.FormatInt(id.SID, 10)+" "+app) {
				s.demoStopped(w, origin+returnPath(q.Get(demoTo)))
				return
			}
			if s.demoAddresses(id.SID) >= demoMaxAddresses {
				s.demoForget(r.Context(), []int64{id.SID})
			}
		}
		// The hand-off's code is kept in memory with its state and address,
		// which are parts of this request's address. A short copy of the
		// address takes its place, so that a long one is not kept with them.
		r = r.Clone(r.Context())
		r.URL.RawQuery = url.Values{"rd": {origin}, "state": {q.Get("state")}}.Encode()
		w = &demoRedirect{w, func(to string) string {
			if strings.HasPrefix(to, origin+sessionPath+"?") {
				return to + carried
			}
			u, err := url.Parse(to)
			if err != nil {
				return to
			}
			lq := u.Query()
			lq.Set("rd", lq.Get("rd")+carried)
			u.RawQuery = lq.Encode()
			return u.String()
		}}
	case !onAuth && r.URL.Path == startPath:
		at := q.Get(demoAt)
		if at == "" {
			at = strconv.FormatInt(now.UnixNano(), 10)
		}
		carried = demoCarried(returnPath(q.Get("rd")), at)
		w = &demoRedirect{w, func(to string) string { return to + carried }}
	case !onAuth && r.URL.Path == sessionPath && q.Get(demoTo) != "":
		origin := browserOrigin(&url.URL{Scheme: s.addressScheme(r), Host: hostPort})
		page := origin + returnPath(q.Get(demoTo))
		x, _ := s.resolveSession(withAddress(r, host), now)
		if x != nil && s.demoTakeOwn(q.Get("code"), host, x.ID, now) {
			http.Redirect(w, r, page, http.StatusFound)
			return
		}
		_, err := r.Cookie(s.sessions.HandoffName())
		// A tab with a session goes on to its page. One without begins
		// again, as the same hand-off: the time it carries stays.
		onward := page
		if x == nil {
			onward = origin + startPath + "?rd=" + url.QueryEscape(returnPath(q.Get(demoTo))) + demoCarried("", q.Get(demoAt))
		}
		w = &demoIssueWriter{ResponseWriter: w, s: s, page: page, onward: onward, cookies: x != nil || err == nil}
		// Tabs that arrived in step may have been given two sessions. The
		// new cookie would end the one before it, which another tab may be
		// using at that moment, so the request does not name it.
		cs := r.Cookies()
		r = r.Clone(r.Context())
		r.Header.Del("Cookie")
		for _, c := range cs {
			if !strings.HasSuffix(c.Name, session.SessionCookie) {
				r.AddCookie(c)
			}
		}
	}
	next.ServeHTTP(w, r)
}

// demoTo and demoAt are what a hand-off carries in this build: the path it
// returns to, and when the browser was sent to begin it (Unix nanoseconds).
// Both are only the browser's word. The path is read through returnPath, on
// the app's own address, and a false time only spares or stops the browser
// that sent it.
const (
	demoTo = "to"
	demoAt = "at"
)

func demoCarried(to, at string) string {
	out := ""
	if to != "" && len(to) <= demoMaxPath {
		out += "&" + demoTo + "=" + url.QueryEscape(to)
	}
	if n, err := strconv.ParseInt(at, 10, 64); err == nil {
		out += "&" + demoAt + "=" + strconv.FormatInt(n, 10)
	}
	return out
}

// demoAcceptedBefore reports whether the app at host was given the session
// before at.
func (s *Server) demoAcceptedBefore(sid int64, host, at string) bool {
	began, err := strconv.ParseInt(at, 10, 64)
	if err != nil {
		return false
	}
	l := s.live
	l.mu.RLock()
	defer l.mu.RUnlock()
	return slices.ContainsFunc(l.addrsOf[sid], func(h string) bool {
		a := l.addrs[h]
		return a != nil && a.Host == host && a.Created.UnixNano() < began
	})
}

// demoTakeOwn spends a code for the session sid that the browser already
// holds at host, and reports whether it was one. A second cookie for it would
// end the first, which other tabs may be using at that moment.
func (s *Server) demoTakeOwn(code, host string, sid int64, now time.Time) bool {
	c := s.handoffs
	c.mu.Lock()
	v, ok := c.byHash[codeKey(code)]
	c.mu.Unlock()
	if !ok || v.host != host || v.sid != sid {
		return false
	}
	_, ok = c.take(code, now)
	return ok
}

// demoRedirect changes where a redirect goes.
type demoRedirect struct {
	http.ResponseWriter
	edit func(to string) string
}

func (d *demoRedirect) WriteHeader(status int) {
	if to := d.Header().Get("Location"); to != "" {
		d.Header().Set("Location", d.edit(to))
	}
	d.ResponseWriter.WriteHeader(status)
}

// demoIssueWriter answers for a hand-off that an app address refused: a
// browser that keeps cookies there goes on, and one that does not is told
// so.
type demoIssueWriter struct {
	http.ResponseWriter
	s            *Server
	page, onward string // the page asked for, and where a refused tab goes
	cookies      bool   // the browser returned a cookie of this address
	answered     bool
}

func (d *demoIssueWriter) WriteHeader(status int) {
	h := d.Header()
	switch {
	case status == http.StatusBadRequest && !d.cookies:
		d.answered = true
		d.s.demoNotice(d.ResponseWriter, http.StatusForbidden, msgDemoCookiesTitle, msgDemoCookies, msgDemoTryAgain, d.page)
		return
	case status == http.StatusBadRequest:
		d.answered = true
		h.Del("Content-Type")
		h.Set("Location", d.onward)
		status = http.StatusFound
	}
	d.ResponseWriter.WriteHeader(status)
}

func (d *demoIssueWriter) Write(b []byte) (int, error) {
	if d.answered {
		return len(b), nil
	}
	return d.ResponseWriter.Write(b)
}

// demoVerify answers a form sent to an app after its session has gone, as
// at every reset. The form cannot be kept: the browser returns by GET. So
// the visitor returns to the page the form was on, not to the address it
// was sent to, which may answer only a POST; and htmx, which cannot follow
// a redirect to another host, is told to load its page again. Every request
// sent to sign in is marked with the time (demoAt).
func (s *Server) demoVerify(next http.Handler, w http.ResponseWriter, r *http.Request) {
	if s.demo != nil {
		h, at := w.Header(), demoCarried("", strconv.FormatInt(s.now().UnixNano(), 10))
		w = &demoRedirect{w, func(to string) string {
			u, err := url.Parse(to)
			if err != nil || u.Path != startPath {
				return to
			}
			// The hand-off replaces a dead session's cookie. Deleting it
			// here could delete the one another tab was given meanwhile.
			h["Set-Cookie"] = slices.DeleteFunc(h["Set-Cookie"], func(c string) bool {
				name, _, _ := strings.Cut(c, "=")
				return strings.HasSuffix(name, session.SessionCookie)
			})
			return to + at
		}}
	}
	switch r.Header.Get("X-Forwarded-Method") {
	case "", http.MethodGet, http.MethodHead, http.MethodOptions:
		next.ServeHTTP(w, r)
		return
	}
	host := forwardedHost(r)
	if x, _ := s.resolveSession(withAddress(r, host), s.now()); x != nil || !s.isAppHost(host) {
		next.ServeHTTP(w, r)
		return
	}
	if r.Header.Get("HX-Request") == "true" {
		w.Header().Set("HX-Refresh", "true")
		http.Error(w, "The session has ended.", http.StatusUnauthorized)
		return
	}
	from := "/"
	if u, err := url.Parse(r.Referer()); err == nil && strings.EqualFold(u.Hostname(), host) {
		from = u.RequestURI()
	}
	r = r.Clone(r.Context())
	r.Header.Set("X-Forwarded-Uri", from)
	next.ServeHTTP(w, r)
}

// demoRoutes adds the demonstration's own routes.
func (s *Server) demoRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /demo/enter", s.handleDemoEnter)
	mux.HandleFunc("GET /demo/signed-out", s.handleDemoSignedOut)
	mux.HandleFunc("GET /demo/switch", s.handleDemoSwitchPage)
	mux.HandleFunc("POST /demo/switch", s.handleDemoSwitch)
	mux.HandleFunc("GET /demo/code", s.handleDemoCode)
}

// demoNotice draws a page of the demonstration with one button, to href.
func (s *Server) demoNotice(w http.ResponseWriter, status int, title, body, button, href string) {
	s.render(w, status, "demo_page", pageData{LinkHref: href, Demo: &demoView{Title: title, Body: body, Button: button, Note: msgDemoShared}})
}

func (s *Server) demoBusy(w http.ResponseWriter, rd string) {
	s.demoNotice(w, http.StatusTooManyRequests, msgDemoBusyTitle, msgDemoBusy, msgDemoTryAgain, s.demoAgain(rd))
}

func (s *Server) somethingWrong(w http.ResponseWriter) {
	s.render(w, http.StatusInternalServerError, "message", pageData{Title: "Something went wrong"})
}

// demoStopped ends a visit that keeps coming back without a session. Its
// button is the next try, so the cookie of this one goes.
func (s *Server) demoStopped(w http.ResponseWriter, rd string) {
	s.setHostCookie(w, s.hostCookie(demoVisitCookie), "", -1, http.SameSiteLaxMode)
	s.demoNotice(w, http.StatusForbidden, msgDemoStoppedTitle, msgDemoStopped, msgDemoTryAgain, s.demoAgain(rd))
}

// demoAgain is a button's way in to rd. When rd is a hand-off under way, the
// button leads to that hand-off's page and begins a new one, since the old
// one may have run out by the time of the press.
func (s *Server) demoAgain(rd string) string {
	if u, err := url.Parse(rd); err == nil && hostOf(rd) == s.authHost() && u.Path == handoffPath {
		if origin, _, ok := s.handoffOrigin(u.Query().Get("rd")); ok {
			rd = origin + returnPath(u.Query().Get(demoTo))
		}
	}
	return s.loginURL(rd)
}

// demoVisitCookie follows one way in: demoTrying and a nonce from /login to
// /demo/enter, which shows that the browser keeps cookies, then the time
// the session was started, for demoVisitTTL. A browser back at /login with
// that time and no session was refused the session, and is not given
// another without a press.
const (
	demoVisitCookie = "demo-visit"
	demoTrying      = "trying-"
	demoVisitTTL    = 10 * time.Second
	demoTryingTTL   = 5 * time.Minute
)

func (s *Server) demoVisit(r *http.Request) string {
	c, err := r.Cookie(s.hostCookie(demoVisitCookie))
	if err != nil {
		return ""
	}
	return c.Value
}

// demoRefused reports whether the browser was given a session moments ago
// and no longer holds it, other than by signing out.
func (s *Server) demoRefused(r *http.Request, now time.Time) bool {
	at, err := strconv.ParseInt(s.demoVisit(r), 10, 64)
	ago := now.Unix() - at
	return err == nil && ago >= 0 && ago < int64(demoVisitTTL.Seconds()) && s.sessions.LatestSignedOut(r) < at
}

// oneValue is the single value of name in v, and false when v holds name
// more than once.
func oneValue(v url.Values, name string) (string, bool) {
	vals := v[name]
	switch len(vals) {
	case 0:
		return "", true
	case 1:
		return vals[0], true
	}
	return "", false
}

// demoRD is the request's destination, only ever one within the domain,
// and DEFAULT_REDIRECT when it names none.
func (s *Server) demoRD(r *http.Request) string {
	rd, _ := oneValue(r.URL.Query(), "rd")
	return authz.SafeRedirect(rd, s.cfg.Domain, s.cfg.DefaultRedirect)
}

// demoPageLoad lets through a request that may start a session: a browser
// opening a page in its window. A HEAD, a prefetch, a frame, an image and a
// script's request are answered here and start nothing. Fetch metadata that
// is absent is let through, since older browsers send none.
func demoPageLoad(w http.ResponseWriter, r *http.Request) bool {
	early := strings.ToLower(strings.Join([]string{r.Header.Get("Sec-Purpose"), r.Header.Get("Purpose"), r.Header.Get("X-Purpose"), r.Header.Get("X-Moz")}, " "))
	mode, dest := r.Header.Get("Sec-Fetch-Mode"), r.Header.Get("Sec-Fetch-Dest")
	switch {
	case r.Method == http.MethodHead:
		w.WriteHeader(http.StatusOK)
	case strings.Contains(early, "prefetch") || strings.Contains(early, "preview"):
		http.Error(w, "This page is not prepared in advance.", http.StatusServiceUnavailable)
	case (mode != "" && mode != "navigate") || (dest != "" && dest != "document"):
		http.Error(w, "This page opens only in a browser window.", http.StatusForbidden)
	default:
		return true
	}
	return false
}

// demoOnward sends a signed-in visitor to rd.
func (s *Server) demoOnward(w http.ResponseWriter, r *http.Request, rd string) {
	http.Redirect(w, r, s.loginRedirect(rd), http.StatusSeeOther)
}

// handleDemoLogin is /login. A browser is shown nothing: it goes on to /demo/enter
// with a cookie that shows there whether the browser keeps cookies.
func (s *Server) handleDemoLogin(w http.ResponseWriter, r *http.Request) {
	if !demoPageLoad(w, r) {
		return
	}
	now, rd := s.now(), s.demoRD(r)
	if id, ok := s.readSession(r, now); ok {
		// An app that sends its visitors here, rather than to its own
		// hand-off, goes round by a longer way and is counted here.
		if app := hostOf(rd); s.demo != nil && s.demoAcceptedBefore(id.SID, app, strconv.FormatInt(now.UnixNano(), 10)) &&
			!s.demo.rounds.Allow("login "+strconv.FormatInt(id.SID, 10)+" "+app) {
			s.demoStopped(w, rd)
			return
		}
		s.demoOnward(w, r, rd)
		return
	}
	if s.demoRefused(r, now) {
		s.demoStopped(w, rd)
		return
	}
	// The deploy check asks for the bare page with curl, and must be
	// answered 200. A browser from before fetch metadata sees the same page.
	if !r.URL.Query().Has("rd") && r.Header.Get("Sec-Fetch-Mode") == "" {
		if rd == "" {
			rd = s.cfg.PublicURL + "/welcome"
		}
		s.demoNotice(w, http.StatusOK, msgDemoFrontTitle, msgDemoFront, msgDemoGoIn, s.loginURL(rd))
		return
	}
	s.setHostCookie(w, s.hostCookie(demoVisitCookie), demoTrying+rand.Text(), int(demoTryingTTL.Seconds()), http.SameSiteLaxMode)
	http.Redirect(w, r, s.cfg.PublicURL+"/demo/enter?rd="+url.QueryEscape(rd), http.StatusFound)
}

// demoWay is the nonce of a visit cookie that /login set, and false for any
// other value. It is a copy: a part of the header, kept as a key, would keep
// the whole header in memory.
func demoWay(visit string) (string, bool) {
	way, ok := strings.CutPrefix(visit, demoTrying)
	if !ok || len(way) != demoWayLength || strings.Trim(way, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") != "" {
		return "", false
	}
	return strings.Clone(way), true
}

// demoWayLength is the length of the text that rand.Text gives.
const demoWayLength = 26

// handleDemoEnter starts the member's session.
func (s *Server) handleDemoEnter(w http.ResponseWriter, r *http.Request) {
	if !demoPageLoad(w, r) {
		return
	}
	now, rd := s.now(), s.demoRD(r)
	if _, ok := s.readSession(r, now); ok {
		s.demoOnward(w, r, rd)
		return
	}
	if s.demoRefused(r, now) {
		s.demoStopped(w, rd)
		return
	}
	way, ok := demoWay(s.demoVisit(r))
	if !ok {
		s.demoNotice(w, http.StatusForbidden, msgDemoCookiesTitle, msgDemoCookies, msgDemoTryAgain, s.demoAgain(rd))
		return
	}
	// Tabs that arrive together carry the same cookie. The first is given
	// the session, and the others return to /login, which finds it. While
	// no more ways can be remembered, each goes on as if it were the first.
	if s.demo != nil && s.demo.ways.Try(way) == ratelimit.OverLimit {
		http.Redirect(w, r, s.loginURL(rd), http.StatusSeeOther)
		return
	}
	member, _ := demo.AccountByKey("member")
	s.demoBegin(w, r, member, rd)
}

// demoBegin starts a session of the account a in this browser, in place of
// any it holds, and goes to rd.
func (s *Server) demoBegin(w http.ResponseWriter, r *http.Request, a demo.Account, rd string) {
	now := s.now()
	if s.demo == nil {
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		return
	}
	// A switch takes the place of the browser's own session, so it does not
	// count as a new one. Of several requests that carry the same session,
	// only the one that ends it is a switch: the others start new sessions.
	client, network := demoCapKey(clientIP(r)), demoNetworkKey(clientIP(r))
	ended := 0
	if id, ok := s.readSession(r, now); ok {
		if !s.demo.switches.Allow(client) || !s.demo.switchNetworks.Allow(network) {
			s.demoBusy(w, rd)
			return
		}
		var err error
		if ended, err = s.endSessionsWhere(r.Context(), func(x *store.Session) bool { return x.ID == id.SID }); err != nil {
			slog.Error("demo: the current account could not be signed out", "err", logErr(err))
			s.render(w, http.StatusServiceUnavailable, "message", pageData{Title: msgSignOutFailedTitle, Message: msgSignOutFailed})
			return
		}
		s.sessions.ClearSession(w)
	}
	if ended == 0 && (!s.demo.clients.Allow(client) || !s.demo.networks.Allow(network)) {
		s.demoBusy(w, rd)
		return
	}
	s.demoMakeRoom(r.Context())
	// The shared accounts hold app roles and belong to no staff domain, so
	// each is a member to the gateway, the administrator of the apps
	// included.
	as := session.Identity{Email: a.Address, Kind: session.KindMember}
	as.Groups = s.computeGroups(r.Context(), a.Address, s.tierRole(&as, authz.RoleMember))
	if err := s.startSession(w, r, as, s.cfg.SessionTTL, now); err != nil {
		if !errors.Is(err, errGrantGone) {
			slog.Error("demo: start a session", "err", logErr(err))
		}
		s.somethingWrong(w)
		return
	}
	s.setHostCookie(w, s.hostCookie(demoVisitCookie), strconv.FormatInt(now.Unix(), 10), int(demoVisitTTL.Seconds()), http.SameSiteLaxMode)
	http.Redirect(w, r, s.loginRedirect(rd), http.StatusSeeOther)
}

// demoMakeRoom forgets the sessions seen least recently, expired ones among
// them, once demoMaxSessions are held: a twentieth of them at a time, so
// that a crowd does not sort the list at every newcomer.
func (s *Server) demoMakeRoom(ctx context.Context) {
	type seen struct {
		id int64
		at time.Time
	}
	l := s.live
	l.mu.RLock()
	if len(l.byID) < demoMaxSessions {
		l.mu.RUnlock()
		return
	}
	all := make([]seen, 0, len(l.byID))
	for id, x := range l.byID {
		if x.Kind != session.KindSmoke {
			all = append(all, seen{id, x.LastSeen})
		}
	}
	l.mu.RUnlock()
	slices.SortFunc(all, func(a, b seen) int {
		if c := a.at.Compare(b.at); c != 0 {
			return c
		}
		return int(a.id - b.id)
	})
	var ids []int64
	for _, x := range all[:min(len(all), demoMaxSessions/20)] {
		ids = append(ids, x.id)
	}
	s.demoForget(ctx, ids)
}

// demoForget deletes sessions without recording them as ended: their
// visitors did not sign out, and are given new ones.
func (s *Server) demoForget(ctx context.Context, ids []int64) {
	l := s.live
	l.write.Lock()
	defer l.write.Unlock()
	if err := s.store.DeleteSessions(ctx, ids); err != nil {
		slog.Error("demo: forget sessions", "err", logErr(err))
		return
	}
	l.drop(ids)
}

// demoAddresses is how many app addresses' cookies name the session.
func (s *Server) demoAddresses(sid int64) int {
	l := s.live
	l.mu.RLock()
	defer l.mu.RUnlock()
	return len(l.addrsOf[sid])
}

// handleDemoSignedOut is where a sign-out ends. The visitor stays signed
// out until they press its button or open an app again.
func (s *Server) handleDemoSignedOut(w http.ResponseWriter, r *http.Request) {
	s.demoNotice(w, http.StatusOK, msgDemoSignedOutTitle, msgDemoSignedOut, msgDemoGoBackIn, s.loginURL(s.demoRD(r)))
}

// switchQuery reads GET /demo/switch's query: exactly one "as", admin or
// member, and at most one "rd", and nothing else.
func (s *Server) switchQuery(r *http.Request) (demo.Account, string, bool) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return demo.Account{}, "", false
	}
	for k := range q {
		if k != "as" && k != "rd" {
			return demo.Account{}, "", false
		}
	}
	if len(q["as"]) != 1 {
		return demo.Account{}, "", false
	}
	rd, ok := oneValue(q, "rd")
	a, okAs := demo.AccountByKey(q["as"][0])
	return a, authz.SafeRedirect(rd, s.cfg.Domain, s.cfg.DefaultRedirect), ok && okAs
}

// demoOwnPress reports whether a browser says that a page of the same site
// opened the address in the visitor's window. The site is the whole
// registrable domain: with the demonstration on backbar.run, every address
// under it counts, also one that is not part of the demonstration.
// Sec-Fetch-Site covers every redirect on the way, and no page can write
// it, so a request that began at another site never passes; nor does one
// from a browser that says nothing.
func demoOwnPress(r *http.Request) bool {
	site := r.Header.Values("Sec-Fetch-Site")
	return len(site) == 1 && (site[0] == "same-site" || site[0] == "same-origin") &&
		r.Header.Get("Sec-Fetch-Mode") == "navigate" && r.Header.Get("Sec-Fetch-Dest") == "document"
}

// handleDemoSwitchPage is the link an app's header carries to switch
// account. A press on it acts at once (demoSwitchTo). Any other request for
// it shows the page with the button, and changes nothing.
func (s *Server) handleDemoSwitchPage(w http.ResponseWriter, r *http.Request) {
	if !demoPageLoad(w, r) {
		return
	}
	a, rd, ok := s.switchQuery(r)
	if !ok {
		s.demoBadChoice(w)
		return
	}
	id, signedIn := s.readSession(r, s.now())
	switch {
	case signedIn && id.Email == a.Address:
		s.demoOnward(w, r, rd)
	case demoOwnPress(r):
		s.demoSwitchTo(w, r, a, rd)
	default:
		s.renderDemoSwitch(w, r, id, a, rd)
	}
}

func (s *Server) demoBadChoice(w http.ResponseWriter) {
	s.demoNotice(w, http.StatusBadRequest, msgDemoChoiceTitle, msgDemoChoice, msgDemoGoBackIn, s.loginURL(""))
}

// renderDemoSwitch draws the page whose button switches to a. It changes
// nothing. id is the visitor's session, or nil.
func (s *Server) renderDemoSwitch(w http.ResponseWriter, r *http.Request, id *session.Identity, a demo.Account, rd string) {
	csrf, err := s.sessions.EnsureCSRF(w, r, csrfTTL, s.now())
	if err != nil {
		s.somethingWrong(w)
		return
	}
	body := msgDemoSwitchBody
	if a.Key == "admin" {
		body = msgDemoSwitchSend
	}
	v := &demoView{
		Title:  fmt.Sprintf(msgDemoSwitchTitle, a.Name),
		Body:   fmt.Sprintf(body, a.Address),
		Button: fmt.Sprintf(msgDemoSwitchGo, a.Address),
		Note:   msgDemoShared,
		As:     a.Key,
	}
	if id != nil {
		v.Stay = fmt.Sprintf(msgDemoSwitchStay, id.Email)
	}
	s.render(w, http.StatusOK, "demo_switch", pageData{Redirect: rd, CSRF: csrf, LinkHref: s.loginURL(rd), Demo: v})
}

// handleDemoSwitch is that page's button: a same-origin POST with the form
// token.
func (s *Server) handleDemoSwitch(w http.ResponseWriter, r *http.Request) {
	if !s.requireSameOrigin(w, r) {
		return
	}
	// The form token as well: requireSameOrigin lets through a request
	// that carries neither Origin nor Sec-Fetch-Site.
	now := s.now()
	if !s.sessions.VerifyCSRF(r, r.PostFormValue("csrf"), now) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	rd, okRD := oneValue(r.PostForm, "rd")
	as, okAs := oneValue(r.PostForm, "as")
	a, ok := demo.AccountByKey(as)
	if !ok || !okAs || !okRD {
		s.demoBadChoice(w)
		return
	}
	rd = authz.SafeRedirect(rd, s.cfg.Domain, s.cfg.DefaultRedirect)
	if id, signedIn := s.readSession(r, now); signedIn && id.Email == a.Address {
		s.demoOnward(w, r, rd)
		return
	}
	s.demoSwitchTo(w, r, a, rd)
}

func (s *Server) demoSwitchURL(as, rd string) string {
	return s.cfg.PublicURL + "/demo/switch?as=" + as + "&rd=" + url.QueryEscape(rd)
}

// demoSwitchTo acts on a visitor's own press: the member's session starts at
// once, and the administrator's needs a code.
func (s *Server) demoSwitchTo(w http.ResponseWriter, r *http.Request, a demo.Account, rd string) {
	if a.Key == "admin" {
		s.demoSend(w, r, rd)
		return
	}
	s.demoBegin(w, r, a, rd)
}

// demoMayCode counts one request for a code, or one code sent in, for the
// visitor's address and its wider network.
func (s *Server) demoMayCode(r *http.Request) bool {
	ip := clientIP(r)
	return s.demo.codes.Allow(demoCapKey(ip)) && s.demo.codeNetworks.Allow(demoNetworkKey(ip))
}

// demoMailWait is how long demoSend waits for the message, which sendCode
// delivers on a goroutine of its own.
const demoMailWait = 1500 * time.Millisecond

// demoSend sends a code for a new sign-in as the administrator, in place of
// any this browser had under way, and goes to the page that takes it. The
// browser's session stays as it is.
func (s *Server) demoSend(w http.ResponseWriter, r *http.Request, rd string) {
	now := s.now()
	if s.demo == nil {
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		return
	}
	if !s.demoMayCode(r) {
		s.demoBusy(w, rd)
		return
	}
	if st, ok := s.sessions.ReadState(r, now); ok {
		s.demo.mail.Close(st.Email)
	}
	if err := s.store.DeleteExpiredCodes(r.Context(), now); err != nil {
		slog.Error("prune expired codes", "err", logErr(err))
	}
	ip := clientIP(r)
	address := s.demo.mail.Open(demoCapKey(ip), demoNetworkKey(ip), s.cfg.OTPTTL, now)
	err := s.sendCode(r, address, now)
	if err == nil {
		err = s.sessions.SetState(w, session.State{Email: address}, s.cfg.OTPTTL, now)
	}
	if err != nil {
		slog.Error("demo: send a code", "err", logErr(err))
		s.demo.mail.Close(address)
		s.somethingWrong(w)
		return
	}
	s.demo.mail.Wait(r.Context(), address, demoMailWait)
	http.Redirect(w, r, s.cfg.PublicURL+"/demo/code?rd="+url.QueryEscape(rd), http.StatusSeeOther)
}

// demoGone is the answer when this browser has no sign-in under way that a
// code could finish: the code was used or replaced, or has expired, or the
// demonstration has been reset since.
func (s *Server) demoGone(w http.ResponseWriter, rd string) {
	s.demoNotice(w, http.StatusGone, msgDemoGoneTitle, msgDemoGone, msgDemoNewCode, s.demoSwitchURL("admin", rd))
}

// demoCodeFor is the sign-in under way that the browser's signed state
// names. When there is none it answers the request: an administrator goes on
// to rd, and anyone else is offered a new code.
func (s *Server) demoCodeFor(w http.ResponseWriter, r *http.Request, rd string) (*session.State, bool) {
	now := s.now()
	if id, ok := s.readSession(r, now); ok {
		if a, _ := demo.AccountByAddress(id.Email); a.Key == "admin" {
			s.demoOnward(w, r, rd)
			return nil, false
		}
	}
	if st, ok := s.sessions.ReadState(r, now); ok && s.demo != nil {
		if _, open := s.demo.mail.Read(st.Email, now); open {
			return st, true
		}
	}
	s.demoGone(w, rd)
	return nil, false
}

// handleDemoCode is the page that takes the administrator's code, with the
// email beside it. It changes nothing, so it can be loaded again. "Use this
// code" loads it with use=1, which fills the code in.
func (s *Server) handleDemoCode(w http.ResponseWriter, r *http.Request) {
	rd := s.demoRD(r)
	if st, ok := s.demoCodeFor(w, r, rd); ok {
		s.render(w, http.StatusOK, "code", pageData{Email: st.Email, Redirect: rd, Demo: &demoView{Fill: r.URL.Query().Get("use") == "1"}})
	}
}

// demoFillCode fills in the code page, which /verify-code draws too when a
// code is wrong. Its address in the mailbox comes from the browser's signed
// state, and the page names the administrator's instead.
func (s *Server) demoFillCode(data *pageData) {
	admin, _ := demo.AccountByKey("admin")
	member, _ := demo.AccountByKey("member")
	v, ok := data.Demo.(*demoView)
	if !ok {
		v = &demoView{}
		data.Demo = v
	}
	v.Title, v.Body, v.Note = msgDemoCodeTitle, fmt.Sprintf(msgDemoCodeBody, admin.Address), msgDemoShared
	v.Stay, v.Again = fmt.Sprintf(msgDemoCodeStay, member.Address), s.demoSwitchURL("admin", data.Redirect)
	v.Mail = &demoMail{}
	if msg, _ := s.demo.mail.Read(data.Email, s.now()); msg != nil {
		v.Mail.Code = msg.OTPCode
		for _, p := range strings.Split(strings.TrimSpace(msg.Text), "\n\n") {
			switch {
			case v.Mail.Title == "":
				v.Mail.Title = p
			case p != msg.OTPCode:
				v.Mail.Paragraphs = append(v.Mail.Paragraphs, p)
			}
		}
	}
	data.Email, data.LinkHref = admin.Address, s.loginURL(data.Redirect)
}

// demoVerifyCode stands before /verify-code. A code is checked only for a
// sign-in under way in this browser, from the gateway's own page, and within
// the limits.
func (s *Server) demoVerifyCode(next http.Handler, w http.ResponseWriter, r *http.Request) {
	if s.demo == nil || r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	if !s.requireSignInOrigin(w, r, s.onwardFromSignIn(r)) {
		return
	}
	rd := s.demoPostedRD(r)
	if _, ok := s.demoCodeFor(w, r, rd); !ok {
		return
	}
	if !s.demoMayCode(r) {
		s.demoBusy(w, rd)
		return
	}
	next.ServeHTTP(w, r)
}

// demoPostedRD is demoRD for a form.
func (s *Server) demoPostedRD(r *http.Request) string {
	return authz.SafeRedirect(r.PostFormValue("rd"), s.cfg.Domain, s.cfg.DefaultRedirect)
}

// demoCapPrefix is the IPv6 network counted as one visitor: a /56, an
// ordinary allocation to one site, so that one site's many /64s cannot fill
// the demonstration.
const demoCapPrefix = 56

// demoNetworkPrefix and demoNetworkPrefix4 are the wider networks counted
// as one: an IPv6 /48, which a free tunnel broker hands to anyone and which
// holds 256 /56s, and an IPv4 /24.
const (
	demoNetworkPrefix  = 48
	demoNetworkPrefix4 = 24
)

// demoNetworkKey is the wider network a client address is counted in. A
// value that is not an address is returned as it is.
func demoNetworkKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return netip.PrefixFrom(addr, demoNetworkPrefix4).Masked().String()
	}
	return netip.PrefixFrom(addr.WithZone(""), demoNetworkPrefix).Masked().String()
}

// demoCapKey is the visitor a client address is counted as: an IPv4 address
// as it is, or an IPv6 /56. A value that is not an address is returned as it
// is.
func demoCapKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String()
	}
	return netip.PrefixFrom(addr.WithZone(""), demoCapPrefix).Masked().String()
}
