//go:build demo

// The demonstration build's way in. A visitor with no session who opens an
// app goes through the ordinary hand-off (handoff.go) to /login, which in
// this build is only a redirect: it leaves a short-lived cookie and goes to
// /demo/enter, which starts a session of the shared member account and sends
// the visitor back to the page they asked for. Nothing is pressed, typed or
// emailed. A browser that keeps no cookies is told so at /demo/enter, and no
// session is made for it.
//
// /demo/switch moves this browser between the member and the administrator,
// the two shared accounts and the only addresses that can ever hold a
// session here (demoSignInAllowed). A press on an app's own link switches at
// once; any other request for it, such as another site's, only shows a page
// whose button switches.
//
// Anyone can start a session with a few requests, so the sessions are few,
// short and counted: see the limits below. Visitors share the two accounts,
// so /sessions and "Sign out on every device", which would show or end other
// visitors' sessions, are closed. No page may be framed.

package server

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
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
	// (demoNetworkKey) may start in demoEntriesWindow. A visitor starts
	// one, and one more at each switch, so a hospital behind one address
	// has room for a full lecture theatre.
	demoEntriesPerClient  = 300
	demoEntriesPerNetwork = 900
	demoEntriesWindow     = time.Hour
	// demoRounds is how often one session is sent on to one app in
	// demoRoundsWindow. Browsers give up after about twenty redirects, and
	// a fourth round would reach that before our own page could answer.
	demoRounds       = 3
	demoRoundsWindow = time.Minute
)

// demoSignIn is the demonstration's state: its limiters.
type demoSignIn struct {
	clients, networks, rounds *ratelimit.Limiter
}

// StartDemo starts the demonstration over the raw store st. Each shared
// account is given exactly the roles DEMO_PERSONA_ROLES_FILE names, each an
// app role APP_ROLES_FILE declares and never a card role.
func (s *Server) StartDemo(st *store.SQLite) error {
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
	s.demo = &demoSignIn{
		clients:  ratelimit.New(demoEntriesPerClient, demoEntriesWindow, ratelimit.WithName("demo-client")),
		networks: ratelimit.New(demoEntriesPerNetwork, demoEntriesWindow, ratelimit.WithName("demo-network")),
		rounds:   ratelimit.New(demoRounds, demoRoundsWindow, ratelimit.WithName("demo-rounds")),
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

// demoAccountFor refuses every emailed code. The routes that take one are
// closed (demoClosed), so nothing reaches it.
func (s *Server) demoAccountFor(w http.ResponseWriter, _ *session.State) bool {
	http.Error(w, "Not found", http.StatusNotFound)
	return false
}

// demoRedact leaves every value as it is: the two shared accounts are no
// one's own address.
func demoRedact(v string) string { return v }

// demoView is a demonstration page's text.
type demoView struct {
	Title, Body, Button, Note, Stay string
	As                              string // the account a switch is to
}

// loadDemoTemplates adds the demonstration pages, each on a clone of base.
func loadDemoTemplates(out pages, base *template.Template) error {
	for _, name := range []string{"demo_page", "demo_switch", "demo_session_options"} {
		t, err := base.Clone()
		if err != nil {
			return err
		}
		if _, err := t.ParseFS(demoTemplatesFS, "templates_demo/"+name+".html"); err != nil {
			return err
		}
		out[name] = t
	}
	_, err := out["message"].ParseFS(demoTemplatesFS, "templates_demo/demo_message.html")
	return err
}

// demoPage draws the demonstration's sign-out and welcome pages in place of
// the standard ones.
func (s *Server) demoPage(page string, data *pageData) string {
	switch page {
	case "session_options":
		data.Demo = &demoView{Title: msgDemoSignOutTitle, Body: fmt.Sprintf(msgDemoSignOutBody, data.Identity)}
		return "demo_session_options"
	case "denied":
		// The standard page offers a sign-in with another account, which
		// here is the switch.
		if a, ok := demo.AccountByAddress(data.Identity); ok && a.Key == "member" {
			data.LinkHref = s.cfg.PublicURL + "/demo/switch?as=admin&rd=" + url.QueryEscape(data.Redirect)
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
// address or a code or enrols a credential, and Your sessions, which would
// show or end the sessions of other visitors sharing an account. Each
// answers as an unknown path does.
var demoClosedExact = map[string]bool{
	"/request": true, "/verify-code": true, "/resend-code": true, "/code.js": true, "/pow-worker.js": true,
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
		default:
			next.ServeHTTP(w, r)
		}
	})
}

// demoBackbar stands before the sign-in host's hand-off and sign-out. A
// session sent to one app round after round, or holding too many app
// cookies, stops here. A sign-out ends on a page of its own, since /login
// would sign the visitor in again at once.
func (s *Server) demoBackbar(next http.Handler, w http.ResponseWriter, r *http.Request) {
	host, _, ok := requestHost(r)
	if !ok || host != s.authHost() {
		next.ServeHTTP(w, r)
		return
	}
	switch r.URL.Path {
	case signOutPath:
		w = &demoSignOutWriter{ResponseWriter: w, login: s.loginURL(""), signedOut: s.cfg.PublicURL + "/demo/signed-out"}
	case handoffPath:
		if id, ok := s.readSession(r, s.now()); ok && r.Method == http.MethodGet {
			if origin, app, ok := s.handoffOrigin(r.URL.Query().Get("rd")); ok && !s.demoRound(id, app) {
				s.demoStopped(w, origin+"/")
				return
			}
			if s.demoAddresses(id.SID) >= demoMaxAddresses {
				s.demoForget(r.Context(), []int64{id.SID})
			}
		}
	}
	next.ServeHTTP(w, r)
}

// demoRound counts one more time the session is sent on to host, and
// reports whether it may be.
func (s *Server) demoRound(id *session.Identity, host string) bool {
	return s.demo == nil || s.demo.rounds.Allow(strconv.FormatInt(id.SID, 10)+" "+host)
}

// demoSignOutWriter sends the sign-out's redirect to /login to the
// signed-out page instead, with the same query.
type demoSignOutWriter struct {
	http.ResponseWriter
	login, signedOut string
}

func (d *demoSignOutWriter) WriteHeader(status int) {
	if rest, ok := strings.CutPrefix(d.Header().Get("Location"), d.login); ok {
		d.Header().Set("Location", d.signedOut+rest)
	}
	d.ResponseWriter.WriteHeader(status)
}

// demoVerify answers a form sent to an app after its session has gone, as
// at every reset. The form cannot be kept: the browser returns by GET. So
// the visitor returns to the page the form was on, not to the address it
// was sent to, which may answer only a POST; and htmx, which cannot follow
// a redirect to another host, is told to load its page again.
func (s *Server) demoVerify(next http.Handler, w http.ResponseWriter, r *http.Request) {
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
}

// demoNotice draws a page of the demonstration with one button, to href.
func (s *Server) demoNotice(w http.ResponseWriter, status int, title, body, button, href string) {
	s.render(w, status, "demo_page", pageData{LinkHref: href, Demo: &demoView{Title: title, Body: body, Button: button, Note: msgDemoShared}})
}

func (s *Server) somethingWrong(w http.ResponseWriter) {
	s.render(w, http.StatusInternalServerError, "message", pageData{Title: "Something went wrong"})
}

// demoStopped ends a visit that keeps coming back without a session. Its
// button is the next try, so the cookie of this one goes.
func (s *Server) demoStopped(w http.ResponseWriter, rd string) {
	s.setHostCookie(w, s.hostCookie(demoVisitCookie), "", -1, http.SameSiteLaxMode)
	s.demoNotice(w, http.StatusForbidden, msgDemoStoppedTitle, msgDemoStopped, msgDemoTryAgain, s.loginURL(rd))
}

// demoVisitCookie follows one way in: demoTrying from /login to
// /demo/enter, which shows that the browser keeps cookies, then the time
// the session was started, for demoVisitTTL. A browser back at /login with
// that time and no session was refused the session, and is not given
// another without a press.
const (
	demoVisitCookie = "demo-visit"
	demoTrying      = "trying"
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

// demoOnward sends a signed-in visitor to rd, unless their session has been
// sent there and refused again and again.
func (s *Server) demoOnward(w http.ResponseWriter, r *http.Request, id *session.Identity, rd string) {
	to := s.loginRedirect(rd)
	if !s.demoRound(id, "login "+hostOf(to)) {
		s.demoStopped(w, rd)
		return
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

// handleDemoLogin is /login. A browser is shown nothing: it goes on to /demo/enter
// with a cookie that shows there whether the browser keeps cookies.
func (s *Server) handleDemoLogin(w http.ResponseWriter, r *http.Request) {
	if !demoPageLoad(w, r) {
		return
	}
	now, rd := s.now(), s.demoRD(r)
	if id, ok := s.readSession(r, now); ok {
		s.demoOnward(w, r, id, rd)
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
	s.setHostCookie(w, s.hostCookie(demoVisitCookie), demoTrying, int(demoTryingTTL.Seconds()), http.SameSiteLaxMode)
	http.Redirect(w, r, s.cfg.PublicURL+"/demo/enter?rd="+url.QueryEscape(rd), http.StatusFound)
}

// handleDemoEnter starts the member's session.
func (s *Server) handleDemoEnter(w http.ResponseWriter, r *http.Request) {
	if !demoPageLoad(w, r) {
		return
	}
	now, rd := s.now(), s.demoRD(r)
	if id, ok := s.readSession(r, now); ok {
		s.demoOnward(w, r, id, rd)
		return
	}
	if s.demoRefused(r, now) {
		s.demoStopped(w, rd)
		return
	}
	if s.demoVisit(r) != demoTrying {
		s.demoNotice(w, http.StatusForbidden, msgDemoCookiesTitle, msgDemoCookies, msgDemoTryAgain, s.loginURL(rd))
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
	ip := clientIP(r)
	if !s.demo.clients.Allow(demoCapKey(ip)) || !s.demo.networks.Allow(demoNetworkKey(ip)) {
		s.demoNotice(w, http.StatusTooManyRequests, msgDemoBusyTitle, msgDemoBusy, msgDemoTryAgain, s.loginURL(rd))
		return
	}
	if id, ok := s.readSession(r, now); ok {
		if err := s.endOwnSession(r, id); err != nil {
			slog.Error("demo: the current account could not be signed out", "err", logErr(err))
			s.render(w, http.StatusServiceUnavailable, "message", pageData{Title: msgSignOutFailedTitle, Message: msgSignOutFailed})
			return
		}
		s.sessions.ClearSession(w)
	}
	s.demoMakeRoom(r.Context())
	// The shared accounts hold app roles and belong to no staff domain, so
	// each is a member to the gateway, the administrator of the apps
	// included.
	id := session.Identity{Email: a.Address, Kind: session.KindMember}
	id.Groups = s.computeGroups(r.Context(), a.Address, s.tierRole(&id, authz.RoleMember))
	if err := s.startSession(w, r, id, s.cfg.SessionTTL, now); err != nil {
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

// demoOwnPress reports whether a browser says that a page of this
// demonstration's own domain opened the address in the visitor's window.
// Sec-Fetch-Site covers every redirect on the way, and no page can write
// it, so a request that began at another site never passes; nor does one
// from a browser that says nothing.
func demoOwnPress(r *http.Request) bool {
	site := r.Header.Values("Sec-Fetch-Site")
	return len(site) == 1 && (site[0] == "same-site" || site[0] == "same-origin") &&
		r.Header.Get("Sec-Fetch-Mode") == "navigate" && r.Header.Get("Sec-Fetch-Dest") == "document"
}

// handleDemoSwitchPage is the link an app's header carries to switch
// account. A press on it switches at once. Any other request for it shows
// the page with the button, and changes nothing.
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
		s.demoOnward(w, r, id, rd)
	case demoOwnPress(r):
		s.demoBegin(w, r, a, rd)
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
	v := &demoView{
		Title:  fmt.Sprintf(msgDemoSwitchTitle, a.Name),
		Body:   fmt.Sprintf(msgDemoSwitchBody, a.Address),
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
		s.demoOnward(w, r, id, rd)
		return
	}
	s.demoBegin(w, r, a, rd)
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
