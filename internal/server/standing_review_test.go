package server

// Independent review of standing (design-docs/proposals/standing.md, with
// design-docs/proposals/standing-review.md). Each test drives the real
// handlers and asserts a rule from the design, not from an implementation,
// which does not exist yet. This file covers the sysadmin's side: the two
// posts, what they end and keep, and who is told. standing_review2_test.go
// covers the sign-in paths.
//
// The builder provides, in this package:
//
//	POST /admin/people/suspend   form fields email, csrf
//	POST /admin/people/restore   form fields email, csrf
//	    Both are routed in admin.go, behind requireAdmin and checkCSRF,
//	    audited with auditAdmin (target: the address) and followed by
//	    emailOtherAdmins. A refused request changes nothing.
//	const msgStandingGood      = "In good standing"
//	const msgStandingSuspended = "Access suspended"
//	    Shown on the person's page (/admin/people?email=), and the second
//	    also on the page a proven but suspended person sees at sign-in.
//
// and, through store.Store, SuspendAccess, RestoreAccess, Suspended and
// ListSuspended (internal/store/standing_review_test.go).
//
// Every address the posts take is normalised as the sign-in page normalises
// it, and with any +tag removed (review finding 2).

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/internal/config"
	"github.com/backbar-dev/interlock/internal/email"
	"github.com/backbar-dev/interlock/internal/passkey/passkeytest"
	"github.com/backbar-dev/interlock/internal/session"
	"github.com/backbar-dev/interlock/internal/store"
)

const (
	stAmy  = "amy@example.com"
	stBob  = "bob@example.com"
	stBoss = "boss@example.com"
)

// stServer is the standard test server with passkeys on, two sysadmins
// (admin@ and boss@example.com), staff at example.com, and an app, clinic,
// whose admin role amy holds by an assignment of her own. It returns a
// client signed in as admin@example.com.
func stServer(t *testing.T) (*Server, *captureSender, *client) {
	t.Helper()
	standardOnly(t)
	srv, sender := pkServer(t, func(c *config.Config) {
		c.AdminEmails = []string{"admin@example.com", stBoss}
	})
	testGuardApp(t, srv, "clinic")
	mustAssign(t, srv, store.RoleAssignment{App: "clinic", Role: "admin", Kind: store.AssignPerson, Ref: stAmy, How: store.AssignedByAdmin})
	admin := newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)
	return srv, sender, admin
}

// stPost posts one of the two forms as the sysadmin's own page does.
func stPost(t *testing.T, admin *client, action, addr string) *httptest.ResponseRecorder {
	t.Helper()
	csrf := adminCSRF(t, admin, "/admin/groups/new")
	return admin.postForm("/admin/people/"+action, url.Values{"csrf": {csrf}, "email": {addr}})
}

func stSuspend(t *testing.T, admin *client, addr string) {
	t.Helper()
	if rec := stPost(t, admin, "suspend", addr); rec.Code >= http.StatusBadRequest {
		t.Fatalf("suspend %s = %d: %s", addr, rec.Code, rec.Body.String())
	}
}

func stRestore(t *testing.T, admin *client, addr string) {
	t.Helper()
	if rec := stPost(t, admin, "restore", addr); rec.Code >= http.StatusBadRequest {
		t.Fatalf("restore %s = %d: %s", addr, rec.Code, rec.Body.String())
	}
}

func stIsSuspended(t *testing.T, srv *Server, addr string) bool {
	t.Helper()
	on, err := srv.store.Suspended(context.Background(), addr)
	if err != nil {
		t.Fatal(err)
	}
	return on
}

// stClinic is the guard for clinic's admin role, which amy holds.
func stClinic(c *client) *httptest.ResponseRecorder {
	return c.get("/verify", roleGuard("clinic", "admin"))
}

// stEventsAbout returns the audit events whose target or detail is addr.
func stEventsAbout(t *testing.T, srv *Server, addr string) []store.AdminEvent {
	t.Helper()
	events, err := srv.store.ListAdminEvents(context.Background(), 200, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []store.AdminEvent
	for _, e := range events {
		if e.Target == addr || e.Detail == addr {
			out = append(out, e)
		}
	}
	return out
}

// stCopyCookies is a copy of a client's cookies, kept to be sent again later.
func stCopyCookies(c *client) map[string]*http.Cookie {
	out := map[string]*http.Cookie{}
	for k, v := range c.cookies {
		cp := *v
		out[k] = &cp
	}
	return out
}

// The rule, 1, and "What holds" 2: suspending ends every sign-in of the
// address at once, by email code and by passkey, on every browser, and
// nobody else's. A copy of an old cookie sent again is refused, a later
// request on a moved clock (renewal) does not bring it back, and neither
// does a restart on the same database.
func TestStandingSuspendEndsEverySession(t *testing.T) {
	srv, sender, admin := stServer(t)
	start := time.Now()
	srv.now = func() time.Time { return start }

	byCode := newClient(t, srv.Handler())
	offer := phoneSignIn(t, byCode, sender, stAmy)
	a := passkeytest.New()
	if rec := register(t, byCode, a, offer.Body.String(), nil); rec.Code != http.StatusOK {
		t.Fatalf("register: %d", rec.Code)
	}
	byPasskey := newClient(t, srv.Handler())
	if rec := signInWith(t, byPasskey, a); rec.Code != http.StatusFound {
		t.Fatalf("passkey sign-in: %d", rec.Code)
	}
	bob := newClient(t, srv.Handler())
	loginAs(t, bob, sender, stBob, nil)
	for name, c := range map[string]*client{"code": byCode, "passkey": byPasskey} {
		if rec := stClinic(c); rec.Code != http.StatusOK {
			t.Fatalf("control: amy's %s session at clinic = %d", name, rec.Code)
		}
	}
	kept := stCopyCookies(byCode)

	stSuspend(t, admin, stAmy)
	if !stIsSuspended(t, srv, stAmy) {
		t.Fatal("the suspension was not stored")
	}
	for name, c := range map[string]*client{"code": byCode, "passkey": byPasskey} {
		if rec := stClinic(c); rec.Code == http.StatusOK {
			t.Errorf("amy's %s session is still admitted after the suspension", name)
		}
		if rec := verifyAny(t, srv, c); rec.Code == http.StatusOK {
			t.Errorf("amy's %s session is still admitted at an app open to everyone", name)
		}
	}
	if got := srv.liveSessionsNow(stAmy, srv.now()); len(got) != 0 {
		t.Errorf("%d sessions of amy are still held", len(got))
	}
	resent := &client{t: t, h: srv.Handler(), cookies: kept}
	if rec := stClinic(resent); rec.Code == http.StatusOK {
		t.Error("a copy of amy's old cookie is admitted")
	}
	if rec := verifyAny(t, srv, bob); rec.Code != http.StatusOK {
		t.Errorf("bob's session ended too: %d", rec.Code)
	}
	if rec := verifyAny(t, srv, admin); rec.Code != http.StatusOK {
		t.Errorf("the sysadmin's own session ended: %d", rec.Code)
	}

	// A renewal later on does not revive it.
	srv.now = func() time.Time { return start.Add(31 * time.Minute) }
	resent = &client{t: t, h: srv.Handler(), cookies: stCopyCookies(&client{cookies: kept})}
	if rec := stClinic(resent); rec.Code == http.StatusOK {
		t.Error("amy's old cookie is admitted after the renewal interval")
	}

	// A restart on the same database loads no session of amy's.
	restarted, err := New(srv.cfg, srv.store, srv.sender)
	if err != nil {
		t.Fatal(err)
	}
	restarted.now = srv.now
	rc := &client{t: t, h: restarted.Handler(), cookies: stCopyCookies(&client{cookies: kept})}
	if rec := rc.get("/verify", roleGuard("clinic", "admin")); rec.Code == http.StatusOK {
		t.Error("after a restart amy's old session is admitted")
	}
}

// "What holds" 4 and review finding 10: a session of a suspended address
// that was not ended (as after a database restore) is not admitted, and is
// ended rather than left to renew.
func TestStandingAdmissionRefusesASessionThatSurvived(t *testing.T) {
	srv, sender, _ := stServer(t)
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, stAmy, nil)
	if rec := stClinic(amy); rec.Code != http.StatusOK {
		t.Fatalf("control: %d", rec.Code)
	}
	// The row is written straight to the store, so the session is not ended
	// by the post: this is the state a restored database could leave.
	if err := srv.store.SuspendAccess(context.Background(), stAmy, "admin@example.com", srv.now()); err != nil {
		t.Fatal(err)
	}
	srv.forgetRoles()
	// Stop at the refusal. Following its redirect would give the
	// sign-in host a second chance to end the suspended session.
	amy.noHandoff = true
	if got := srv.liveSessionsNow(stAmy, srv.now()); len(got) != 1 {
		t.Fatalf("before the guard: %d live sessions, want one", len(got))
	}
	if rec := stClinic(amy); rec.Code != http.StatusFound || !isSignIn(rec.Header().Get("Location")) {
		t.Fatalf("guard: %d, want a redirect to sign in", rec.Code)
	}
	if got := srv.liveSessionsNow(stAmy, srv.now()); len(got) != 0 {
		t.Errorf("the refused session was left in place (%d held)", len(got))
	}
}

// The rule and the design's restore: restoring returns exactly what amy
// held (her role, her list, her passkey), and she signs in again by either
// way; a role whose end passed during the suspension does not come back.
func TestStandingRestoreReturnsWhatWasHeld(t *testing.T) {
	srv, sender, admin := stServer(t)
	start := time.Now()
	srv.now = func() time.Time { return start }
	ctx := context.Background()
	// A second role, which ends while amy is suspended.
	testGuardApp(t, srv, "rota")
	mustAssign(t, srv, store.RoleAssignment{App: "rota", Role: "user", Kind: store.AssignPerson, Ref: stAmy, How: store.AssignedByAdmin, Until: start.Add(48 * time.Hour)})
	if err := srv.store.CreateGroupOfKind(ctx, "ward", "Ward", store.GroupKindList); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.store.AddGroupMembers(ctx, "ward", []string{stAmy}); err != nil {
		t.Fatal(err)
	}
	c := newClient(t, srv.Handler())
	offer := phoneSignIn(t, c, sender, stAmy)
	a := passkeytest.New()
	if rec := register(t, c, a, offer.Body.String(), nil); rec.Code != http.StatusOK {
		t.Fatalf("register: %d", rec.Code)
	}
	clinicBefore, _ := srv.store.ListRoleAssignments(ctx, "clinic")
	groupsBefore, _ := srv.store.GroupMembershipsOf(ctx, stAmy)
	pksBefore, _ := srv.store.ListPasskeys(ctx, stAmy)

	stSuspend(t, admin, stAmy)
	srv.now = func() time.Time { return start.Add(72 * time.Hour) }
	if !stIsSuspended(t, srv, stAmy) {
		t.Fatal("the suspension does not last; it has no end date")
	}
	admin = newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)
	stRestore(t, admin, stAmy)
	if stIsSuspended(t, srv, stAmy) {
		t.Fatal("the restore was not stored")
	}

	clinicAfter, _ := srv.store.ListRoleAssignments(ctx, "clinic")
	groupsAfter, _ := srv.store.GroupMembershipsOf(ctx, stAmy)
	pksAfter, _ := srv.store.ListPasskeys(ctx, stAmy)
	if len(clinicAfter) != len(clinicBefore) || !slices.Equal(groupsAfter, groupsBefore) || len(pksAfter) != len(pksBefore) {
		t.Errorf("not what was held: roles %d→%d, lists %v→%v, passkeys %d→%d",
			len(clinicBefore), len(clinicAfter), groupsBefore, groupsAfter, len(pksBefore), len(pksAfter))
	}

	byCode := newClient(t, srv.Handler())
	loginAs(t, byCode, sender, stAmy, nil)
	if rec := stClinic(byCode); rec.Code != http.StatusOK {
		t.Errorf("after the restore amy's own role does not admit her: %d", rec.Code)
	}
	if rec := byCode.get("/verify", roleGuard("rota", "")); rec.Code == http.StatusOK {
		t.Error("a role that ended during the suspension came back")
	}
	byPasskey := newClient(t, srv.Handler())
	if rec := signInWith(t, byPasskey, a); rec.Code != http.StatusFound {
		t.Errorf("after the restore amy's passkey does not sign her in: %d", rec.Code)
	}
}

// "What holds" 6 and review findings 2 and 8: a sysadmin cannot be
// suspended, the sysadmin's own address included, in any case, with spaces
// around it or with a +tag. Nothing is stored, nothing is audited, and the
// sysadmin signs in as before.
func TestStandingSysadminCannotBeSuspended(t *testing.T) {
	srv, sender, admin := stServer(t)
	for _, addr := range []string{"admin@example.com", stBoss, " Boss@Example.COM ", "boss+away@example.com"} {
		stPost(t, admin, "suspend", addr)
	}
	for _, addr := range []string{"admin@example.com", stBoss, "boss+away@example.com"} {
		if stIsSuspended(t, srv, addr) {
			t.Errorf("%s was suspended", addr)
		}
		if ev := stEventsAbout(t, srv, addr); len(ev) != 0 {
			t.Errorf("a refused suspension of %s was audited: %+v", addr, ev)
		}
	}
	if list, _ := srv.store.ListSuspended(context.Background()); len(list) != 0 {
		t.Errorf("rows were stored: %+v", list)
	}
	boss := newClient(t, srv.Handler())
	loginAs(t, boss, sender, stBoss, nil)
	if rec := boss.get("/admin/people", nil); rec.Code != http.StatusOK {
		t.Errorf("boss cannot reach the admin pages: %d", rec.Code)
	}
}

// Review finding 8: an address suspended before it was added to
// ADMIN_EMAILS is a sysadmin, and the settings win.
func TestStandingSettingsWinForASysadmin(t *testing.T) {
	srv, sender, _ := stServer(t)
	if err := srv.store.SuspendAccess(context.Background(), stBoss, "admin@example.com", srv.now()); err != nil {
		t.Fatal(err)
	}
	srv.forgetRoles()
	boss := newClient(t, srv.Handler())
	loginAs(t, boss, sender, stBoss, nil)
	if rec := boss.get("/admin/people", nil); rec.Code != http.StatusOK {
		t.Errorf("a sysadmin with a stale suspension row cannot reach the admin pages: %d", rec.Code)
	}
}

// "What holds" 7: any address can be suspended, including one Interlock has
// never seen, so a guest who has not yet signed in is stopped.
func TestStandingUnknownAddressCanBeSuspended(t *testing.T) {
	standardOnly(t)
	srv, sender := guestServer(t)
	admin := newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)
	const stranger = "never.seen@elsewhere.org"
	stSuspend(t, admin, stranger)
	if !stIsSuspended(t, srv, stranger) {
		t.Fatal("an address never seen was not suspended")
	}
	g := newClient(t, srv.Handler())
	sender.reset()
	g.postForm("/request", url.Values{"email": {stranger}, "rd": {openHostRD}})
	code := sender.code()
	if code == "" {
		t.Fatal("no code was sent; rule 8 says the address is answered as any other")
	}
	rec := g.postForm("/verify-code", url.Values{"code": {code}, "rd": {openHostRD}})
	if g.cookies[session.SessionCookie] != nil {
		t.Error("the suspended guest was signed in")
	}
	if !strings.Contains(html.UnescapeString(rec.Body.String()), msgStandingSuspended) {
		t.Errorf("after proof the guest is not shown that access is suspended: %d", rec.Code)
	}
}

// Review finding 2: the posted address is normalised, and a +tag is part of
// the same mailbox. An address the sign-in page would refuse is refused.
func TestStandingNormalisesTheAddress(t *testing.T) {
	srv, _, admin := stServer(t)
	stSuspend(t, admin, "  Amy@Example.COM ")
	if !stIsSuspended(t, srv, stAmy) {
		t.Error("the address in capitals with spaces did not suspend amy@example.com")
	}
	stRestore(t, admin, "AMY@example.com")
	if stIsSuspended(t, srv, stAmy) {
		t.Error("restoring in capitals left amy suspended")
	}
	stSuspend(t, admin, "amy+old@example.com")
	if !stIsSuspended(t, srv, stAmy) {
		t.Error("suspending a +tagged form did not suspend the mailbox")
	}
	stRestore(t, admin, stAmy)
	for _, bad := range []string{"amy", "amy@", "amy@localhost", "amy@[10.0.0.1]", "am\u200by@example.com", ""} {
		stPost(t, admin, "suspend", bad)
	}
	if list, _ := srv.store.ListSuspended(context.Background()); len(list) != 0 {
		t.Errorf("an address the sign-in page refuses was stored: %+v", list)
	}
}

// "What holds" 10 and the design's question on email: suspending and
// restoring are each audited with the sysadmin and the address, and the
// other sysadmin is emailed about each; the person is sent nothing.
func TestStandingIsAuditedAndOtherSysadminsAreEmailed(t *testing.T) {
	srv, sender, admin := stServer(t)
	stSuspend(t, admin, stAmy)
	waitForMail(t, srv)
	ev := stEventsAbout(t, srv, stAmy)
	if len(ev) != 1 || ev[0].Actor != "admin@example.com" || ev[0].Action == "" {
		t.Fatalf("suspension audit = %+v, want one event by admin@example.com", ev)
	}
	suspendAction := ev[0].Action
	stRestore(t, admin, stAmy)
	waitForMail(t, srv)
	ev = stEventsAbout(t, srv, stAmy)
	if len(ev) != 2 {
		t.Fatalf("after restoring, %d events about amy, want 2: %+v", len(ev), ev)
	}
	for _, e := range ev {
		if e.Actor != "admin@example.com" {
			t.Errorf("event by %q: %+v", e.Actor, e)
		}
	}
	if ev[0].Action == ev[1].Action || (ev[0].Action != suspendAction && ev[1].Action != suspendAction) {
		t.Errorf("suspending and restoring are not told apart in the audit: %+v", ev)
	}

	toBoss, toAmy := 0, 0
	sender.mu.Lock()
	notices := append([]email.Message(nil), sender.notices...)
	sender.mu.Unlock()
	for _, m := range notices {
		switch m.To {
		case stBoss:
			if strings.Contains(m.Text, stAmy) {
				toBoss++
			}
		case stAmy:
			toAmy++
		case "admin@example.com":
			t.Errorf("the sysadmin who acted was emailed about their own change: %q", m.Subject)
		}
	}
	if toBoss != 2 {
		t.Errorf("boss was emailed %d times naming amy, want 2 (suspend and restore)", toBoss)
	}
	if toAmy != 0 {
		t.Errorf("amy was emailed %d times; the design sends her nothing", toAmy)
	}
}

// "What holds" 10, the CSRF and same-origin rules of every admin post: both
// posts are routed in admin.go (so the census tests cover them), and each
// refuses without the form token, from another origin, and from a session
// that is not a sysadmin's, changing nothing.
func TestStandingPostsNeedTheTokenOriginAndASysadmin(t *testing.T) {
	srv, sender, admin := stServer(t)
	routes := postRoutes(t, "admin.go")
	for _, want := range []string{"/admin/people/suspend", "/admin/people/restore"} {
		if !slices.Contains(routes, want) {
			t.Errorf("%s is not routed in admin.go, so the census does not check it", want)
		}
	}
	ctx := context.Background()
	// bob is already suspended, so a refused restore can be seen.
	if err := srv.store.SuspendAccess(ctx, stBob, "admin@example.com", srv.now()); err != nil {
		t.Fatal(err)
	}
	check := func(what string) {
		t.Helper()
		if stIsSuspended(t, srv, stAmy) {
			t.Errorf("%s: amy was suspended", what)
		}
		if !stIsSuspended(t, srv, stBob) {
			t.Errorf("%s: bob was restored", what)
		}
	}

	for action, addr := range map[string]string{"suspend": stAmy, "restore": stBob} {
		rec := admin.postForm("/admin/people/"+action, url.Values{"email": {addr}})
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s without the token = %d, want 403", action, rec.Code)
		}
		check(action + " without the token")

		csrf := adminCSRF(t, admin, "/admin/groups/new")
		for _, hdr := range []map[string]string{
			{"Origin": "https://app.example.com", "Sec-Fetch-Site": "same-site"},
			{"Origin": "https://elsewhere.example.net", "Sec-Fetch-Site": "cross-site"},
			{"Origin": "null", "Sec-Fetch-Site": "cross-site"},
		} {
			req := httptest.NewRequest(http.MethodPost, "/admin/people/"+action, strings.NewReader(url.Values{"csrf": {csrf}, "email": {addr}}.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			for k, v := range hdr {
				req.Header.Set(k, v)
			}
			admin.do(req)
			check(action + " from " + hdr["Origin"])
		}
	}

	// A session that is not a sysadmin's, with its own form token.
	cal := newClient(t, srv.Handler())
	loginAs(t, cal, sender, "cal@example.com", nil)
	csrf := ""
	if m := pkrCSRF.FindStringSubmatch(cal.get("/passkeys", phone).Body.String()); m != nil {
		csrf = m[1]
	}
	cal.postForm("/admin/people/suspend", url.Values{"csrf": {csrf}, "email": {stAmy}})
	cal.postForm("/admin/people/restore", url.Values{"csrf": {csrf}, "email": {stBob}})
	check("a session that is not a sysadmin's")
}

// The pages: the person's page shows the standing beside "Credentialed as",
// for an address in good standing and for one suspended.
func TestStandingShownOnThePersonsPage(t *testing.T) {
	_, _, admin := stServer(t)
	page := html.UnescapeString(admin.get("/admin/people?email="+url.QueryEscape(stAmy), nil).Body.String())
	if !strings.Contains(page, msgPersonSignsInAs) || !strings.Contains(page, msgStandingGood) || strings.Contains(page, msgStandingSuspended) {
		t.Errorf("amy's page in good standing does not say %q", msgStandingGood)
	}
	stSuspend(t, admin, stAmy)
	page = html.UnescapeString(admin.get("/admin/people?email="+url.QueryEscape(stAmy), nil).Body.String())
	if !strings.Contains(page, msgStandingSuspended) || strings.Contains(page, msgStandingGood) {
		t.Errorf("amy's page when suspended does not say %q", msgStandingSuspended)
	}
}
