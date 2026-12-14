package server

// The builder's tests of standing, for what the independent reviewer left to
// the builder (design-docs/proposals/standing-review.md, "Tests written from
// the design"): an old-format cookie after a suspension, the mail that is held
// back, the start-up warning, and the person's page.

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/internal/email"
	"github.com/backbar-dev/interlock/internal/passkey/passkeytest"
	"github.com/backbar-dev/interlock/internal/session"
	"github.com/backbar-dev/interlock/internal/store"
)

// An old-format cookie of an address suspended before the cookie was
// converted is refused, in the address's every tagged form, and is not
// converted into a session. The sysadmin's post writes the cutoff under the
// address without its tag, so the tagged form is refused by it; a row written
// without the post is refused by the check at conversion.
func TestStandingOldCookieOfASuspendedAddressIsRefused(t *testing.T) {
	standardOnly(t)
	srv, sender := testServer(t)
	now := beforeLegacyCutoff(srv)
	guard := anyGuard(t, srv)
	old := func(addr string) *client {
		id := session.Identity{Email: addr, Groups: "user", Iat: now.Add(-time.Minute).Unix(), Auth: now.Add(-time.Hour).Unix()}
		return clientWith(t, srv, legacyCookie(t, srv, id, now.Add(time.Hour)))
	}
	const amy, tagged, cal = "amy@example.com", "amy+old@example.com", "cal@example.com"
	// Controls: each address's old cookie is converted before any suspension.
	if rec := old("bob@example.com").get("/verify", guard); rec.Code != http.StatusOK {
		t.Fatalf("control: an old cookie of an address in good standing = %d", rec.Code)
	}

	admin := newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)
	stSuspend(t, admin, amy)
	for _, addr := range []string{amy, tagged} {
		c := old(addr)
		if rec := c.get("/verify", guard); rec.Code == http.StatusOK {
			t.Errorf("an old cookie of %s was admitted after the suspension", addr)
		}
		if n := liveCount(srv, addr); n != 0 {
			t.Errorf("an old cookie of %s was converted into %d sessions", addr, n)
		}
	}

	// A row that was written without the post (a restored database) has no
	// cutoff, so the check at conversion refuses the cookie.
	if err := srv.store.SuspendAccess(context.Background(), cal, "admin@example.com", srv.now()); err != nil {
		t.Fatal(err)
	}
	srv.forgetRoles()
	c := old(cal)
	// The cookie is refused as any ended cookie is, by a redirect to sign in,
	// and not answered as a fault.
	if rec := c.get("/verify", guard); rec.Code != http.StatusFound {
		t.Errorf("an old cookie of an address with a row but no cutoff = %d, want a redirect to sign in", rec.Code)
	}
	if n := liveCount(srv, cal); n != 0 {
		t.Errorf("that cookie was converted into %d sessions", n)
	}
	if rec := old("dee@example.com").get("/verify", guard); rec.Code != http.StatusOK {
		t.Errorf("an old cookie of another address = %d", rec.Code)
	}
}

// The reminder of a role's end is not sent to a suspended address; the copy
// to the administrator who gave the role is.
func TestStandingHoldsBackTheReminder(t *testing.T) {
	srv, _, ml, _ := inviteAdmin(t)
	now := time.Now()
	srv.now = func() time.Time { return now }
	for _, who := range []string{"p@metro.example", "q@metro.example"} {
		mustAssign(t, srv, store.RoleAssignment{App: "enquiries", Role: "admin", Kind: store.AssignPerson, Ref: who, How: store.AssignedByAdmin, CreatedBy: "boss@example.com", Until: now.Add(5 * 24 * time.Hour)})
	}
	if err := srv.store.SuspendAccess(context.Background(), "p@metro.example", "admin@example.com", now); err != nil {
		t.Fatal(err)
	}
	srv.sendReminders(context.Background())
	mail := ml.waitFor(3, func(m email.Message) bool { return strings.Contains(m.Subject, " ends on ") })
	var toP, toQ, toBoss int
	for _, m := range mail {
		switch m.To {
		case "p@metro.example":
			toP++
		case "q@metro.example":
			toQ++
		case "boss@example.com":
			toBoss++
		}
	}
	if toP != 0 || toQ != 1 || toBoss != 2 {
		t.Errorf("reminders to the suspended person %d, to the other person %d, to the administrator %d; want 0, 1, 2", toP, toQ, toBoss)
	}
}

// The access review's notice is not sent to a suspended address, and the
// grant is still removed at the usual time. A person in good standing is
// sent the notice as before.
func TestStandingHoldsBackTheAccessReviewNotice(t *testing.T) {
	srv, _, ml, base := reviewServer(t, "")
	held, kept := personGrant("enquiries", "admin", "p@metro.example"), personGrant("enquiries", "admin", "q@metro.example")
	mustAssign(t, srv, held)
	mustAssign(t, srv, kept)
	if err := srv.store.SuspendAccess(context.Background(), "p@metro.example", "admin@example.com", base); err != nil {
		t.Fatal(err)
	}
	srv.forgetRoles()
	runAt(srv, base.Add(166*day))
	if got := reviewMail(ml, unusedNoticesTo("p@metro.example")); len(got) != 0 {
		t.Errorf("the suspended address was sent %d notices", len(got))
	}
	if got := reviewMail(ml, unusedNoticesTo("q@metro.example")); len(got) != 1 {
		t.Errorf("the address in good standing was sent %d notices, want 1", len(got))
	}
	runAt(srv, base.Add(180*day-time.Second))
	if !holds(t, srv, held) {
		t.Fatal("the grant was removed before it was due")
	}
	runAt(srv, base.Add(180*day))
	if holds(t, srv, held) {
		t.Error("the suspension paused the access review: the grant was not removed at the usual time")
	}
}

// The team's notice is not sent to a suspended address, and is recorded so
// that the removal follows at the usual time.
func TestStandingHoldsBackTheTeamNotice(t *testing.T) {
	srv, _, _ := teamServer(t, nil)
	ml := &mailLog{next: nil}
	srv.sender = ml
	ctx := context.Background()
	now := srv.now()
	if err := srv.store.SuspendAccess(ctx, "amy@example.com", "admin@example.com", now); err != nil {
		t.Fatal(err)
	}
	for _, who := range []string{"amy@example.com", "bob@example.com"} {
		srv.sendTeamNotice(ctx, store.TeamRole{App: "ledger", Team: "north", Email: who, Role: "user"}, now.Add(-166*day), now.Add(14*day), now)
	}
	ml.mu.Lock()
	var toAmy, toBob int
	for _, m := range ml.all {
		switch m.To {
		case "amy@example.com":
			toAmy++
		case "bob@example.com":
			toBob++
		}
	}
	ml.mu.Unlock()
	if toAmy != 0 || toBob != 1 {
		t.Errorf("team notices to the suspended address %d and to the other %d; want 0 and 1", toAmy, toBob)
	}
	notices, err := srv.store.ListTeamNotices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, n := range notices {
		seen[n.Email] = true
	}
	if !seen["amy@example.com"] || !seen["bob@example.com"] {
		t.Errorf("the notices recorded were %v; both must be recorded so the removal follows", seen)
	}
}

// The new-browser notice is not sent to an address whose access is
// suspended, and is sent to any other.
func TestStandingHoldsBackTheNewBrowserNotice(t *testing.T) {
	standardOnly(t)
	srv, sender := testServer(t)
	at := time.Date(2026, 12, 7, 10, 0, 0, 0, srv.loc)
	onClock(srv, &at)
	const held, other = "held@example.com", "other@example.com"
	for _, addr := range []string{held, other} {
		codeSignIn(t, newClient(t, srv.Handler()), sender, addr, nil)
	}
	if err := srv.store.SuspendAccess(context.Background(), held, "admin@example.com", at); err != nil {
		t.Fatal(err)
	}
	at = at.Add(time.Hour)
	for _, addr := range []string{held, other} {
		srv.notifyNewBrowser(addr, "Safari on iPhone", false, at)
	}
	if n := newBrowserNotices(t, srv, sender, held); len(n) != 0 {
		t.Errorf("the suspended address was sent %d new-browser notices", len(n))
	}
	if n := newBrowserNotices(t, srv, sender, other); len(n) != 1 {
		t.Errorf("an address in good standing was sent %d new-browser notices, want 1", len(n))
	}
}

// At start-up the gateway logs one warning, naming the count and no address,
// when an address in ADMIN_EMAILS has a suspension row. A server with none
// logs nothing.
func TestStandingStartUpWarnsOfASuspendedSysadmin(t *testing.T) {
	srv, _, _ := stServer(t)
	ctx := context.Background()
	var logs []string
	srv.warnSuspendedAdmins(ctx, func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) })
	if len(logs) != 0 {
		t.Fatalf("a warning with no suspended administrator: %v", logs)
	}
	for _, who := range []string{stAmy, stBoss, "admin@example.com"} {
		if err := srv.store.SuspendAccess(ctx, who, "admin@example.com", srv.now()); err != nil {
			t.Fatal(err)
		}
	}
	var lines []string
	srv.warnSuspendedAdmins(ctx, func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) })
	if len(lines) != 1 {
		t.Fatalf("%d warnings, want exactly 1: %v", len(lines), lines)
	}
	if !strings.Contains(lines[0], "WARNING: standing: 2 addresses are in ADMIN_EMAILS") || strings.Contains(lines[0], "example.com") {
		t.Errorf("the warning is %q; it must name the count of administrators, 2, and no address", lines[0])
	}
}

// A suspension row for an address that is now an administrator's is shown
// as overridden by the settings, with the way to clear it, and the person's
// page does not offer to suspend an administrator.
func TestStandingPersonPageForAnAdministrator(t *testing.T) {
	srv, _, admin := stServer(t)
	page := func(addr string) string {
		return html.UnescapeString(admin.get("/admin/people?email="+url.QueryEscape(addr), nil).Body.String())
	}
	if p := page(stBoss); strings.Contains(p, `action="/admin/people/suspend"`) || !strings.Contains(p, msgStandingGood) {
		t.Error("the page of an administrator offers to suspend, or lacks the standing")
	}
	if err := srv.store.SuspendAccess(context.Background(), stBoss, "admin@example.com", srv.now()); err != nil {
		t.Fatal(err)
	}
	srv.forgetRoles()
	p := page(stBoss)
	for _, want := range []string{msgStandingOverridden, `action="/admin/people/restore"`, msgStandingGood} {
		if !strings.Contains(p, want) {
			t.Errorf("the page of an administrator with a stale row lacks %q", want)
		}
	}
	if strings.Contains(p, msgStandingSuspended) {
		t.Errorf("the page says %q of an address the settings override", msgStandingSuspended)
	}
	// Restoring clears the row.
	stRestore(t, admin, stBoss)
	if stIsSuspended(t, srv, stBoss) {
		t.Error("restoring did not clear the stale row")
	}
}

// The person's page offers the suspension through a confirmation that says
// what a suspension covers and keeps, and the restore as a plain button.
func TestStandingPersonPageActions(t *testing.T) {
	_, _, admin := stServer(t)
	page := func() string {
		return html.UnescapeString(admin.get("/admin/people?email="+url.QueryEscape(stAmy), nil).Body.String())
	}
	p := page()
	for _, want := range []string{msgStandingSuspend, `action="/admin/people/suspend"`, msgStandingAskKeeps, msgStandingAskAddress, msgStandingAskCards, msgStandingAskReview, msgStandingAskRestore} {
		if !strings.Contains(p, want) {
			t.Errorf("the page in good standing lacks %q", want)
		}
	}
	if strings.Contains(p, `action="/admin/people/restore"`) {
		t.Error("the page in good standing offers to restore")
	}
	stSuspend(t, admin, stAmy)
	p = page()
	if !strings.Contains(p, msgStandingRestore) || !strings.Contains(p, `action="/admin/people/restore"`) || strings.Contains(p, `action="/admin/people/suspend"`) {
		t.Error("the suspended page does not offer only the restore")
	}
}

// A refused suspension of an administrator or of a non-address is told to
// the sysadmin as a warning on the next page, and nothing is audited.
func TestStandingRefusalsAreSaid(t *testing.T) {
	srv, _, admin := stServer(t)
	for addr, want := range map[string]string{stBoss: msgWarnSuspendAdmin, "amy@": msgWarnSuspendAddress} {
		rec := stPost(t, admin, "suspend", addr)
		if rec.Code != http.StatusFound {
			t.Fatalf("%s: %d", addr, rec.Code)
		}
		next := admin.get(rec.Header().Get("Location"), nil)
		if body := html.UnescapeString(next.Body.String()); !strings.Contains(body, want) {
			t.Errorf("the page after refusing %q lacks %q", addr, want)
		}
	}
	if ev := stEventsAbout(t, srv, stBoss); len(ev) != 0 {
		t.Errorf("a refused suspension was audited: %+v", ev)
	}
}

// stStepStore wraps the server's store to see the order of a sign-in. A call
// of Suspended arms the hook, and the next read of the address's groups, which
// the sign-in makes after its first check and before it takes the session
// lock, runs between once. Every read of groups is counted by address.
type stStepStore struct {
	store.Store
	mu      sync.Mutex
	armed   bool
	between func()
	groups  map[string]int
}

func (h *stStepStore) Suspended(ctx context.Context, email string) (bool, error) {
	got, err := h.Store.Suspended(ctx, email)
	h.mu.Lock()
	h.armed = true
	h.mu.Unlock()
	return got, err
}

func (h *stStepStore) GroupsForEmail(ctx context.Context, email string) ([]string, error) {
	h.mu.Lock()
	h.groups[email]++
	fire := h.armed && h.between != nil && email == stAmy
	var f func()
	if fire {
		f, h.between = h.between, nil
	}
	h.mu.Unlock()
	if f != nil {
		f()
	}
	return h.Store.GroupsForEmail(ctx, email)
}

func stSteps(srv *Server) *stStepStore {
	h := &stStepStore{Store: srv.store, groups: map[string]int{}}
	srv.store = h
	return h
}

// A suspension that lands after the first check, made straight after proof,
// and before the session starts, is honoured by the check under the session
// lock: no session starts, whichever way the person proved the address.
func TestStandingSuspensionBetweenTheChecksIsHonoured(t *testing.T) {
	t.Run("email code", func(t *testing.T) {
		srv, sender, admin := stServer(t)
		h := stSteps(srv)
		h.between = func() { stSuspend(t, admin, stAmy) }
		c := newClient(t, srv.Handler())
		sender.reset()
		c.postWith("/request", url.Values{"email": {stAmy}}, phone)
		code := sender.code()
		if code == "" {
			t.Fatal("no code")
		}
		rec := c.postWith("/verify-code", url.Values{"code": {code}}, phone)
		if h.between != nil {
			t.Fatal("the suspension did not land between the checks")
		}
		stRefusedAfterProof(t, "a suspension between the checks", c, rec.Body.String())
		if got := srv.liveSessionsNow(stAmy, srv.now()); len(got) != 0 {
			t.Errorf("%d sessions of amy started", len(got))
		}
	})
	t.Run("passkey", func(t *testing.T) {
		srv, sender, admin := stServer(t)
		c := newClient(t, srv.Handler())
		offer := phoneSignIn(t, c, sender, stAmy)
		a := passkeytest.New()
		if rec := register(t, c, a, offer.Body.String(), nil); rec.Code != http.StatusOK {
			t.Fatalf("register: %d", rec.Code)
		}
		h := stSteps(srv)
		h.between = func() { stSuspend(t, admin, stAmy) }
		p := newClient(t, srv.Handler())
		rec := signInWith(t, p, a)
		if h.between != nil {
			t.Fatal("the suspension did not land between the checks")
		}
		stRefusedAfterProof(t, "a passkey with a suspension between the checks", p, rec.Body.String())
		if got := srv.liveSessionsNow(stAmy, srv.now()); len(got) != 0 {
			t.Errorf("%d sessions of amy are held", len(got))
		}
	})
}

// Straight after proof, nothing is looked up or granted for a suspended
// address: the first check refuses before the groups are read, so no later
// step sees the address. An address in good standing has its groups read, so
// the probe works.
func TestStandingNothingIsReadForTheAddressAfterProof(t *testing.T) {
	srv, sender, admin := stServer(t)
	h := stSteps(srv)
	stSuspend(t, admin, stAmy)
	for addr, wantReads := range map[string]bool{stAmy: false, stBob: true} {
		c := newClient(t, srv.Handler())
		sender.reset()
		c.postWith("/request", url.Values{"email": {addr}}, phone)
		code := sender.code()
		if code == "" {
			t.Fatalf("no code for %s", addr)
		}
		h.mu.Lock()
		h.groups[addr] = 0
		h.mu.Unlock()
		c.postWith("/verify-code", url.Values{"code": {code}}, phone)
		h.mu.Lock()
		n := h.groups[addr]
		h.mu.Unlock()
		if (n > 0) != wantReads {
			t.Errorf("%s: %d reads of groups after proof, want some: %v", addr, n, wantReads)
		}
	}
}

// Accepting an invitation checks the standing again under the session lock,
// so an invitation is not accepted for an address suspended after the first
// check.
func TestStandingAcceptInviteChecksAgain(t *testing.T) {
	standardOnly(t)
	srv, _, ml, admin := inviteAdmin(t)
	const kim = "k.lee@metro.example"
	invite(t, admin, adminInviteForm(kim))
	if mail := ml.waitFor(1, invitationsTo(kim)); len(mail) != 1 {
		t.Fatalf("invitation emails = %d", len(mail))
	}
	ctx := context.Background()
	invs, err := srv.store.ListInvitations(ctx)
	if err != nil || len(invs) != 1 {
		t.Fatalf("invitations = %+v, %v", invs, err)
	}
	if err := srv.store.SuspendAccess(ctx, kim, "admin@example.com", srv.now()); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/verify-code", nil)
	srv.acceptInvite(req, invs[0].ID, kim, srv.now())
	if as, _ := srv.store.ListRoleAssignments(ctx, "enquiries"); len(as) != 0 {
		t.Errorf("an invitation was accepted for a suspended address: %+v", as)
	}
	if err := srv.store.RestoreAccess(ctx, kim); err != nil {
		t.Fatal(err)
	}
	srv.acceptInvite(req, invs[0].ID, kim, srv.now())
	if as, _ := srv.store.ListRoleAssignments(ctx, "enquiries"); len(as) != 1 {
		t.Errorf("after the restore the invitation gave %+v, want one role", as)
	}
}

// The copy of the role data in memory is updated when the row is written, so
// admission follows a suspension and a restore at once, without waiting for
// the copy to expire. A session that exists all the same (a fault) is refused
// the moment after the suspension is saved, and admitted again the moment
// after the restore.
func TestStandingRoleDataFollowsTheRowAtOnce(t *testing.T) {
	srv, sender, admin := stServer(t)
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, stAmy, nil)
	if rec := stClinic(amy); rec.Code != http.StatusOK {
		t.Fatalf("control: %d", rec.Code)
	}
	stSuspend(t, admin, stAmy)
	// A session the suspension did not end, as a restored database could
	// leave, started by writing it as sign-in does.
	leaked := newClient(t, srv.Handler())
	loginAs(t, leaked, sender, stBob, nil)
	x := srv.liveSessionsNow(stBob, srv.now())
	if len(x) != 1 {
		t.Fatalf("bob's sessions = %d", len(x))
	}
	row := x[0]
	srv.live.write.Lock()
	srv.live.mu.Lock()
	srv.live.byID[row.ID].Email = stAmy
	srv.live.mu.Unlock()
	srv.live.write.Unlock()
	if rec := stClinic(leaked); rec.Code == http.StatusOK {
		t.Error("admission did not see the suspension until the role data was read again")
	}
}

// The restore reaches admission at once as well: a person admitted by the
// role data's copy is not refused for up to the copy's lifetime.
func TestStandingRestoreReachesAdmissionAtOnce(t *testing.T) {
	srv, sender, admin := stServer(t)
	stSuspend(t, admin, stAmy)
	// Warm the copy while the address is suspended.
	if rec := stClinic(admin); rec.Code == http.StatusInternalServerError {
		t.Fatalf("warm-up: %d", rec.Code)
	}
	stRestore(t, admin, stAmy)
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, stAmy, nil)
	if rec := stClinic(amy); rec.Code != http.StatusOK {
		t.Errorf("after the restore, within the copy's lifetime, amy is refused: %d", rec.Code)
	}
}

// A suspension ends the sessions of the address in every tagged form, and
// leaves the sessions of another address.
func TestStandingSuspendRemovesTheSessionRows(t *testing.T) {
	srv, sender, admin := stServer(t)
	for _, addr := range []string{stAmy, "amy+ward@example.com", "dee@example.com"} {
		loginAs(t, newClient(t, srv.Handler()), sender, addr, nil)
		if liveCount(srv, addr) == 0 {
			t.Fatalf("control: %s has no session", addr)
		}
	}
	stSuspend(t, admin, stAmy)
	for addr, want := range map[string]int{stAmy: 0, "amy+ward@example.com": 0, "dee@example.com": 1} {
		if got := liveCount(srv, addr); got != want {
			t.Errorf("%s holds %d sessions after the suspension, want %d", addr, got, want)
		}
	}
}

// A sign-in that began before a suspension is still refused after the
// address is restored, in any tagged form, since the suspension ended every
// sign-in that was under way.
func TestStandingEndsASignInUnderWayEvenAfterTheRestore(t *testing.T) {
	srv, _, admin := stServer(t)
	began := srv.now().Add(-time.Minute)
	tagged := session.Identity{Email: "amy+ward@example.com"}
	if srv.signInEnded(tagged, began) {
		t.Fatal("control: a sign-in is ended before any suspension")
	}
	stSuspend(t, admin, stAmy)
	stRestore(t, admin, stAmy)
	if !srv.signInEnded(tagged, began) {
		t.Error("a sign-in under way under a tagged form was not ended by the suspension")
	}
	if srv.signInEnded(session.Identity{Email: "dee@example.com"}, began) {
		t.Error("a suspension ended another address's sign-in")
	}
}
