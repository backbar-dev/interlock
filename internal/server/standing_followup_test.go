package server

// Tests of the second review's gaps in standing: mail that follows an
// administrator's action, the reminder's order of reads, the gateway's own
// pages, the address posted to the suspend form, the restore report, and the
// four checks that no test had reached.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/internal/restoreguard"
	"github.com/backbar-dev/interlock/internal/session"
	"github.com/backbar-dev/interlock/internal/store"
)

// stOnlyStanding wraps the store so that the single read of one address's
// standing fails, while every other read, the list of suspensions included,
// is answered as usual.
type stOnlyStanding struct {
	store.Store
	fail atomic.Bool
}

func (h *stOnlyStanding) Suspended(ctx context.Context, email string) (bool, error) {
	if h.fail.Load() {
		return false, errStandingUnreadable
	}
	return h.Store.Suspended(ctx, email)
}

func stOnly(srv *Server) *stOnlyStanding {
	h := &stOnlyStanding{Store: srv.store}
	srv.store = h
	return h
}

// A sysadmin cannot send an invitation again to a suspended address, nor
// when the standing cannot be read, and nothing changes: the old link stays,
// and no email goes out.
func TestStandingNoResendToASuspendedAddress(t *testing.T) {
	standardOnly(t)
	srv, _, ml, admin := inviteAdmin(t)
	h := stOnly(srv)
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
	path := fmt.Sprintf("/admin/invitations/%d/resend", invs[0].ID)
	resend := func() *httptest.ResponseRecorder {
		csrf := adminCSRF(t, admin, "/admin/invitations/new")
		return admin.postForm(path, url.Values{"csrf": {csrf}, "back": {"home"}})
	}
	refused := func(what string) {
		t.Helper()
		rec := resend()
		if rec.Code != http.StatusFound {
			t.Fatalf("%s: resend = %d", what, rec.Code)
		}
		after, _, _ := srv.store.GetInvitation(ctx, invs[0].ID)
		if after.TokenHash != invs[0].TokenHash {
			t.Errorf("%s: the link was changed", what)
		}
		page := admin.get("/admin/", nil).Body.String()
		if !strings.Contains(page, msgInviteSuspended) {
			t.Errorf("%s: the page after the refusal lacks %q", what, msgInviteSuspended)
		}
		if mail := ml.waitFor(2, invitationsTo(kim)); len(mail) != 1 {
			t.Errorf("%s: %d invitation emails, want the first alone", what, len(mail))
		}
	}
	if err := srv.store.SuspendAccess(ctx, kim, "admin@example.com", srv.now()); err != nil {
		t.Fatal(err)
	}
	refused("suspended")
	if err := srv.store.RestoreAccess(ctx, kim); err != nil {
		t.Fatal(err)
	}
	h.fail.Store(true)
	refused("unreadable")
	h.fail.Store(false)
	if rec := resend(); rec.Code != http.StatusFound {
		t.Fatalf("resend in good standing = %d", rec.Code)
	}
	if mail := ml.waitFor(2, invitationsTo(kim)); len(mail) != 2 {
		t.Errorf("in good standing %d invitation emails, want 2", len(mail))
	}
}

// The notice that an administrator removed passkeys is not sent to a
// suspended address, nor when the standing cannot be read, and is sent to
// any other.
func TestStandingHoldsBackThePasskeysRemovedNotice(t *testing.T) {
	standardOnly(t)
	srv, sender := testServer(t)
	h := stOnly(srv)
	ctx := context.Background()
	const held, unread, other = "held@example.com", "unread@example.com", "other@example.com"
	for _, a := range []string{held, unread, other} {
		storePasskey(t, srv, a)
	}
	if err := srv.store.SuspendAccess(ctx, held, "admin@example.com", srv.now()); err != nil {
		t.Fatal(err)
	}
	adminRemovesPasskeys(t, srv, sender, held)
	adminRemovesPasskeys(t, srv, sender, other)
	// Each notice is sent off the request, so the mail is waited for before
	// the store's reads are made to fail.
	waitForMail(t, srv)
	h.fail.Store(true)
	adminRemovesPasskeys(t, srv, sender, unread)
	waitForMail(t, srv)
	h.fail.Store(false)
	sender.mu.Lock()
	defer sender.mu.Unlock()
	got := map[string]int{}
	for _, m := range sender.notices {
		if m.Subject == msgPkAdminRemovedSubject {
			got[m.To]++
		}
	}
	if got[held] != 0 || got[unread] != 0 || got[other] != 1 {
		t.Errorf("passkeys-removed notices %v; want none to a suspended or unreadable address, one to the other", got)
	}
}

// The reminder reads the standing before it is recorded: a standing that
// cannot be read sends nothing and leaves the reminder for the next run,
// which sends it. A suspended address's reminder is recorded as sent, so the
// restore does not bring it back.
func TestStandingReminderIsLeftForTheNextRunWhenUnreadable(t *testing.T) {
	srv, _, ml, _ := inviteAdmin(t)
	h := stOnly(srv)
	now := time.Now()
	srv.now = func() time.Time { return now }
	ctx := context.Background()
	const p, q = "p@metro.example", "q@metro.example"
	for _, who := range []string{p, q} {
		mustAssign(t, srv, store.RoleAssignment{App: "enquiries", Role: "admin", Kind: store.AssignPerson, Ref: who, How: store.AssignedByAdmin, CreatedBy: "boss@example.com", Until: now.Add(5 * 24 * time.Hour)})
	}
	count := func() map[string]int {
		out := map[string]int{}
		waitForMailLog(t, srv)
		ml.mu.Lock()
		defer ml.mu.Unlock()
		for _, m := range ml.all {
			if strings.Contains(m.Subject, " ends on ") {
				out[m.To]++
			}
		}
		return out
	}
	h.fail.Store(true)
	srv.sendReminders(ctx)
	if got := count(); len(got) != 0 {
		t.Fatalf("reminders sent while the standing could not be read: %v", got)
	}
	h.fail.Store(false)
	if err := srv.store.SuspendAccess(ctx, p, "admin@example.com", now); err != nil {
		t.Fatal(err)
	}
	srv.sendReminders(ctx)
	got := count()
	if got[p] != 0 || got[q] != 1 || got["boss@example.com"] != 2 {
		t.Fatalf("after the readable run reminders went %v; want one to q, none to p and two to the administrator", got)
	}
	// The suspended address's reminder was recorded, so a restore and a
	// further run send it nothing.
	if err := srv.store.RestoreAccess(ctx, p); err != nil {
		t.Fatal(err)
	}
	srv.sendReminders(ctx)
	if got := count(); got[p] != 0 {
		t.Errorf("a reminder to %s was sent after the restore: %v", p, got)
	}
}

// waitForMailLog waits for the notice slots to empty.
func waitForMailLog(t *testing.T, srv *Server) { t.Helper(); waitForMail(t, srv) }

// The new-browser notice is held back when the standing cannot be read.
func TestStandingNewBrowserNoticeIsHeldBackWhenUnreadable(t *testing.T) {
	standardOnly(t)
	srv, sender := testServer(t)
	at := time.Date(2026, 12, 7, 10, 0, 0, 0, srv.loc)
	onClock(srv, &at)
	const addr = "amy@example.com"
	codeSignIn(t, newClient(t, srv.Handler()), sender, addr, nil)
	h := stOnly(srv)
	h.fail.Store(true)
	at = at.Add(time.Hour)
	srv.notifyNewBrowser(addr, "Safari on iPhone", false, at)
	if n := newBrowserNotices(t, srv, sender, addr); len(n) != 0 {
		t.Errorf("%d new-browser notices while the standing could not be read", len(n))
	}
	h.fail.Store(false)
	srv.notifyNewBrowser(addr, "Safari on iPhone", false, at)
	if n := newBrowserNotices(t, srv, sender, addr); len(n) != 1 {
		t.Errorf("%d notices once it could be read, want 1 (the failed one is not recorded)", len(n))
	}
}

// A standing that cannot be read refuses a session to start: a person
// rotating a token, an old-format cookie being converted, and the check
// itself.
func TestStandingUnreadableRefusesTheGrantCheck(t *testing.T) {
	standardOnly(t)
	srv, sender := testServer(t)
	const amy = "amy@example.com"
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, amy, nil)
	var row *store.Session
	for _, x := range srv.live.byID {
		row = x
	}
	if row == nil {
		t.Fatal("no session")
	}
	id := identityOf(row)
	h := stOnly(srv)
	h.fail.Store(true)
	ctx := context.Background()
	err := srv.grantStillValid(ctx, *id)
	if err == nil || errors.Is(err, errSuspended) || errors.Is(err, errGrantGone) {
		t.Errorf("the grant check with an unreadable standing = %v, want the read error", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/sessions/end-others", nil)
	if _, live, err := srv.endOthersAndRotate(httptest.NewRecorder(), req, id, srv.now(), func(*store.Session) bool { return true }); err == nil && live {
		t.Error("a token was rotated while the standing could not be read")
	}
	// An old-format cookie is not converted.
	now := beforeLegacyCutoff(srv)
	guard := anyGuard(t, srv)
	old := session.Identity{Email: "dee@example.com", Groups: "user", Iat: now.Add(-time.Minute).Unix(), Auth: now.Add(-time.Hour).Unix()}
	oc := clientWith(t, srv, legacyCookie(t, srv, old, now.Add(time.Hour)))
	if rec := oc.get("/verify", guard); rec.Code == http.StatusOK {
		t.Error("an old-format cookie was converted while the standing could not be read")
	}
	if n := liveCount(srv, "dee@example.com"); n != 0 {
		t.Errorf("%d sessions of dee were started", n)
	}
	h.fail.Store(false)
	oc = clientWith(t, srv, legacyCookie(t, srv, old, now.Add(time.Hour)))
	if rec := oc.get("/verify", guard); rec.Code != http.StatusOK {
		t.Errorf("the control, an old-format cookie once the standing can be read = %d", rec.Code)
	}
}

// An old-format cookie of a tagged form is refused after access is restored,
// because the suspension ended every sign-in of the address; the cookie was
// issued before.
func TestStandingTaggedOldCookieStaysRefusedAfterTheRestore(t *testing.T) {
	standardOnly(t)
	srv, sender := testServer(t)
	now := beforeLegacyCutoff(srv)
	guard := anyGuard(t, srv)
	admin := newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)
	old := func(addr string) *client {
		id := session.Identity{Email: addr, Groups: "user", Iat: now.Add(-time.Hour).Unix(), Auth: now.Add(-time.Hour).Unix()}
		return clientWith(t, srv, legacyCookie(t, srv, id, now.Add(time.Hour)))
	}
	stSuspend(t, admin, "amy@example.com")
	stRestore(t, admin, "amy@example.com")
	if rec := old("amy+ward@example.com").get("/verify", guard); rec.Code == http.StatusOK {
		t.Error("an old cookie of a tagged form, issued before the suspension, was admitted after the restore")
	}
	if rec := old("dee@example.com").get("/verify", guard); rec.Code != http.StatusOK {
		t.Errorf("the control, another address = %d", rec.Code)
	}
}

// The gateway's own pages refuse a session of a suspended address even when
// one survived, and end it; a session of any other address is served.
func TestStandingOwnPagesRefuseASuspendedSession(t *testing.T) {
	srv, sender, _ := stServer(t)
	ctx := context.Background()
	amy, bob := newClient(t, srv.Handler()), newClient(t, srv.Handler())
	loginAs(t, amy, sender, stAmy, nil)
	loginAs(t, bob, sender, stBob, nil)
	for _, c := range []*client{amy, bob} {
		if rec := c.get("/passkeys", phone); rec.Code != http.StatusOK {
			t.Fatalf("control: the passkeys page = %d", rec.Code)
		}
	}
	// A row written without the post leaves the session, as a restored
	// database could.
	if err := srv.store.SuspendAccess(ctx, stAmy, "admin@example.com", srv.now()); err != nil {
		t.Fatal(err)
	}
	srv.forgetRoles()
	for _, page := range []string{"/passkeys", "/sessions"} {
		if rec := amy.get(page, phone); rec.Code == http.StatusOK {
			t.Errorf("%s served a session of a suspended address", page)
		}
	}
	if n := liveCount(srv, stAmy); n != 0 {
		t.Errorf("the suspended address still holds %d sessions", n)
	}
	if rec := bob.get("/passkeys", phone); rec.Code != http.StatusOK {
		t.Errorf("another address's passkeys page = %d", rec.Code)
	}
}

// The suspend form refuses an address whose local part begins with "+", and
// stores nothing.
func TestStandingFormRefusesALocalPartThatBeginsWithAPlus(t *testing.T) {
	srv, _, admin := stServer(t)
	for _, addr := range []string{"+tag@example.com", "+a+b@example.com"} {
		rec := stPost(t, admin, "suspend", addr)
		if rec.Code != http.StatusFound {
			t.Fatalf("%s: %d", addr, rec.Code)
		}
		body := admin.get(rec.Header().Get("Location"), nil).Body.String()
		if !strings.Contains(strings.ReplaceAll(body, "&#39;", "'"), msgWarnSuspendAddress) {
			t.Errorf("%s: the page after the refusal lacks %q", addr, msgWarnSuspendAddress)
		}
		rows, err := srv.store.ListSuspended(context.Background())
		if err != nil || len(rows) != 0 {
			t.Errorf("%s: suspensions after the refusal = %+v, %v", addr, rows, err)
		}
	}
	// A tag after the first character is removed, and the address suspended.
	stSuspend(t, admin, "dee+ward@example.com")
	if !stIsSuspended(t, srv, "dee@example.com") {
		t.Error("the tagged address was not suspended in its base form")
	}
}

// The restore report says what the restored database holds whenever it holds
// a suspension, and says that a suspension was made again only when one was.
func TestStandingRestoreReportSentences(t *testing.T) {
	srv, _ := testServer(t)
	ctx := context.Background()
	now := srv.now()
	v := restoreguard.Verdict{Restored: true, Known: true}
	text := func(rep restoreguard.Replayed) string {
		return strings.Join(srv.restoreParas(v, time.Time{}, store.Voided{}, rep, now), "\n")
	}
	again := fmt.Sprintf(restoreguard.MsgEmailSuspensions, "one address")
	held := fmt.Sprintf(restoreguard.MsgEmailSuspensionsHeld, "one suspension")
	if got := text(restoreguard.Replayed{}); strings.Contains(got, again) || strings.Contains(got, held) {
		t.Errorf("no suspension in the database, yet the report says so:\n%s", got)
	}
	if err := srv.store.SuspendAccess(ctx, "amy@example.com", "admin@example.com", now); err != nil {
		t.Fatal(err)
	}
	if got := text(restoreguard.Replayed{}); strings.Contains(got, again) || !strings.Contains(got, held) {
		t.Errorf("a suspension held and none replayed:\n%s", got)
	}
	if got := text(restoreguard.Replayed{Suspensions: 1}); !strings.Contains(got, again) || !strings.Contains(got, held) {
		t.Errorf("a suspension held and one replayed:\n%s", got)
	}
}
