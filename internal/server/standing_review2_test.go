package server

// Independent review of standing, the sign-in paths
// (design-docs/proposals/standing.md, with
// design-docs/proposals/standing-review.md). The contract is the one at the
// top of standing_review_test.go. Each test asserts a rule from the design,
// not from an implementation.

import (
	"context"
	"encoding/json"
	"errors"
	"html"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/internal/passkey/passkeytest"
	"github.com/backbar-dev/interlock/internal/session"
	"github.com/backbar-dev/interlock/internal/store"
)

// stHookStore wraps the server's store. afterCode runs once, for the
// address it names, just after a code for that address is accepted and
// before the handler goes on; afterPasskey runs once just after a passkey's
// signature is accepted. unreadable makes every read of standing fail.
type stHookStore struct {
	store.Store
	mu           sync.Mutex
	codeFor      string
	afterCode    func()
	afterPasskey func()
	unreadable   bool
}

func (h *stHookStore) take(f *func()) func() {
	h.mu.Lock()
	defer h.mu.Unlock()
	g := *f
	*f = nil
	return g
}

func (h *stHookStore) ConsumeCode(ctx context.Context, email, clientIP, candidateHash string, maxAttempts, maxTotalAttempts int, day string, maxDailyWrong, siteDailyWrong int, now time.Time) (store.ConsumeResult, store.CodeCounts, error) {
	res, counts, err := h.Store.ConsumeCode(ctx, email, clientIP, candidateHash, maxAttempts, maxTotalAttempts, day, maxDailyWrong, siteDailyWrong, now)
	if err == nil && res == store.ConsumeOK && email == h.codeFor {
		if f := h.take(&h.afterCode); f != nil {
			f()
		}
	}
	return res, counts, err
}

func (h *stHookStore) TouchPasskey(ctx context.Context, id int64, signCount uint32, now time.Time) error {
	err := h.Store.TouchPasskey(ctx, id, signCount, now)
	if f := h.take(&h.afterPasskey); f != nil {
		f()
	}
	return err
}

var errStandingUnreadable = errors.New("standing cannot be read")

func (h *stHookStore) Suspended(ctx context.Context, email string) (bool, error) {
	if h.unreadable {
		return false, errStandingUnreadable
	}
	return h.Store.Suspended(ctx, email)
}

func (h *stHookStore) ListSuspended(ctx context.Context) ([]store.Suspension, error) {
	if h.unreadable {
		return nil, errStandingUnreadable
	}
	return h.Store.ListSuspended(ctx)
}

func stHook(srv *Server) *stHookStore {
	h := &stHookStore{Store: srv.store}
	srv.store = h
	return h
}

// stRefusedAfterProof checks that a sign-in that has proved the address
// started no session and told the person that access is suspended.
func stRefusedAfterProof(t *testing.T, what string, c *client, body string) {
	t.Helper()
	if c.cookies[session.SessionCookie] != nil {
		t.Errorf("%s: a session was started", what)
	}
	if !strings.Contains(html.UnescapeString(body), msgStandingSuspended) {
		t.Errorf("%s: the proven person is not shown %q", what, msgStandingSuspended)
	}
}

// The rule, 2, and "What holds" 8: a suspended address asks for a code and
// is sent one, as any address is. A wrong code is answered exactly as for an
// address in good standing, and says nothing of the suspension. Only the
// right code shows that access is suspended, and no session starts.
func TestStandingCodeSignInRefusedOnlyAfterProof(t *testing.T) {
	srv, sender, admin := stServer(t)
	stSuspend(t, admin, stAmy)

	wrong := func(addr string) (int, string) {
		c := newClient(t, srv.Handler())
		sender.reset()
		req := c.postWith("/request", url.Values{"email": {addr}}, phone)
		if req.Code != http.StatusOK {
			t.Fatalf("/request for %s = %d", addr, req.Code)
		}
		if sender.code() == "" {
			t.Fatalf("no code was sent to %s", addr)
		}
		rec := c.postWith("/verify-code", url.Values{"code": {"000000"}}, phone)
		return rec.Code, html.UnescapeString(rec.Body.String())
	}
	amyStatus, amyBody := wrong(stAmy)
	bobStatus, bobBody := wrong(stBob)
	if amyStatus != bobStatus {
		t.Errorf("a wrong code: %d for the suspended address, %d for one in good standing", amyStatus, bobStatus)
	}
	if strings.Contains(amyBody, msgStandingSuspended) {
		t.Error("a wrong code for the suspended address mentions the suspension")
	}
	if strings.Contains(amyBody, "Incorrect code") != strings.Contains(bobBody, "Incorrect code") {
		t.Error("a wrong code is worded differently for the suspended address")
	}

	c := newClient(t, srv.Handler())
	sender.reset()
	c.postWith("/request", url.Values{"email": {stAmy}}, phone)
	code := sender.code()
	if code == "" {
		t.Fatal("no code was sent to the suspended address")
	}
	rec := c.postWith("/verify-code", url.Values{"code": {code}}, phone)
	stRefusedAfterProof(t, "email code", c, rec.Body.String())
	if rec := stClinic(c); rec.Code == http.StatusOK {
		t.Error("the refused sign-in is admitted at clinic")
	}
}

// Review finding 2: a +tagged form of a suspended mailbox is refused too.
func TestStandingTaggedAddressRefusedAfterProof(t *testing.T) {
	srv, sender, admin := stServer(t)
	stSuspend(t, admin, stAmy)
	c := newClient(t, srv.Handler())
	sender.reset()
	c.postWith("/request", url.Values{"email": {"amy+work@example.com"}}, phone)
	code := sender.code()
	if code == "" {
		t.Fatal("no code was sent to the tagged address")
	}
	rec := c.postWith("/verify-code", url.Values{"code": {code}}, phone)
	stRefusedAfterProof(t, "a +tagged form of the address", c, rec.Body.String())
}

// The rule, 2, and "What holds" 8 and 9: a passkey of a suspended address is
// checked as usual, and only then is the person shown the suspension. No
// session starts, and the passkey is kept. A passkey that fails its check
// is answered as for anyone.
func TestStandingPasskeySignInRefusedOnlyAfterProof(t *testing.T) {
	srv, sender, admin := stServer(t)
	c := newClient(t, srv.Handler())
	offer := phoneSignIn(t, c, sender, stAmy)
	a := passkeytest.New()
	if rec := register(t, c, a, offer.Body.String(), nil); rec.Code != http.StatusOK {
		t.Fatalf("register: %d", rec.Code)
	}
	stSuspend(t, admin, stAmy)

	// A signature that does not verify.
	bad := newClient(t, srv.Handler())
	page := bad.get("/login", phone).Body.String()
	as := a.SignIn(pkRPID, pkOrigin, attr(t, page, "challenge"))
	sig := slices.Clone(as.Signature)
	sig[len(sig)-1] ^= 0xff
	rec := postAssertion(bad, as.CredentialID, as.ClientDataJSON, as.AuthenticatorData, sig, as.UserHandle)
	if strings.Contains(html.UnescapeString(rec.Body.String()), msgStandingSuspended) {
		t.Error("a passkey that failed its check was told of the suspension")
	}
	if bad.cookies[session.SessionCookie] != nil {
		t.Error("a failed passkey started a session")
	}

	good := newClient(t, srv.Handler())
	rec = signInWith(t, good, a)
	stRefusedAfterProof(t, "passkey", good, rec.Body.String())
	if pks, _ := srv.store.ListPasskeys(context.Background(), stAmy); len(pks) != 1 {
		t.Errorf("amy holds %d passkeys after the refusal, want the 1 she had", len(pks))
	}
}

// "What holds" 9: a refused sign-in spends nothing. A passkey setup code an
// administrator issued is still there, and no passkey is added.
func TestStandingRefusedSignInSpendsNothing(t *testing.T) {
	srv, sender, admin := stServer(t)
	pkrSaveCode(t, srv, stAmy, pkrCode)
	stSuspend(t, admin, stAmy)
	c := newClient(t, srv.Handler())
	sender.reset()
	c.postWith("/request", url.Values{"email": {stAmy}}, phone)
	code := sender.code()
	if code == "" {
		t.Fatal("no code")
	}
	rec := c.postWith("/verify-code", url.Values{"code": {code}}, phone)
	stRefusedAfterProof(t, "email code with a setup code waiting", c, rec.Body.String())
	if strings.Contains(rec.Body.String(), `data-challenge=`) {
		t.Error("the refused sign-in offered to add a passkey")
	}
	if _, found, err := srv.store.GetPasskeySetupCode(context.Background(), stAmy); err != nil || !found {
		t.Errorf("the setup code was spent or lost (found %v, err %v)", found, err)
	}
	if pks, _ := srv.store.ListPasskeys(context.Background(), stAmy); len(pks) != 0 {
		t.Errorf("a passkey was added: %d", len(pks))
	}
}

// The rule, 2, and "What holds" 9, with review finding 1: an invitation's
// code step for a suspended address sends a code, as for anyone, and after
// proof refuses without accepting the invitation or giving its role. The
// invitation stays open, and once access is restored it can be accepted.
func TestStandingInvitationNotAcceptedWhileSuspended(t *testing.T) {
	standardOnly(t)
	srv, sender, ml, admin := inviteAdmin(t)
	const kim = "k.lee@metro.example"
	invite(t, admin, adminInviteForm(kim))
	mail := ml.waitFor(1, invitationsTo(kim))
	if len(mail) != 1 {
		t.Fatalf("invitation emails = %d", len(mail))
	}
	link := inviteLinkIn(t, mail[0])
	token := strings.TrimPrefix(link, "/invite/")
	stSuspend(t, admin, kim)

	p := newClient(t, srv.Handler())
	p.get(link, nil)
	sender.reset()
	if rec := p.postForm("/invite/send", url.Values{"token": {token}}); rec.Code != http.StatusOK {
		t.Fatalf("send the code = %d; rule 8 answers the address as any other", rec.Code)
	}
	code := sender.code()
	if code == "" {
		t.Fatal("no code was sent to the invited, suspended address")
	}
	rec := p.postForm("/verify-code", url.Values{"code": {code}})
	stRefusedAfterProof(t, "invitation", p, rec.Body.String())
	ctx := context.Background()
	if as, _ := srv.store.ListRoleAssignments(ctx, "enquiries"); len(as) != 0 {
		t.Errorf("the refused sign-in gave the invitation's role: %+v", as)
	}
	invs, _ := srv.store.ListInvitations(ctx)
	if len(invs) != 1 || !invs[0].Open(srv.now()) {
		t.Fatalf("the invitation was spent: %+v", invs)
	}

	stRestore(t, admin, kim)
	p = newClient(t, srv.Handler())
	sender.reset()
	p.postForm("/invite/send", url.Values{"token": {token}})
	if code = sender.code(); code == "" {
		t.Fatal("no code after the restore")
	}
	if rec := p.postForm("/verify-code", url.Values{"code": {code}}); rec.Code != http.StatusFound {
		t.Fatalf("after the restore the invitation cannot be accepted: %d", rec.Code)
	}
	if as, _ := srv.store.ListRoleAssignments(ctx, "enquiries"); len(as) != 1 || as[0].Ref != kim {
		t.Errorf("after the restore the invitation gave %+v", as)
	}
}

// "What holds" 5 at the server: staff, a member (visiting) and a guest are
// each signed out by a suspension, and none can sign in again.
func TestStandingStopsStaffMembersAndGuests(t *testing.T) {
	standardOnly(t)
	srv, sender := guestServer(t)
	admin := newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)
	testGuardApp(t, srv, "clinic")
	const kim, guest = "kim@metro.example", "stranger@elsewhere.org"
	mustAssign(t, srv, store.RoleAssignment{App: "clinic", Role: "user", Kind: store.AssignPerson, Ref: kim, How: store.AssignedByAdmin})
	mustAssign(t, srv, store.RoleAssignment{App: "clinic", Role: "user", Kind: store.AssignPerson, Ref: stAmy, How: store.AssignedByAdmin})

	staff, member, visitor := newClient(t, srv.Handler()), newClient(t, srv.Handler()), newClient(t, srv.Handler())
	loginAs(t, staff, sender, stAmy, nil)
	loginAs(t, member, sender, kim, nil)
	loginGuest(t, visitor, sender, guest)
	if id := readSession(t, srv, member); id.Kind != session.KindMember {
		t.Fatalf("kim's session is of kind %q, want a member's", id.Kind)
	}
	if id := readSession(t, srv, visitor); id.Kind != session.KindGuest {
		t.Fatalf("the stranger's session is of kind %q, want a guest's", id.Kind)
	}
	checks := []struct {
		name  string
		c     *client
		guard map[string]string
		addr  string
		rd    string
	}{
		{"staff", staff, roleGuard("clinic", ""), stAmy, ""},
		{"member", member, roleGuard("clinic", ""), kim, ""},
		{"guest", visitor, guardFor("apply"), guest, openHostRD},
	}
	for _, x := range checks {
		if rec := x.c.get("/verify", x.guard); rec.Code != http.StatusOK {
			t.Fatalf("control: %s at its app = %d", x.name, rec.Code)
		}
	}
	for _, x := range checks {
		stSuspend(t, admin, x.addr)
	}
	for _, x := range checks {
		if rec := x.c.get("/verify", x.guard); rec.Code == http.StatusOK {
			t.Errorf("%s: still admitted after the suspension", x.name)
		}
		again := newClient(t, srv.Handler())
		sender.reset()
		again.postForm("/request", url.Values{"email": {x.addr}, "rd": {x.rd}})
		code := sender.code()
		if code == "" {
			t.Errorf("%s: no code sent", x.name)
			continue
		}
		rec := again.postForm("/verify-code", url.Values{"code": {code}, "rd": {x.rd}})
		stRefusedAfterProof(t, x.name+" signing in again", again, rec.Body.String())
	}
}

// "What holds" 2 and 3, a suspension landing while a sign-in is under way:
// after the code (or the passkey) has been accepted and before the session
// starts. The store hook posts the suspension at that moment, from the
// sysadmin's browser, on the same server. No session starts, and an
// invitation the code step names is not accepted (review finding 1).
//
// The hook runs before the sign-in takes the session lock, so the order is
// fixed: the suspension holds the lock first. The other order (a session
// started just before the lock is taken by the suspension) is the
// "sessions end first" case, covered by TestStandingSuspendEndsEverySession.
func TestStandingSuspensionDuringASignInIsHonoured(t *testing.T) {
	t.Run("email code", func(t *testing.T) {
		srv, sender, admin := stServer(t)
		h := stHook(srv)
		h.codeFor, h.afterCode = stAmy, func() { stSuspend(t, admin, stAmy) }
		c := newClient(t, srv.Handler())
		sender.reset()
		c.postWith("/request", url.Values{"email": {stAmy}}, phone)
		code := sender.code()
		if code == "" {
			t.Fatal("no code")
		}
		rec := c.postWith("/verify-code", url.Values{"code": {code}}, phone)
		if h.take(&h.afterCode) != nil {
			t.Fatal("the hook did not run")
		}
		stRefusedAfterProof(t, "a code accepted as the suspension landed", c, rec.Body.String())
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
		h := stHook(srv)
		h.afterPasskey = func() { stSuspend(t, admin, stAmy) }
		p := newClient(t, srv.Handler())
		rec := signInWith(t, p, a)
		if h.take(&h.afterPasskey) != nil {
			t.Fatal("the hook did not run")
		}
		stRefusedAfterProof(t, "a passkey accepted as the suspension landed", p, rec.Body.String())
		if got := srv.liveSessionsNow(stAmy, srv.now()); len(got) != 0 {
			t.Errorf("%d sessions of amy are held", len(got))
		}
	})
	t.Run("invitation", func(t *testing.T) {
		standardOnly(t)
		srv, sender, ml, admin := inviteAdmin(t)
		const kim = "k.lee@metro.example"
		invite(t, admin, adminInviteForm(kim))
		mail := ml.waitFor(1, invitationsTo(kim))
		if len(mail) != 1 {
			t.Fatalf("invitation emails = %d", len(mail))
		}
		token := strings.TrimPrefix(inviteLinkIn(t, mail[0]), "/invite/")
		h := stHook(srv)
		h.codeFor, h.afterCode = kim, func() { stSuspend(t, admin, kim) }
		p := newClient(t, srv.Handler())
		sender.reset()
		p.postForm("/invite/send", url.Values{"token": {token}})
		code := sender.code()
		if code == "" {
			t.Fatal("no code")
		}
		rec := p.postForm("/verify-code", url.Values{"code": {code}})
		if h.take(&h.afterCode) != nil {
			t.Fatal("the hook did not run")
		}
		stRefusedAfterProof(t, "an invitation's code accepted as the suspension landed", p, rec.Body.String())
		ctx := context.Background()
		if as, _ := srv.store.ListRoleAssignments(ctx, "enquiries"); len(as) != 0 {
			t.Errorf("the invitation's role was given: %+v", as)
		}
		if invs, _ := srv.store.ListInvitations(ctx); len(invs) != 1 || !invs[0].Open(srv.now()) {
			t.Errorf("the invitation was spent: %+v", invs)
		}
	})
}

// "What holds" 12: if the store cannot say whether an address is suspended,
// a proven sign-in is refused (and not admitted as in good standing), and a
// member reader is given no list.
func TestStandingFailsClosedWhenTheStoreCannotBeRead(t *testing.T) {
	srv, sender, _ := stServer(t)
	h := stHook(srv)
	h.unreadable = true
	c := newClient(t, srv.Handler())
	sender.reset()
	c.postWith("/request", url.Values{"email": {stAmy}}, phone)
	code := sender.code()
	if code == "" {
		t.Fatal("no code; /request must not read standing (review finding 12)")
	}
	rec := c.postWith("/verify-code", url.Values{"code": {code}}, phone)
	if c.cookies[session.SessionCookie] != nil {
		t.Error("a sign-in went ahead while standing could not be read")
	}
	if rec.Code < http.StatusInternalServerError {
		t.Errorf("the refusal answered %d; a fault is answered as unavailable", rec.Code)
	}

	msrv, mh := membersServer(t)
	stHook(msrv).unreadable = true
	if rec := membersGet(mh, "/v1/groups/coordinators/members", digestToken, nil); rec.Code == http.StatusOK {
		t.Errorf("a member reader was given a list while standing could not be read: %s", rec.Body.String())
	}
}

// The rule, 4: an app that reads a list's members is not given a suspended
// address, and is given it again once access is restored.
func TestStandingMemberReadersOmitTheAddress(t *testing.T) {
	srv, mh := membersServer(t)
	read := func() []string {
		t.Helper()
		rec := membersGet(mh, "/v1/groups/coordinators/members", digestToken, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("members = %d %s", rec.Code, rec.Body.String())
		}
		var got struct {
			Members []string `json:"members"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		return got.Members
	}
	if got := read(); !slices.Equal(got, []string{stAmy, stBob}) {
		t.Fatalf("control: %v", got)
	}
	ctx := context.Background()
	if err := srv.store.SuspendAccess(ctx, stAmy, "admin@example.com", srv.now()); err != nil {
		t.Fatal(err)
	}
	srv.forgetRoles()
	if got := read(); !slices.Equal(got, []string{stBob}) {
		t.Errorf("with amy suspended the answer is %v, want bob alone", got)
	}
	if err := srv.store.RestoreAccess(ctx, stAmy); err != nil {
		t.Fatal(err)
	}
	srv.forgetRoles()
	if got := read(); !slices.Equal(got, []string{stAmy, stBob}) {
		t.Errorf("after the restore the answer is %v", got)
	}
}

// Review finding 6: a sysadmin cannot create an invitation for a suspended
// address, so no invitation email reaches its mailbox.
func TestStandingNoInvitationToASuspendedAddress(t *testing.T) {
	standardOnly(t)
	_, _, ml, admin := inviteAdmin(t)
	const kim = "k.lee@metro.example"
	stSuspend(t, admin, kim)
	form := adminInviteForm(kim)
	form.Set("csrf", csrfOf(t, admin, "/admin/invitations/new"))
	admin.postForm("/admin/invitations/check", form)
	admin.postForm("/admin/invitations", form)
	if mail := ml.waitFor(0, invitationsTo(kim)); len(mail) != 0 {
		t.Errorf("an invitation was emailed to the suspended address")
	}
}
