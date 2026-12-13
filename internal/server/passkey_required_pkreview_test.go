package server

// Independent review of the @require passkey rule and the setup code
// (design-docs/proposals/verified-passkeys.md). Each test drives the real
// handlers and asserts a property from the design.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/internal/authz"
	"github.com/backbar-dev/interlock/internal/config"
	"github.com/backbar-dev/interlock/internal/otp"
	"github.com/backbar-dev/interlock/internal/passkey/passkeytest"
	"github.com/backbar-dev/interlock/internal/session"
	"github.com/backbar-dev/interlock/internal/store"
)

// A setup code in the setup alphabet, with none of I, L, O or U.
const pkrCode = "ABCDEFGHJKMNPQRSTVWXYZ0123"

const (
	pkrAmy = "user@example.com"
	pkrBob = "other@example.com"
)

var pkrCSRF = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

// pkrServer is a passkeys-on server with one @require passkey app, vault, in which
// both people hold the user role by a person assignment of their own.
func pkrServer(t *testing.T) (*Server, *captureSender) {
	t.Helper()
	standardOnly(t)
	srv, sender := pkServer(t, nil)
	testGuardApp(t, srv, "vault")
	srv.appRoles.Apps["vault"].Passkey = true
	for _, who := range []string{pkrAmy, pkrBob} {
		mustAssign(t, srv, store.RoleAssignment{App: "vault", Role: "user", Kind: store.AssignPerson, Ref: who, How: store.AssignedByAdmin})
	}
	if !srv.verifiedPasskeysOn() {
		t.Fatal("the rule is not on")
	}
	return srv, sender
}

func pkrSaveCode(t *testing.T, srv *Server, email, code string) {
	t.Helper()
	now := srv.now()
	if err := srv.store.SavePasskeySetupCode(context.Background(), store.PasskeySetupCode{
		Email: email, CodeHash: otp.Hash(code), CreatedBy: "admin@example.com", CreatedAt: now, ExpiresAt: now.Add(passkeySetupCodeTTL),
	}); err != nil {
		t.Fatal(err)
	}
}

func pkrEnterCode(t *testing.T, c *client, code string) *httptest.ResponseRecorder {
	t.Helper()
	page := c.get("/passkeys", phone).Body.String()
	m := pkrCSRF.FindStringSubmatch(page)
	if m == nil {
		t.Fatal("no CSRF token on the passkeys page")
	}
	return c.postWith("/passkeys/setup-code", url.Values{"csrf": {m[1]}, "code": {code}}, phone)
}

func pkrVerified(t *testing.T, srv *Server, email string) (all, verified int) {
	t.Helper()
	list, err := srv.store.ListPasskeys(context.Background(), email)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range list {
		all++
		if p.Verified {
			verified++
		}
	}
	return all, verified
}

func pkrRegCookie(c *client) *http.Cookie {
	for name, ck := range c.cookies {
		if strings.HasSuffix(name, session.PasskeyRegCookie) {
			cp := *ck
			return &cp
		}
	}
	return nil
}

func pkrVault(t *testing.T, c *client) *httptest.ResponseRecorder {
	return c.get("/verify", guardFor("vault"))
}

// pkrEnrol signs email in by emailed code on a fresh client, enters a setup
// code an administrator issued, and adds a passkey with it.
func pkrEnrol(t *testing.T, srv *Server, sender *captureSender, email string) *passkeytest.Authenticator {
	t.Helper()
	c := newClient(t, srv.Handler())
	phoneSignIn(t, c, sender, email)
	pkrSaveCode(t, srv, email, pkrCode)
	rec := pkrEnterCode(t, c, pkrCode)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), msgPkSetupReady) {
		t.Fatalf("setup code: %d", rec.Code)
	}
	a := passkeytest.New()
	if rec := register(t, c, a, rec.Body.String(), nil); rec.Code != http.StatusOK {
		t.Fatalf("register with the setup code: %d %s", rec.Code, rec.Body.String())
	}
	if _, v := pkrVerified(t, srv, email); v != 1 {
		t.Fatalf("%s holds %d verified passkeys after enrolment, want 1", email, v)
	}
	return a
}

// The rule: only a session started with a verified passkey is admitted, and
// a renewal neither loses nor gains the mark.
func TestPkReviewOnlyAVerifiedPasskeySessionIsAdmitted(t *testing.T) {
	srv, sender := pkrServer(t)
	start := time.Now()
	srv.now = func() time.Time { return start }

	// An emailed-code session.
	byEmail := newClient(t, srv.Handler())
	offer := phoneSignIn(t, byEmail, sender, pkrAmy)
	rec := pkrVault(t, byEmail)
	if rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "pk=1") {
		t.Fatalf("emailed-code session at vault: %d %q, want the passkey denial", rec.Code, rec.Header().Get("Location"))
	}
	// An ordinary passkey, added from the offer.
	plain := passkeytest.New()
	if rec := register(t, byEmail, plain, offer.Body.String(), nil); rec.Code != http.StatusOK {
		t.Fatalf("ordinary register: %d", rec.Code)
	}
	viaPlain := newClient(t, srv.Handler())
	if signInWith(t, viaPlain, plain).Code != http.StatusFound {
		t.Fatal("ordinary passkey sign-in failed")
	}
	if id := readSession(t, srv, viaPlain); id.PKV {
		t.Fatal("an ordinary passkey's session carries the mark")
	}
	if rec := pkrVault(t, viaPlain); rec.Code == http.StatusOK {
		t.Fatal("an ordinary passkey's session was admitted at vault")
	}

	// A verified passkey.
	verified := pkrEnrol(t, srv, sender, pkrAmy)
	viaVerified := newClient(t, srv.Handler())
	if signInWith(t, viaVerified, verified).Code != http.StatusFound {
		t.Fatal("verified passkey sign-in failed")
	}
	if rec := pkrVault(t, viaVerified); rec.Code != http.StatusOK {
		t.Fatalf("a verified passkey's session was refused at vault: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	// After a renewal, both sessions keep what they had.
	srv.now = func() time.Time { return start.Add(31 * time.Minute) }
	if rec := pkrVault(t, viaVerified); rec.Code != http.StatusOK {
		t.Fatalf("a renewal lost the mark: %d", rec.Code)
	}
	if id := readSession(t, srv, viaVerified); !id.PKV || id.PK == 0 {
		t.Fatalf("after renewal: %+v", id)
	}
	if rec := pkrVault(t, viaPlain); rec.Code == http.StatusOK {
		t.Fatal("a renewal gave an ordinary passkey's session the mark")
	}
	if rec := pkrVault(t, byEmail); rec.Code == http.StatusOK {
		t.Fatal("a renewal gave an emailed-code session the mark")
	}
}

// A challenge minted with A's setup code cannot be completed under B's
// session, and stores nothing for either.
func TestPkReviewSetupChallengeIsBoundToItsPerson(t *testing.T) {
	srv, sender := pkrServer(t)
	amy := newClient(t, srv.Handler())
	phoneSignIn(t, amy, sender, pkrAmy)
	pkrSaveCode(t, srv, pkrAmy, pkrCode)
	rec := pkrEnterCode(t, amy, pkrCode)
	if !strings.Contains(rec.Body.String(), msgPkSetupReady) {
		t.Fatalf("setup code refused: %d", rec.Code)
	}
	ck := pkrRegCookie(amy)
	if ck == nil {
		t.Fatal("no registration challenge cookie after the setup code")
	}
	bob := newClient(t, srv.Handler())
	phoneSignIn(t, bob, sender, pkrBob)
	bob.cookies[ck.Name] = ck
	register(t, bob, passkeytest.New(), rec.Body.String(), nil)
	if _, v := pkrVerified(t, srv, pkrBob); v != 0 {
		t.Fatal("Bob gained a verified passkey with Amy's challenge")
	}
	if _, ok, _ := srv.store.GetPasskeySetupCode(context.Background(), pkrAmy); !ok {
		t.Error("Bob's attempt spent Amy's setup code")
	}
}

// A setup challenge is single-use: replaying the cookie after the passkey
// was stored adds no second verified passkey.
func TestPkReviewSetupChallengeIsSingleUse(t *testing.T) {
	srv, sender := pkrServer(t)
	c := newClient(t, srv.Handler())
	phoneSignIn(t, c, sender, pkrAmy)
	pkrSaveCode(t, srv, pkrAmy, pkrCode)
	page := pkrEnterCode(t, c, pkrCode).Body.String()
	ck := pkrRegCookie(c)
	if register(t, c, passkeytest.New(), page, nil).Code != http.StatusOK {
		t.Fatal("first registration failed")
	}
	c.cookies[ck.Name] = ck
	register(t, c, passkeytest.New(), page, nil)
	if _, v := pkrVerified(t, srv, pkrAmy); v != 1 {
		t.Fatalf("a replayed challenge left %d verified passkeys, want 1", v)
	}
}

// One code, two browsers of the same person, both accept the code: only one
// verified passkey is stored.
func TestPkReviewOneCodeTwoBrowsers(t *testing.T) {
	srv, sender := pkrServer(t)
	pkrSaveCode(t, srv, pkrAmy, pkrCode)
	var pages []string
	var clients []*client
	for range 2 {
		c := newClient(t, srv.Handler())
		phoneSignIn(t, c, sender, pkrAmy)
		rec := pkrEnterCode(t, c, pkrCode)
		if !strings.Contains(rec.Body.String(), msgPkSetupReady) {
			t.Fatalf("setup code refused: %d", rec.Code)
		}
		pages, clients = append(pages, rec.Body.String()), append(clients, c)
	}
	var wg sync.WaitGroup
	for i := range clients {
		wg.Add(1)
		go func() {
			defer wg.Done()
			register(t, clients[i], passkeytest.New(), pages[i], nil)
		}()
	}
	wg.Wait()
	if _, v := pkrVerified(t, srv, pkrAmy); v != 1 {
		t.Fatalf("one setup code made %d verified passkeys", v)
	}
}

// The rule switched off between the code and the registration: the passkey
// is stored as an ordinary one, and switching the rule back on does not
// admit its session.
func TestPkReviewRuleSwitchedOffMidway(t *testing.T) {
	srv, sender := pkrServer(t)
	c := newClient(t, srv.Handler())
	phoneSignIn(t, c, sender, pkrAmy)
	pkrSaveCode(t, srv, pkrAmy, pkrCode)
	page := pkrEnterCode(t, c, pkrCode).Body.String()
	srv.appRoles.Apps["vault"].Passkey = false
	a := passkeytest.New()
	register(t, c, a, page, nil)
	srv.appRoles.Apps["vault"].Passkey = true
	if all, v := pkrVerified(t, srv, pkrAmy); v != 0 || all != 1 {
		t.Fatalf("passkeys %d verified %d after a registration while the rule was off", all, v)
	}
	s := newClient(t, srv.Handler())
	if signInWith(t, s, a).Code != http.StatusFound {
		t.Fatal("sign-in failed")
	}
	if pkrVault(t, s).Code == http.StatusOK {
		t.Fatal("a passkey added while the rule was off was admitted at vault")
	}
}

// The setup code stands in for the recent emailed code (the owner's decision
// of 14 December 2026): a session started with an ordinary passkey, and an
// emailed-code session that is no longer recent, can each add a verified
// passkey with it. Without the setup code G18 holds as before.
func TestPkReviewSetupCodeStandsInForARecentEmailedCode(t *testing.T) {
	srv, sender := pkrServer(t)
	start := time.Now()
	srv.now = func() time.Time { return start }
	c := newClient(t, srv.Handler())
	offer := phoneSignIn(t, c, sender, pkrAmy)
	a := passkeytest.New()
	register(t, c, a, offer.Body.String(), nil)

	viaPasskey := newClient(t, srv.Handler())
	if signInWith(t, viaPasskey, a).Code != http.StatusFound {
		t.Fatal("passkey sign-in failed")
	}
	// Without a setup code a passkey-started session is offered no
	// ceremony.
	if page := viaPasskey.get("/passkeys", phone).Body.String(); strings.Contains(page, "data-challenge") {
		t.Fatal("a passkey-started session was offered a ceremony with no setup code")
	}
	// A wrong code gives no ceremony either.
	pkrSaveCode(t, srv, pkrAmy, pkrCode)
	if rec := pkrEnterCode(t, viaPasskey, "AAAAAAAAAAAAAAAAAAAAAAAAAA"); rec.Code != http.StatusUnauthorized || strings.Contains(rec.Body.String(), "data-challenge") {
		t.Fatalf("a wrong setup code: %d", rec.Code)
	}
	rec := pkrEnterCode(t, viaPasskey, pkrCode)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), msgPkSetupReady) {
		t.Fatalf("a passkey-started session with the right setup code: %d", rec.Code)
	}
	if rec := register(t, viaPasskey, passkeytest.New(), rec.Body.String(), nil); rec.Code != http.StatusOK {
		t.Fatalf("register from a passkey-started session: %d %s", rec.Code, rec.Body.String())
	}
	if all, v := pkrVerified(t, srv, pkrAmy); all != 2 || v != 1 {
		t.Fatalf("passkeys %d, verified %d, want 2 and 1", all, v)
	}

	// A stale emailed-code session, with a new code.
	srv.now = func() time.Time { return start.Add(passkeyFreshness + time.Minute) }
	pkrSaveCode(t, srv, pkrAmy, pkrCode)
	rec = pkrEnterCode(t, c, pkrCode)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), msgPkSetupReady) {
		t.Fatalf("a stale session with the right setup code: %d", rec.Code)
	}
	if rec := register(t, c, passkeytest.New(), rec.Body.String(), nil); rec.Code != http.StatusOK {
		t.Fatalf("register from a stale session: %d", rec.Code)
	}
	if _, v := pkrVerified(t, srv, pkrAmy); v != 2 {
		t.Fatalf("verified %d, want 2", v)
	}
}

// The stand-in is the code, not the page: a setup challenge whose code has
// been replaced stores nothing from a session that is not recent, and the
// session gains no ordinary passkey by it.
func TestPkReviewAStaleSessionGainsNothingFromAReplacedCode(t *testing.T) {
	srv, sender := pkrServer(t)
	start := time.Now()
	srv.now = func() time.Time { return start }
	c := newClient(t, srv.Handler())
	phoneSignIn(t, c, sender, pkrAmy)
	srv.now = func() time.Time { return start.Add(passkeyFreshness + time.Minute) }
	pkrSaveCode(t, srv, pkrAmy, pkrCode)
	rec := pkrEnterCode(t, c, pkrCode)
	if rec.Code != http.StatusOK {
		t.Fatalf("setup code: %d", rec.Code)
	}
	pkrSaveCode(t, srv, pkrAmy, "BBBBBBBBBBBBBBBBBBBBBBBBBB")
	if rec := register(t, c, passkeytest.New(), rec.Body.String(), nil); rec.Code == http.StatusOK {
		t.Fatal("a replaced setup code added a passkey")
	}
	if all, _ := pkrVerified(t, srv, pkrAmy); all != 0 {
		t.Fatalf("%d passkeys stored, want none", all)
	}
}

// The setup code does not stand in for an administrator's second factor.
func TestPkReviewSetupCodeDoesNotStandInForTheAdminStep(t *testing.T) {
	srv, _ := pkrServer(t)
	srv.cfg.TOTPEnabled = true
	now := srv.now().Unix()
	if srv.mayUseSetupCode(&session.Identity{Email: "admin@example.com", Auth: now}, authz.RoleAdmin) {
		t.Error("an administrator who has not passed the second factor may use a setup code")
	}
	if !srv.mayUseSetupCode(&session.Identity{Email: pkrAmy, Auth: 1, PK: 7}, authz.RoleUser) {
		t.Error("a person's passkey-started session may not use a setup code")
	}
}

// Wrong codes are counted before the comparison: once the per-person limit
// is reached, the right code is refused too. A person with no pending code
// gets the same answer as one with a wrong code.
func TestPkReviewSetupCodeLimitAppliesBeforeTheComparison(t *testing.T) {
	srv, sender := pkrServer(t)
	c := newClient(t, srv.Handler())
	phoneSignIn(t, c, sender, pkrAmy)
	// No code yet: the answer for "none" ...
	none := pkrEnterCode(t, c, pkrCode)
	pkrSaveCode(t, srv, pkrAmy, pkrCode)
	// ... and for a wrong one.
	wrong := pkrEnterCode(t, c, "ZZZZZZZZZZZZZZZZZZZZZZZZZZ")
	if none.Code != wrong.Code || strings.Contains(none.Body.String(), msgPkSetupWrong) != strings.Contains(wrong.Body.String(), msgPkSetupWrong) {
		t.Errorf("no pending code (%d) and a wrong code (%d) answer differently", none.Code, wrong.Code)
	}
	for i := 2; i < srv.cfg.OTPMaxAttempts; i++ {
		pkrEnterCode(t, c, "ZZZZZZZZZZZZZZZZZZZZZZZZZZ")
	}
	// The limit is now used up (OTPMaxAttempts wrong); the right code is
	// refused.
	rec := pkrEnterCode(t, c, pkrCode)
	if rec.Code == http.StatusOK || strings.Contains(rec.Body.String(), msgPkSetupReady) {
		t.Fatalf("after %d wrong codes the right code was accepted: %d", srv.cfg.OTPMaxAttempts, rec.Code)
	}
	// The same person on another client is held by the same limit.
	c2 := newClient(t, srv.Handler())
	phoneSignIn(t, c2, sender, pkrAmy)
	if rec := pkrEnterCode(t, c2, pkrCode); strings.Contains(rec.Body.String(), msgPkSetupReady) {
		t.Fatal("the per-person limit did not hold across browsers")
	}
}

// The administrator's page: admin only, CSRF, 404 when off, no header
// injection through the address, and the code it shows works once.
func TestPkReviewAdminIssuingHandler(t *testing.T) {
	srv, sender := pkrServer(t)
	ctx := context.Background()

	user := newClient(t, srv.Handler())
	loginAs(t, user, sender, pkrBob, nil)
	if rec := user.get("/admin/passkey-codes", nil); rec.Code == http.StatusOK {
		t.Fatal("a non-administrator opened the setup-code page")
	}
	user.postForm("/admin/passkey-codes", url.Values{"email": {pkrBob}})
	if _, ok, _ := srv.store.GetPasskeySetupCode(ctx, pkrBob); ok {
		t.Fatal("a non-administrator created a setup code")
	}

	admin := newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)
	page := admin.get("/admin/passkey-codes", nil)
	if page.Code != http.StatusOK {
		t.Fatalf("admin page: %d", page.Code)
	}
	m := pkrCSRF.FindStringSubmatch(page.Body.String())
	if m == nil {
		t.Fatal("no CSRF token on the admin page")
	}
	admin.postForm("/admin/passkey-codes", url.Values{"email": {pkrAmy}})
	if _, ok, _ := srv.store.GetPasskeySetupCode(ctx, pkrAmy); ok {
		t.Fatal("a setup code was created without a CSRF token")
	}
	for _, bad := range []string{pkrAmy + "\r\nBcc: x@evil.example.net", pkrAmy + "\nX: y", "\"a\r\nb\"@example.com"} {
		admin.postForm("/admin/passkey-codes", url.Values{"csrf": {m[1]}, "email": {bad}})
		if _, ok, _ := srv.store.GetPasskeySetupCode(ctx, normalizeEmail(bad)); ok {
			t.Errorf("a setup code was created for %q", bad)
		}
	}
	rec := admin.postForm("/admin/passkey-codes", url.Values{"csrf": {m[1]}, "email": {"  User@Example.com "}})
	if rec.Code != http.StatusOK {
		t.Fatalf("create: %d", rec.Code)
	}
	code := regexp.MustCompile(`[0-9A-Z]{4}(?:-[0-9A-Z]{2,4}){6}`).FindString(rec.Body.String())
	if code == "" {
		t.Fatal("the code is not on the page")
	}
	if _, ok, _ := srv.store.GetPasskeySetupCode(ctx, pkrAmy); !ok {
		t.Fatal("the code was not stored under the normalised address")
	}
	// The person uses it once.
	c := newClient(t, srv.Handler())
	phoneSignIn(t, c, sender, pkrAmy)
	r1 := pkrEnterCode(t, c, strings.ToLower(code))
	if !strings.Contains(r1.Body.String(), msgPkSetupReady) {
		t.Fatalf("the administrator's code was refused: %d", r1.Code)
	}
	register(t, c, passkeytest.New(), r1.Body.String(), nil)
	if _, v := pkrVerified(t, srv, pkrAmy); v != 1 {
		t.Fatalf("verified passkeys = %d", v)
	}
	if r2 := pkrEnterCode(t, c, code); strings.Contains(r2.Body.String(), msgPkSetupReady) {
		t.Fatal("a spent code was accepted again")
	}
	// Audit.
	evs, err := srv.store.ListAdminEvents(ctx, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	{
		saw := map[string]bool{}
		for _, e := range evs {
			saw[e.Action] = true
		}
		if !saw[store.AdminActionPasskeySetupCode] || !saw[store.AdminActionPasskeySetupUsed] {
			t.Errorf("admin audit lacks the code or its use: %v", saw)
		}
	}
	// Off: 404.
	srv.appRoles.Apps["vault"].Passkey = false
	if rec := admin.get("/admin/passkey-codes", nil); rec.Code != http.StatusNotFound {
		t.Errorf("with the rule off the admin page answers %d", rec.Code)
	}
	if rec := c.postWith("/passkeys/setup-code", url.Values{"code": {code}}, phone); rec.Code != http.StatusNotFound {
		t.Errorf("with the rule off the setup-code handler answers %d", rec.Code)
	}
}

// The denial page: pk=1 changes wording only for a signed-in person while
// the rule is on, and rd never leaves the domain.
func TestPkReviewDeniedPage(t *testing.T) {
	srv, sender := pkrServer(t)
	anon := newClient(t, srv.Handler())
	rec := anon.get("/denied?pk=1&rd="+url.QueryEscape("https://evil.example.net/x"), nil)
	if strings.Contains(rec.Body.String(), msgPkNeededLead) {
		t.Error("the passkey wording was shown to someone not signed in")
	}
	if strings.Contains(rec.Body.String(), "evil.example.net") {
		t.Error("a foreign rd reached the denial page")
	}
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, pkrAmy, nil)
	if !strings.Contains(c.get("/denied?pk=1", nil).Body.String(), msgPkNeededLead) {
		t.Error("the passkey wording is missing for a signed-in person")
	}
	srv.appRoles.Apps["vault"].Passkey = false
	if strings.Contains(c.get("/denied?pk=1", nil).Body.String(), msgPkNeededLead) {
		t.Error("the passkey wording was shown with the rule off")
	}
}

// Removing the verified passkey ends its session at once.
func TestPkReviewRemovingTheVerifiedPasskeyEndsItsSession(t *testing.T) {
	srv, sender := pkrServer(t)
	a := pkrEnrol(t, srv, sender, pkrAmy)
	s := newClient(t, srv.Handler())
	if signInWith(t, s, a).Code != http.StatusFound || pkrVault(t, s).Code != http.StatusOK {
		t.Fatal("verified session not admitted")
	}
	list, _ := srv.store.ListPasskeys(context.Background(), pkrAmy)
	owner := newClient(t, srv.Handler())
	phoneSignIn(t, owner, sender, pkrAmy)
	page := owner.get("/passkeys", phone).Body.String()
	m := pkrCSRF.FindStringSubmatch(page)
	owner.postWith("/passkeys/"+strconv.FormatInt(list[0].ID, 10)+"/remove", url.Values{"csrf": {m[1]}}, phone)
	if rec := pkrVault(t, s); rec.Code == http.StatusOK {
		t.Fatal("the removed verified passkey's session is still admitted")
	}
}

// Design, "The rule": the person "must still hold a role in the app"; no
// listed network is admitted. A person with a verified passkey but no role
// of their own in vault, inside a network that holds vault's user role, is
// refused; the same network without a session is sent to sign in.
//
// EXPECTED TO FAIL against the change under review (policy.heldBySession
// counts the network's role as the person's).
func TestPkReviewNetworkRoleDoesNotAdmitAVerifiedPersonWithoutARole(t *testing.T) {
	standardOnly(t)
	srv, sender := pkServer(t, func(c *config.Config) {
		c.NetworkRanges = map[string][]netip.Prefix{"ward": {netip.MustParsePrefix("10.0.0.0/8")}}
	})
	testGuardApp(t, srv, "vault")
	srv.appRoles.Apps["vault"].Passkey = true
	mustAssign(t, srv, store.RoleAssignment{App: "vault", Role: "user", Kind: store.AssignNetwork, Ref: "ward"})

	if rec := pkrVault(t, newClient(t, srv.Handler())); rec.Code == http.StatusOK {
		t.Fatal("the network was admitted with no session")
	}
	// carol@example.com is staff (the harness domain group) and holds no
	// role of her own in vault.
	const carol = "carol@example.com"
	a := pkrEnrol(t, srv, sender, carol)
	s := newClient(t, srv.Handler())
	if signInWith(t, s, a).Code != http.StatusFound {
		t.Fatal("verified sign-in failed")
	}
	if rec := pkrVault(t, s); rec.Code == http.StatusOK {
		t.Fatalf("a verified passkey with no role of its owner's was admitted at vault by the network's role (Remote-User %q)", rec.Header().Get("Remote-User"))
	}
}
