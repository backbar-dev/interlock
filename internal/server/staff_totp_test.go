package server

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/internal/authz"
	"github.com/backbar-dev/interlock/internal/config"
	"github.com/backbar-dev/interlock/internal/session"
	"github.com/backbar-dev/interlock/internal/store"
)

func staffAuthenticatorServer(t *testing.T) (*Server, *captureSender, *client, *client) {
	t.Helper()
	standardOnly(t)
	awayFromPeriodEnd(t)
	srv, sender := rolesServerWith(t, func(c *config.Config) {
		c.DataClass = config.DataClassHealth
		c.TOTPEnabled = true
		c.PasskeysEnabled = false
	})
	srv.appRoles.Apps["enquiries"].Passkey = true
	for _, app := range []string{"canteen", "enquiries"} {
		mustAssign(t, srv, store.RoleAssignment{App: app, Role: "user", Kind: store.AssignPerson, Ref: pkrAmy, How: store.AssignedByAdmin})
	}
	const admin = "admin@example.com"
	secret := provisionTOTP(t, srv, admin)
	issuer := newClient(t, srv.Handler())
	loginAs(t, issuer, sender, admin, nil)
	if rec := stepUp(t, issuer, totpNow(t, secret, time.Now()), ""); rec.Code != http.StatusFound {
		t.Fatalf("admin step = %d", rec.Code)
	}
	staff := newClient(t, srv.Handler())
	loginAs(t, staff, sender, pkrAmy, nil)
	return srv, sender, issuer, staff
}

func TestStaffAuthenticatorAtHealthApp(t *testing.T) {
	srv, sender, issuer, c := staffAuthenticatorServer(t)
	header := guardFor("canteen")
	header["X-Forwarded-Uri"] = "/list?open=1"
	const target = "https://canteen.example.com/list?open=1"
	waiting := func() {
		t.Helper()
		rec := c.get("/verify", header)
		if rec.Code != http.StatusFound || rec.Header().Get("Location") != srv.stepUpURL(target) {
			t.Fatalf("email only should lead to the second step: %d %q", rec.Code, rec.Header().Get("Location"))
		}
	}
	waiting()
	person := issuer.get(personHref(pkrAmy), nil)
	if person.Code != http.StatusOK || !strings.Contains(person.Body.String(), `action="/admin/totp/code"`) {
		t.Fatalf("no setup action on the person's page (%d)", person.Code)
	}
	setup := createSetupCode(t, issuer, pkrAmy)
	waiting()
	if rec := enterSetupCode(t, c, setup); rec.Code != http.StatusSeeOther {
		t.Fatalf("setup was refused %d", rec.Code)
	}
	waiting()
	secret := pendingKey(t, c.get("/totp", nil).Body.String())
	before := sessionOf(t, srv, c)
	code := totpNow(t, secret, time.Now())
	csrf := extractCSRF(t, c.get("/totp", nil).Body.String())
	rec := c.postForm("/totp/setup/confirm", url.Values{"code": {code}, "csrf": {csrf}, "rd": {target}})
	if rec.Code != http.StatusFound || strings.Contains(rec.Header().Get("Location"), "/admin/") {
		t.Fatalf("after setup = %d", rec.Code)
	}
	after := sessionOf(t, srv, c)
	waitForMail(t, srv)
	notices := setupNotices(sender, pkrAmy, msgTOTPMailSubject)
	if len(notices) != 1 {
		t.Fatal("expected one setup notice for the member")
	}
	for _, body := range []string{notices[0].Text, notices[0].HTML} {
		if !strings.Contains(body, srv.cfg.PublicURL+ownSessionsPath) || strings.Contains(body, "/admin/") ||
			strings.Contains(body, "sysadmin") || strings.Contains(body, setup) || strings.Contains(body, secret) {
			t.Error("staff notice should link to their own sessions without admin instructions or secrets")
		}
	}
	if strings.Contains(issuer.get(personHref(pkrAmy), nil).Body.String(), `action="/admin/totp/code"`) {
		t.Fatal("setup action offered for an existing authenticator")
	}
	if after.SID == before.SID || after.Auth != before.Auth || after.TOTP || isAdminSession(after) || srv.adminStepFresh(after) {
		t.Fatal("setup did not rotate the session while preserving the original sign-in and staff tier")
	}
	if rec := c.get("/verify", header); rec.Code != http.StatusOK {
		t.Fatalf("staff access after pairing = %d", rec.Code)
	}
	if rec := c.get("/verify", guardFor("enquiries")); rec.Code == http.StatusOK {
		t.Fatal("TOTP satisfied an explicit passkey requirement")
	}
	if rec := c.get("/admin/", nil); rec.Code == http.StatusOK {
		t.Fatal("staff opened admin")
	}
	if _, ok, err := srv.store.GetTOTPSecret(context.Background(), pkrAmy); err != nil || ok {
		t.Fatal("staff factor installed as an admin credential")
	}
	other := newClient(t, srv.Handler())
	loginAs(t, other, sender, pkrAmy, nil)
	if rec := other.get("/verify", header); rec.Code == http.StatusOK {
		t.Fatal("other email session inherited the step")
	}
	if rec := stepUp(t, other, code, target); rec.Code != http.StatusUnauthorized {
		t.Fatalf("confirmation code replay = %d", rec.Code)
	}
	if rec := stepUp(t, other, totpNow(t, secret, time.Now().Add(30*time.Second)), target); rec.Code != http.StatusFound {
		t.Fatalf("returning staff = %d", rec.Code)
	}
	if other.get("/verify", header).Code != http.StatusOK {
		t.Fatal("returning staff still locked out")
	}
	if other.cookies[session.SessionCookie] == nil || sessionOf(t, srv, other).StaffStep <= 1 {
		t.Fatal("no new session")
	}
	// A setup code is for a first authenticator only: replacement follows
	// removal (TestStaffAuthenticatorRemoveThenReplace). A stale admin-scoped
	// form must leave both accounts and both staff sessions alone.
	adminSecret := provisionTOTP(t, srv, pkrAmy)
	page := issuer.get(personHref(pkrAmy), nil).Body.String()
	if strings.Contains(page, `action="/admin/totp/code"`) {
		t.Error("staff replacement offered")
	}
	if rec := issuer.postForm("/admin/totp/remove", url.Values{
		"email": {pkrAmy}, "csrf": {extractCSRF(t, page)}, "account": {"admin"},
	}); rec.Code != http.StatusBadRequest {
		t.Errorf("staff removal with scope admin returned %d", rec.Code)
	}
	if got, has := storedSecret(t, srv, store.StaffTOTPKey(pkrAmy)); !has || got != secret {
		t.Error("staff credential changed")
	}
	if got, has := storedSecret(t, srv, pkrAmy); !has || got != adminSecret {
		t.Error("administrator credential changed")
	}
	if c.get("/verify", header).Code != http.StatusOK || other.get("/verify", header).Code != http.StatusOK {
		t.Error("a rejected removal affected staff sessions")
	}
}

func TestStaffAuthenticatorPairingDeadline(t *testing.T) {
	srv, _, issuer, staff := staffAuthenticatorServer(t)
	ctx := context.Background()
	setup := createSetupCode(t, issuer, pkrAmy)
	code, ok, err := srv.store.GetTOTPSetupCode(ctx, store.StaffTOTPKey(pkrAmy))
	if err != nil || !ok {
		t.Fatal("no setup code")
	}
	code.ExpiresAt = srv.now().Add(2 * time.Minute).Truncate(time.Second)
	if err := srv.store.SaveTOTPSetupCode(ctx, code); err != nil {
		t.Fatal(err)
	}
	if enterSetupCode(t, staff, setup).Code != http.StatusSeeOther {
		t.Fatal("setup was refused")
	}
	page := staff.get("/totp", nil).Body.String()
	want := code.ExpiresAt.In(srv.loc).Format("3:04:05 pm MST")
	if !strings.Contains(page, want) || strings.Contains(page, "15 minutes") {
		t.Error("pairing screen promised more time than the setup code allowed")
	}
	createSetupCode(t, issuer, pkrAmy)
	page = staff.get("/totp", nil).Body.String()
	if strings.Contains(page, `class="setup-qr"`) ||
		strings.Contains(page, "sysadmin") || strings.Contains(page, msgSetupKeyExpired) {
		t.Error("replaced code should lead to a current setup code without admin instructions")
	}
}

func TestStaffAuthenticatorOnlyAtHealth(t *testing.T) {
	srv, _, issuer, c := staffAuthenticatorServer(t)
	srv.cfg.DataClass = config.DataClassPersonal
	if rec := c.get("/totp", nil); rec.Code == http.StatusOK {
		t.Fatal("staff TOTP setup outside a health server")
	}
	rec := issuer.postForm("/admin/totp/code", url.Values{"email": {pkrAmy}, "csrf": {adminCSRF(t, issuer, "/admin/totp")}})
	if reSetupCodeShown.Match(rec.Body.Bytes()) || rec.Code == http.StatusOK {
		t.Fatal("issued code outside health")
	}
}

// The setup proof is for a single address and session. A staff member
// cannot use a bootstrap code, even while the first admin still needs it.
func TestStaffAuthenticatorSeparation(t *testing.T) {
	srv, sender, issuer, staff := staffAuthenticatorServer(t)
	ctx := context.Background()
	code := createSetupCode(t, issuer, pkrAmy)
	other := newClient(t, srv.Handler())
	loginAs(t, other, sender, "pat@example.com", nil)
	if rec := enterSetupCode(t, other, code); rec.Code != http.StatusUnauthorized {
		t.Fatalf("different address: %d", rec.Code)
	}
	if rec := enterSetupCode(t, staff, code); rec.Code != http.StatusSeeOther {
		t.Fatalf("member: %d", rec.Code)
	}
	key := pendingKey(t, staff.get("/totp", nil).Body.String())
	another := newClient(t, srv.Handler())
	loginAs(t, another, sender, pkrAmy, nil)
	if reSetupKey.Match(another.get("/totp", nil).Body.Bytes()) {
		t.Fatal("secret visible in another session")
	}
	if rec := confirmAtDoor(t, another, totpNow(t, key, time.Now())); rec.Code != http.StatusConflict {
		t.Fatalf("another session confirmed: %d", rec.Code)
	}
	if err := srv.store.DeleteTOTPSecret(ctx, "admin@example.com"); err != nil {
		t.Fatal(err)
	}
	srv.cfg.TOTPSetupCode = firstCodeForTest
	if _, ok, err := srv.firstCodeHonoured(ctx); err != nil || !ok {
		t.Fatal("first setup code not enabled in fixture")
	}
	if rec := enterSetupCode(t, other, firstCodeForTest); rec.Code != http.StatusUnauthorized {
		t.Fatalf("staff used bootstrap: %d", rec.Code)
	}
	if rec := confirmAtDoor(t, staff, totpNow(t, key, time.Now())); rec.Code != http.StatusFound {
		t.Fatalf("confirm = %d", rec.Code)
	}
	if _, ok, err := srv.firstCodeHonoured(ctx); err != nil || !ok {
		t.Fatal("staff spent admin bootstrap")
	}
	if _, ok, err := srv.store.GetTOTPSetupCode(ctx, store.StaffTOTPKey(pkrAmy)); err != nil || ok {
		t.Fatal("confirmed code remains available")
	}
}

func TestStaffAuthenticatorLosesEligibility(t *testing.T) {
	for _, reason := range []string{"suspended", "promoted", "role restored", "domain restored", "replacement", "deadline", "pairing timeout", "disabled"} {
		t.Run(reason, func(t *testing.T) {
			srv, _, issuer, staff := staffAuthenticatorServer(t)
			ctx := context.Background()
			account := store.StaffTOTPKey(pkrAmy)
			setup := createSetupCode(t, issuer, pkrAmy)
			code, ok, err := srv.store.GetTOTPSetupCode(ctx, account)
			if !ok || err != nil || code.ExpiresAt.Sub(code.CreatedAt) != 24*time.Hour {
				t.Fatal("setup must last one day")
			}
			if rec := enterSetupCode(t, staff, setup); rec.Code != http.StatusSeeOther {
				t.Fatalf("member: %d", rec.Code)
			}
			page := staff.get("/totp", nil).Body.String()
			key := pendingKey(t, page)
			form := url.Values{"code": {totpNow(t, key, time.Now())}, "csrf": {extractCSRF(t, page)}}
			id := sessionOf(t, srv, staff)
			pending, ok, err := srv.store.GetTOTPPending(ctx, id.SID)
			if err != nil || !ok || pending.ExpiresAt.After(srv.now().Add(15*time.Minute)) {
				t.Fatal("pairing lifetime")
			}
			waitForMail(t, srv)
			switch reason {
			case "suspended":
				stSuspend(t, issuer, pkrAmy)
				rec := issuer.postForm("/admin/totp/code", url.Values{"email": {pkrAmy}, "csrf": {adminCSRF(t, issuer, "/admin/totp")}})
				if reSetupCodeShown.Match(rec.Body.Bytes()) {
					t.Fatal("issued while suspended")
				}
			case "promoted":
				srv.cfg.AdminEmails = append(srv.cfg.AdminEmails, pkrAmy)
				srv.policy = authz.NewPolicy(srv.cfg.AdminEmails)
				if rec := enterSetupCode(t, staff, setup); rec.Code != http.StatusUnauthorized {
					t.Fatalf("used staff setup at admin door: %d", rec.Code)
				}
			case "role restored":
				unseedStaff(t, srv)
				seedStaff(t, srv, "example.com")
			case "domain restored":
				if err := srv.store.RemoveGroupDomain(ctx, staffHarnessGroup, "example.com"); err != nil {
					t.Fatal(err)
				}
				if err := srv.store.AddGroupDomain(ctx, staffHarnessGroup, "example.com"); err != nil {
					t.Fatal(err)
				}
				srv.forgetRoles()
			case "replacement":
				createSetupCode(t, issuer, pkrAmy)
			case "deadline":
				code.ExpiresAt = time.Unix(srv.now().Unix(), 0)
				if err := srv.store.SaveTOTPSetupCode(ctx, code); err != nil {
					t.Fatal(err)
				}
			case "pairing timeout":
				pending.ExpiresAt = time.Unix(srv.now().Unix(), 0)
				if err := srv.store.SaveTOTPPending(ctx, pending, srv.now()); err != nil {
					t.Fatal(err)
				}
			case "disabled":
				srv.cfg.TOTPEnabled = false
			}
			if reSetupKey.Match(staff.get("/totp", nil).Body.Bytes()) {
				t.Fatal("stale pairing still displayed")
			}
			staff.postForm("/totp/setup/confirm", form)
			if yes, err := srv.store.AnyTOTPSecret(ctx, []string{pkrAmy, account}); err != nil || yes {
				t.Fatal("a stale confirmation installed a factor")
			}
			if staff.get("/verify", guardFor("canteen")).Code == http.StatusOK {
				t.Fatal("a stale setup opened the app")
			}
		})
	}
}

func TestStaffAuthenticatorDoesNotFollowPromotion(t *testing.T) {
	srv, _, issuer, staff := staffAuthenticatorServer(t)
	if rec := enterSetupCode(t, staff, createSetupCode(t, issuer, pkrAmy)); rec.Code != http.StatusSeeOther {
		t.Fatal(rec.Code)
	}
	key := pendingKey(t, staff.get("/totp", nil).Body.String())
	if rec := confirmAtDoor(t, staff, totpNow(t, key, time.Now())); rec.Code != http.StatusFound {
		t.Fatal(rec.Code)
	}
	waitForMail(t, srv)
	id := sessionOf(t, srv, staff)
	ctx := context.Background()
	if !srv.staffStepFresh(ctx, id) {
		t.Fatal("no staff step")
	}
	rows, err := srv.store.ListSessions(ctx, srv.now())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, row := range rows {
		if row.ID == id.SID {
			found = row.StaffStep == id.StaffStep && !row.TOTP
		}
	}
	if !found {
		t.Fatal("staff scope did not persist")
	}
	stale := *id
	stale.StaffStep = srv.now().Add(-adminStepMaxAge).Unix()
	stale.Auth = stale.StaffStep
	if srv.staffStepFresh(ctx, &stale) {
		t.Fatal("staff step did not expire")
	}
	stale.StaffStep = srv.now().Add(time.Minute).Unix()
	if srv.staffStepFresh(ctx, &stale) {
		t.Fatal("accepted future proof")
	}
	srv.cfg.AdminEmails = append(srv.cfg.AdminEmails, pkrAmy)
	srv.policy = authz.NewPolicy(srv.cfg.AdminEmails)
	if srv.staffStepFresh(ctx, id) || srv.adminStepFresh(id) || srv.adminTierHeld(id) {
		t.Fatal("step survived promotion")
	}
	if rec := staff.get("/admin/", nil); rec.Code == http.StatusOK {
		t.Fatal("promoted session opened admin")
	}
	if rec := staff.get("/totp", nil); !strings.Contains(rec.Body.String(), `action="/totp/setup"`) {
		t.Fatal("promoted staff authenticator became admin credential")
	}
	if _, _, ok := srv.checkAdminCode(httptest.NewRequest(http.MethodPost, "/totp", nil), pkrAmy, totpNow(t, key, time.Now().Add(30*time.Second)), srv.now()); ok {
		t.Fatal("admin verifier accepted staff credential")
	}
}

func TestStaffAuthenticatorOneConfirmation(t *testing.T) {
	srv, sender, issuer, first := staffAuthenticatorServer(t)
	second := newClient(t, srv.Handler())
	loginAs(t, second, sender, pkrAmy, nil)
	setup := createSetupCode(t, issuer, pkrAmy)
	forms := make([]url.Values, 2)
	keys := make([]string, 2)
	clients := []*client{first, second}
	for i, c := range clients {
		if rec := enterSetupCode(t, c, setup); rec.Code != http.StatusSeeOther {
			t.Fatal(rec.Code)
		}
		page := c.get("/totp", nil).Body.String()
		keys[i] = pendingKey(t, page)
		forms[i] = url.Values{"csrf": {extractCSRF(t, page)}, "code": {totpNow(t, keys[i], time.Now())}}
	}
	start := make(chan struct{})
	result := make(chan struct{}, 2)
	var status [2]int
	for i, c := range clients {
		go func() {
			<-start
			status[i] = c.postForm("/totp/setup/confirm", forms[i]).Code
			result <- struct{}{}
		}()
	}
	close(start)
	<-result
	<-result
	// An ended session can also get a redirect. Match access and the
	// stored credential to the same browser, regardless of response order.
	saved, ok := storedSecret(t, srv, store.StaffTOTPKey(pkrAmy))
	if !ok {
		t.Fatal("no staff authenticator saved")
	}
	admitted := 0
	for i, c := range clients {
		opened := c.get("/verify", guardFor("canteen")).Code == http.StatusOK
		if opened != (keys[i] == saved) || opened && status[i] != http.StatusFound || status[i] >= 500 {
			t.Fatalf("confirmation %d returned %d, access = %t, matched = %t", i, status[i], opened, keys[i] == saved)
		}
		if opened {
			admitted++
		}
	}
	if admitted != 1 {
		t.Fatalf("admitted %d sessions", admitted)
	}
	again := issuer.postForm("/admin/totp/code", url.Values{"email": {pkrAmy}, "csrf": {adminCSRF(t, issuer, "/admin/totp")}})
	if again.Code != http.StatusConflict || reSetupCodeShown.Match(again.Body.Bytes()) {
		t.Fatal("staff setup allowed factor replacement")
	}
}

func TestStaffAuthenticatorRequiresBothProofs(t *testing.T) {
	srv, _, issuer, staff := staffAuthenticatorServer(t)
	ctx := context.Background()
	id := sessionOf(t, srv, staff)
	if !srv.staffAtDoor(ctx, id) {
		t.Fatal("staff not eligible")
	}
	for _, kind := range []string{session.KindGuest, session.KindMember, session.KindSmoke, session.KindBreakGlass} {
		other := *id
		other.Kind = kind
		if srv.staffAtDoor(ctx, &other) {
			t.Errorf("took setup as %q", kind)
		}
	}
	fromPasskey := *id
	fromPasskey.PK = 11
	if srv.staffAtDoor(ctx, &fromPasskey) {
		t.Fatal("passkey substituted for email during enrolment")
	}
	for _, addr := range []string{"user@elsewhere.example", "admin+staff@example.com", "malformed"} {
		response := issuer.postForm("/admin/totp/code", url.Values{"email": {addr}, "csrf": {adminCSRF(t, issuer, "/admin/totp")}})
		if response.Code == http.StatusOK || reSetupCodeShown.Match(response.Body.Bytes()) {
			t.Fatal("issued to an ineligible address")
		}
	}
	if rec := issuer.postForm("/admin/totp/code", url.Values{"email": {pkrAmy}}); rec.Code != http.StatusForbidden {
		t.Fatal("issued without a form token")
	}
	rec := staff.postForm("/admin/totp/code", url.Values{"email": {"pat@example.com"}, "csrf": {extractCSRF(t, staff.get("/totp", nil).Body.String())}})
	if rec.Code == http.StatusOK || reSetupCodeShown.Match(rec.Body.Bytes()) {
		t.Fatal("issued without an admin session")
	}
	setup := createSetupCode(t, issuer, pkrAmy)
	if rec := staff.postForm("/totp/setup", url.Values{"code": {setup}}); rec.Code != http.StatusForbidden {
		t.Fatalf("setup without a form token: %d", rec.Code)
	}
	if rec := enterSetupCode(t, staff, setup); rec.Code != http.StatusSeeOther {
		t.Fatal(rec.Code)
	}
	if rec := confirmAtDoor(t, staff, "invalid"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong first code = %d", rec.Code)
	}
	if rec := staff.get("/verify", guardFor("canteen")); rec.Code == http.StatusOK {
		t.Fatal("admitted with an invalid first code")
	}
}

func TestStaffSetupAcrossRestart(t *testing.T) {
	srv, _, issuer, _ := staffAuthenticatorServer(t)
	ctx := context.Background()
	mustAssign(t, srv, store.RoleAssignment{App: "canteen", Role: "user", Kind: store.AssignDomainGroup, Ref: staffHarnessGroup})
	createSetupCode(t, issuer, pkrAmy)
	waitForMail(t, srv)
	key := store.StaffTOTPKey(pkrAmy)
	code, has, err := srv.store.GetTOTPSetupCode(ctx, key)
	if err != nil || !has {
		t.Fatal("no staff code before restart", err)
	}
	cfg := *srv.cfg
	restart := func(want bool) {
		t.Helper()
		if _, err := New(&cfg, srv.store, srv.sender); err != nil {
			t.Fatal(err)
		}
		after, has, err := srv.store.GetTOTPSetupCode(ctx, key)
		if err != nil || has != want || has && code.CodeHash != after.CodeHash {
			t.Fatalf("same staff code after restart: got %t want %t (%v)", has, want, err)
		}
	}
	restart(true)
	cfg.AdminEmails = append(cfg.AdminEmails, pkrAmy)
	restart(false)
	cfg.AdminEmails = srv.cfg.AdminEmails
	restart(false)
}

func TestStaffSetupLimitMessage(t *testing.T) {
	srv, _, issuer, c := staffAuthenticatorServer(t)
	if rec := enterSetupCode(t, c, createSetupCode(t, issuer, pkrAmy)); rec.Code != http.StatusSeeOther {
		t.Fatal(rec.Code)
	}
	day := srv.codeDay(srv.now())
	for i := 0; i < maxDailyWrongTOTP; i++ {
		if _, err := srv.store.AddWrongTOTPCode(context.Background(), pkrAmy, day); err != nil {
			t.Fatal(err)
		}
	}
	rec := confirmAtDoor(t, c, "000000")
	if rec.Code != http.StatusTooManyRequests || strings.Contains(rec.Body.String(), "admin passkey") || !strings.Contains(rec.Body.String(), msgStaffLockedToday) {
		t.Fatalf("daily limit gave staff the wrong instructions (%d)", rec.Code)
	}
	msg, status, _ := srv.checkStoredCode(httptest.NewRequest(http.MethodPost, "/totp", nil), pkrAmy, store.StaffTOTPKey(pkrAmy), "000000", srv.now())
	if status != http.StatusTooManyRequests || msg != msgStaffLockedToday {
		t.Fatal("returning staff got the wrong limit message")
	}
}

// A code can be valid at form submission and expire during the store reads.
type advanceOnAttempt struct {
	store.Store
	advance func()
}

func (a advanceOnAttempt) ReserveTOTPAttempt(ctx context.Context, email string, d time.Duration, now time.Time) (int, error) {
	n, err := a.Store.ReserveTOTPAttempt(ctx, email, d, now)
	a.advance()
	return n, err
}

func TestStaffSetupExpiresDuringConfirmation(t *testing.T) {
	srv, _, issuer, c := staffAuthenticatorServer(t)
	if rec := enterSetupCode(t, c, createSetupCode(t, issuer, pkrAmy)); rec.Code != http.StatusSeeOther {
		t.Fatal(rec.Code)
	}
	waitForMail(t, srv)
	page := c.get("/totp", nil).Body.String()
	secret := pendingKey(t, page)
	now := srv.now()
	srv.now = func() time.Time { return now }
	srv.store = advanceOnAttempt{srv.store, func() { now = now.Add(totpPendingTTL) }}
	rec := c.postForm("/totp/setup/confirm", url.Values{"csrf": {extractCSRF(t, page)}, "code": {totpNow(t, secret, now)}})
	if rec.Code != http.StatusConflict {
		t.Fatalf("expired pairing returned %d", rec.Code)
	}
	if _, ok := storedSecret(t, srv, store.StaffTOTPKey(pkrAmy)); ok {
		t.Fatal("expired pairing saved")
	}
}

func TestStaffSetupWithdrawalScope(t *testing.T) {
	srv, _, issuer, _ := staffAuthenticatorServer(t)
	ctx := context.Background()
	createSetupCode(t, issuer, pkrAmy)
	const other = "pat@example.com.au"
	for _, account := range []string{store.StaffTOTPKey(other), pkrAmy} {
		if err := srv.store.SaveTOTPSetupCode(ctx, store.TOTPSetupCode{Email: account, CodeHash: "fixture", CreatedAt: srv.now(), ExpiresAt: srv.now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	unseedStaff(t, srv)
	for _, account := range []string{store.StaffTOTPKey(other), pkrAmy} {
		if code, ok, err := srv.store.GetTOTPSetupCode(ctx, account); err != nil || !ok || code.CodeHash != "fixture" {
			t.Fatalf("unrelated code changed for %s", account)
		}
	}
	if _, ok, err := srv.store.GetTOTPSetupCode(ctx, store.StaffTOTPKey(pkrAmy)); ok || err != nil {
		t.Fatal("withdrawn staff setup remained", err)
	}
}

// A staff member at the day's cap on wrong authenticator codes raises the
// staff alert, which speaks of signing in and names no admin step.
func TestStaffTOTPDailyCapAlert(t *testing.T) {
	srv, sender, _, _ := staffAuthenticatorServer(t)
	start := time.Date(2026, time.December, 16, 12, 0, 0, 0, time.UTC)
	clock := start
	srv.now = func() time.Time { return clock }
	req := httptest.NewRequest(http.MethodPost, "/totp", nil)
	req.RemoteAddr = "192.0.2.1:1234"
	key := func() (totpKey, bool) { return totpKey{plain: "JBSWY3DPEHPK3PXP"}, true }
	waitForMail(t, srv)
	sender.reset()
	for i := range maxDailyWrongTOTP {
		clock = start.Add(time.Duration(i/4) * 16 * time.Minute)
		if got := srv.checkTOTPCode(req, pkrAmy, "000000", key, nil, clock); got != codeWrong {
			t.Fatalf("wrong code %d: %v", i+1, got)
		}
	}
	waitForMail(t, srv)
	got := setupNotices(sender, "admin@example.com", "Authenticator codes for "+pkrAmy+" have reached the daily limit on wrong codes")
	if len(got) != 1 {
		t.Fatalf("%d staff alerts, want 1", len(got))
	}
	for _, body := range []string{got[0].Text, html.UnescapeString(got[0].HTML)} {
		for _, want := range []string{"at the second step of signing in", "If the person was not trying to sign in, someone who has signed in as them", "you may wish to check with them"} {
			if !strings.Contains(body, want) {
				t.Errorf("the staff alert does not say %q", want)
			}
		}
		for _, not := range []string{"admin pages", "admin passkey", "ask them"} {
			if strings.Contains(body, not) {
				t.Errorf("the staff alert says %q", not)
			}
		}
	}
}
