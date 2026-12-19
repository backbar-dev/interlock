package server

import (
	"context"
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
	// Removing the staff credential ends both sessions and permits a
	// replacement, without touching an earlier administrator credential.
	adminSecret := provisionTOTP(t, srv, pkrAmy)
	page := issuer.get(personHref(pkrAmy), nil).Body.String()
	if !strings.Contains(page, `action="/admin/totp/remove"`) || !strings.Contains(page, `name="account" value="staff"`) {
		t.Error("no staff removal on the person's page")
	}
	remove := func(scope string) int {
		return issuer.postForm("/admin/totp/remove", url.Values{
			"email": {pkrAmy}, "csrf": {extractCSRF(t, page)}, "account": {scope},
		}).Code
	}
	if remove("admin") != http.StatusBadRequest || c.get("/verify", header).Code != http.StatusOK {
		t.Fatal("a stale form affected the current account")
	}
	if remove("staff") != http.StatusFound {
		t.Fatal("staff removal failed")
	}
	if _, has := storedSecret(t, srv, store.StaffTOTPKey(pkrAmy)); has {
		t.Error("removed authenticator still usable")
	}
	if secret, has := storedSecret(t, srv, pkrAmy); !has || secret != adminSecret {
		t.Error("administrator credential changed")
	}
	if c.get("/verify", header).Code == http.StatusOK || other.get("/verify", header).Code == http.StatusOK {
		t.Error("a session survived removal")
	}
	createSetupCode(t, issuer, pkrAmy)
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
	for _, reason := range []string{"suspended", "promoted", "replacement", "deadline", "pairing timeout", "disabled"} {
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
	clients := []*client{first, second}
	for i, c := range clients {
		if rec := enterSetupCode(t, c, setup); rec.Code != http.StatusSeeOther {
			t.Fatal(rec.Code)
		}
		page := c.get("/totp", nil).Body.String()
		forms[i] = url.Values{"csrf": {extractCSRF(t, page)}, "code": {totpNow(t, pendingKey(t, page), time.Now())}}
	}
	start := make(chan struct{})
	result := make(chan int, 2)
	for i, c := range clients {
		go func(c *client, form url.Values) {
			<-start
			result <- c.postForm("/totp/setup/confirm", form).Code
		}(c, forms[i])
	}
	close(start)
	a, b := <-result, <-result
	if (a == http.StatusFound) == (b == http.StatusFound) {
		t.Fatalf("confirmation responses = %d, %d", a, b)
	}
	admitted := 0
	for _, c := range clients {
		if c.get("/verify", guardFor("canteen")).Code == http.StatusOK {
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
