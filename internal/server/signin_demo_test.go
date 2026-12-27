//go:build demo

package server

import (
	"bytes"
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"html"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/internal/config"
	"github.com/backbar-dev/interlock/internal/demo"
	"github.com/backbar-dev/interlock/internal/email"
	"github.com/backbar-dev/interlock/internal/session"
	"github.com/backbar-dev/interlock/internal/store"
)

const (
	testRD      = "https://enquiries.demo.test/"
	testRoleMap = "admin\tenquiries\tadmin\nadmin\tenquiries\tuser\nmember\tenquiries\tuser\n"
	adminAddr   = "admin@example.com"
	memberAddr  = "member@example.com"
)

// demoWorld is a demonstration server with its mailbox and the two shared
// accounts' roles, on the demonstration's domain.
type demoWorld struct {
	srv  *Server
	mail *demo.Mailbox
	st   *store.SQLite
}

func newDemoWorld(t *testing.T) *demoWorld {
	t.Helper()
	return newDemoWorldWith(t, 50, nil)
}

func newDemoWorldWith(t *testing.T, maxSignIns int, adjust func(*config.Config)) *demoWorld {
	t.Helper()
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	srv, _ := testServerNoStaff(t, func(c *config.Config) {
		c.PublicURL = "https://auth.demo.test"
		c.Domain = "demo.test"
		c.DemoDomain = "demo.test"
		c.CookieDomain = ".demo.test"
		c.DefaultRedirect = testRD
		c.AdminEmails = nil
		c.EmailBackend = "capture"
		c.EmailFrom = ""
		c.AppRolesFile = write("app-roles.tsv", testAppRoles)
		c.DemoPersonaRolesFile = write("persona-roles.tsv", testRoleMap)
		if adjust != nil {
			adjust(c)
		}
	})
	withSigner(t, srv)
	mb := demo.NewMailbox(maxSignIns, 10, 50, srv.cfg.OTPTTL)
	srv.sender = mb
	st, ok := srv.store.(*store.SQLite)
	if !ok {
		t.Fatalf("the test server's store is %T", srv.store)
	}
	if err := srv.StartDemo(st); err != nil {
		t.Fatal(err)
	}
	return &demoWorld{srv: srv, mail: mb, st: st}
}

// csrfOf is the form token a browser's cookie holds, as the page's hidden
// field carries it.
func demoCSRF(c *client) string {
	for name, ck := range c.cookies {
		if strings.Contains(name, session.CSRFCookie) {
			return ck.Value
		}
	}
	return ""
}

// ownPost posts a form from the sign-in host's own page.
func (w *demoWorld) ownPost(c *client, path string, form url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Host = w.srv.authHost()
	req.Header.Set("Origin", w.srv.publicOrigin())
	return c.do(req)
}

// choose opens the sign-in page and sends the code of the account as.
func (w *demoWorld) choose(t *testing.T, c *client, as string) *httptest.ResponseRecorder {
	t.Helper()
	if rec := c.get("/login?rd="+url.QueryEscape(testRD), nil); rec.Code != http.StatusOK {
		t.Fatalf("/login: %d", rec.Code)
	}
	return w.ownPost(c, "/demo/send", url.Values{"csrf": {demoCSRF(c)}, "as": {as}, "rd": {testRD}})
}

var reInboxCode = regexp.MustCompile(`data-code="(\d+)"`)

// inboxCode is the code the code page's inbox panel shows, or "".
func inboxCode(page string) string {
	m := reInboxCode.FindStringSubmatch(page)
	if m == nil {
		return ""
	}
	return m[1]
}

// codePage is the code page this browser is shown.
func (w *demoWorld) codePage(t *testing.T, c *client) string {
	t.Helper()
	rec := c.get("/demo/code", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("/demo/code: %d %.300s", rec.Code, rec.Body)
	}
	return rec.Body.String()
}

// signIn signs a browser in as the account as, through the panel's code.
func (w *demoWorld) signIn(t *testing.T, c *client, as string) {
	t.Helper()
	if rec := w.choose(t, c, as); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/demo/code" {
		t.Fatalf("/demo/send: %d to %q %.300s", rec.Code, rec.Header().Get("Location"), rec.Body)
	}
	code := inboxCode(w.codePage(t, c))
	if code == "" {
		t.Fatal("the inbox panel shows no code")
	}
	if rec := w.ownPost(c, "/verify-code", url.Values{"code": {code}, "rd": {testRD}}); rec.Code/100 != 3 || !strings.HasPrefix(rec.Header().Get("Location"), testRD) {
		t.Fatalf("/verify-code: %d to %q %.300s", rec.Code, rec.Header().Get("Location"), rec.Body)
	}
}

// sessionsOf is how many live sessions carry address.
func (w *demoWorld) sessionsOf(address string) int {
	w.srv.live.mu.Lock()
	defer w.srv.live.mu.Unlock()
	n := 0
	for _, x := range w.srv.live.byID {
		if x.Email == address {
			n++
		}
	}
	return n
}

// stateOf is the browser's sign-in state.
func (w *demoWorld) stateOf(t *testing.T, c *client) *session.State {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, ck := range c.cookies {
		req.AddCookie(ck)
	}
	st, ok := w.srv.sessions.ReadState(req, w.srv.now())
	if !ok {
		t.Fatal("the browser holds no sign-in state")
	}
	return st
}

// guardAsks is what the gateway answers a role guard on the app's host.
func guardAsks(c *client, role string) *httptest.ResponseRecorder {
	return c.get("/verify", map[string]string{"X-Auth-App": "enquiries", "X-Auth-Role": role,
		"X-Forwarded-Host": "enquiries.demo.test", "X-Forwarded-Proto": "https", "X-Forwarded-Uri": "/"})
}

// 1, 2, 3: each choice fills a fixed address, sends a real code to a
// throwaway delivery, shows the message beside the code field, and signs
// in the account with its roles. The visitor clicks three times: the
// choice, the button and the code.
func TestDemoSignInAsEachAccount(t *testing.T) {
	w := newDemoWorld(t)
	for _, tc := range []struct {
		as, address string
		roles       string
	}{{"admin", adminAddr, "admin,user"}, {"member", memberAddr, "user"}} {
		t.Run(tc.as, func(t *testing.T) {
			c := newClient(t, w.srv.Handler())
			login := c.get("/login?rd="+url.QueryEscape(testRD), nil)
			page := login.Body.String()
			if login.Code != http.StatusOK || strings.Contains(page, `name="email"`) || !strings.Contains(page, msgDemoLoginTitle) {
				t.Fatalf("/login: %d %.300s", login.Code, page)
			}
			for _, want := range []string{`name="as" value="admin" data-address="admin@example.com"`, `name="as" value="member" data-address="member@example.com"`,
				`<input id="demo-address" type="email" readonly`, msgDemoLoginAdmin, msgDemoLoginMember, html.EscapeString(msgDemoLoginShared)} {
				if !strings.Contains(page, want) {
					t.Errorf("the sign-in page lacks %q", want)
				}
			}
			if strings.Contains(page, `id="demo-address" type="email" readonly tabindex="-1" value="" name=`) || regexp.MustCompile(`id="demo-address"[^>]*name=`).MatchString(page) {
				t.Error("the address field is sent with the form")
			}
			rec := w.ownPost(c, "/demo/send", url.Values{"csrf": {demoCSRF(c)}, "as": {tc.as}, "rd": {testRD}})
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/demo/code" {
				t.Fatalf("/demo/send: %d %q", rec.Code, rec.Header().Get("Location"))
			}
			st := w.stateOf(t, c)
			if !demo.ValidDelivery(st.Email) || !strings.HasPrefix(st.Email, tc.as+".") || st.Handoff == "" {
				t.Fatalf("the sign-in state names %q with nonce %q", st.Email, st.Handoff)
			}
			code := w.codePage(t, c)
			got := inboxCode(code)
			if got == "" || !strings.Contains(code, html.EscapeString(fmt.Sprintf(msgDemoInboxLabel, tc.address))) ||
				!strings.Contains(code, "<strong>"+tc.address+"</strong>") || strings.Contains(code, st.Email) {
				t.Fatalf("the code page: %.2000s", code)
			}
			// The code is genuine: it is the one stored, under the delivery.
			h, live, err := w.st.DemoCodeHash(context.Background(), st.Email, w.srv.now())
			if err != nil || !live || h != w.srv.hashCode(got) {
				t.Fatalf("the panel's code is not the stored one: %v %v", live, err)
			}
			if _, live, _ := w.st.DemoCodeHash(context.Background(), tc.address, w.srv.now()); live {
				t.Error("a code was stored for the shared address")
			}
			if rec := w.ownPost(c, "/verify-code", url.Values{"code": {got}, "rd": {testRD}}); rec.Code/100 != 3 || !strings.HasPrefix(rec.Header().Get("Location"), testRD) {
				t.Fatalf("/verify-code: %d to %q", rec.Code, rec.Header().Get("Location"))
			}
			if w.sessionsOf(tc.address) == 0 || w.sessionsOf(st.Email) != 0 {
				t.Errorf("sessions: %d for the account, %d for the delivery", w.sessionsOf(tc.address), w.sessionsOf(st.Email))
			}
			if _, open := w.mail.Account(st.Email, st.Handoff); open {
				t.Error("the delivery is still open after the sign-in")
			}
			// Apps read the account's address and its seeded roles.
			v := guardAsks(c, "user")
			if v.Code != http.StatusOK || v.Header().Get("Remote-Email") != tc.address || v.Header().Get("Remote-Roles") != tc.roles {
				t.Errorf("the app is told %d %q %q", v.Code, v.Header().Get("Remote-Email"), v.Header().Get("Remote-Roles"))
			}
			// Signed in: the code page sends the visitor on to the app.
			if rec := c.get("/demo/code", nil); rec.Code != http.StatusSeeOther {
				t.Errorf("a signed-in visitor on the code page: %d", rec.Code)
			}
		})
	}
	// The member is refused the administrators' role.
	c := newClient(t, w.srv.Handler())
	w.signIn(t, c, "member")
	if v := guardAsks(c, "admin"); v.Code == http.StatusOK {
		t.Error("the member passed the administrators' guard")
	}
}

// The code page is a GET: a refresh shows the same code and sends nothing
// more.
func TestDemoCodePageRefreshSendsNothing(t *testing.T) {
	w := newDemoWorld(t)
	c := newClient(t, w.srv.Handler())
	w.choose(t, c, "admin")
	st := w.stateOf(t, c)
	first := inboxCode(w.codePage(t, c))
	h1, _, _ := w.st.DemoCodeHash(context.Background(), st.Email, w.srv.now())
	for range 2 {
		page := c.get("/demo/code", nil)
		if page.Header().Get("Cache-Control") != "no-store" || inboxCode(page.Body.String()) != first {
			t.Fatalf("a refresh: %q %q", page.Header().Get("Cache-Control"), inboxCode(page.Body.String()))
		}
	}
	if h2, _, _ := w.st.DemoCodeHash(context.Background(), st.Email, w.srv.now()); h2 != h1 {
		t.Error("a refresh sent a new code")
	}
}

// A visitor who is already signed in and opens the code page again is sent
// on through the address's hand-off, as any other sign-in is, never to the
// return address as it stands.
func TestDemoCodePageSendsASignedInVisitorThroughTheHandoff(t *testing.T) {
	w := newDemoWorld(t)
	signedIn := newClient(t, w.srv.Handler())
	w.signIn(t, signedIn, "member")
	c := newClient(t, w.srv.Handler())
	w.choose(t, c, "member")
	c.cookies[session.SessionCookie] = signedIn.cookies[session.SessionCookie]
	rec := c.get("/demo/code", nil)
	if want := w.srv.loginRedirect(testRD); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != want {
		t.Errorf("a signed-in visitor at the code page: %d to %q, want %q", rec.Code, rec.Header().Get("Location"), want)
	}
	if !strings.HasPrefix(rec.Header().Get("Location"), testRD+"_backbar/start?") {
		t.Errorf("a signed-in visitor was sent to %q, not through the hand-off", rec.Header().Get("Location"))
	}
}

// One visitor can neither read another's code nor sign in with it, even
// when both chose the same account; a state that names another's delivery
// without its nonce is refused.
func TestDemoVisitorsAreKeptApart(t *testing.T) {
	w := newDemoWorld(t)
	a, b := newClient(t, w.srv.Handler()), newClient(t, w.srv.Handler())
	w.choose(t, a, "admin")
	w.choose(t, b, "admin")
	sa, sb := w.stateOf(t, a), w.stateOf(t, b)
	if sa.Email == sb.Email || sa.Handoff == sb.Handoff {
		t.Fatal("two sign-ins share a delivery")
	}
	codeA, codeB := inboxCode(w.codePage(t, a)), inboxCode(w.codePage(t, b))
	if codeA == "" || codeB == "" {
		t.Fatal("a panel shows no code")
	}
	if codeA != codeB {
		// B posts A's code: it is checked against B's delivery.
		w.ownPost(b, "/verify-code", url.Values{"code": {codeA}, "rd": {testRD}})
		if w.sessionsOf(adminAddr) != 0 {
			t.Fatal("A's code signed B in")
		}
	}
	// B's browser carries A's delivery with B's nonce: refused, and A's
	// code does not sign it in.
	forged := newClient(t, w.srv.Handler())
	rec := httptest.NewRecorder()
	if err := w.srv.sessions.SetState(rec, session.State{Email: sa.Email, Redirect: testRD, Handoff: sb.Handoff}, w.srv.cfg.OTPTTL, w.srv.now()); err != nil {
		t.Fatal(err)
	}
	for _, ck := range rec.Result().Cookies() {
		forged.cookies[ck.Name] = ck
	}
	if page := forged.get("/demo/code", nil); page.Code != http.StatusGone || strings.Contains(page.Body.String(), codeA) {
		t.Errorf("a state with another's delivery: %d", page.Code)
	}
	for range 2 {
		forged.cookies = map[string]*http.Cookie{}
		for _, ck := range rec.Result().Cookies() {
			forged.cookies[ck.Name] = ck
		}
		if v := w.ownPost(forged, "/verify-code", url.Values{"code": {codeA}, "rd": {testRD}}); v.Code != http.StatusGone || w.sessionsOf(adminAddr) != 0 {
			t.Errorf("A's code with another's nonce: %d, sessions %d", v.Code, w.sessionsOf(adminAddr))
		}
	}
	forged.cookies = map[string]*http.Cookie{}
	for _, ck := range rec.Result().Cookies() {
		forged.cookies[ck.Name] = ck
	}
	if v := w.ownPost(forged, "/resend-code", url.Values{"rd": {testRD}}); v.Code != http.StatusGone {
		t.Errorf("a resend with another's nonce: %d", v.Code)
	}
	// A still signs in with A's own code, once.
	if v := w.ownPost(a, "/verify-code", url.Values{"code": {codeA}, "rd": {testRD}}); v.Code/100 != 3 || w.sessionsOf(adminAddr) != 1 {
		t.Fatalf("A's own code: %d, sessions %d", v.Code, w.sessionsOf(adminAddr))
	}
	// And B, with B's.
	if v := w.ownPost(b, "/verify-code", url.Values{"code": {codeB}, "rd": {testRD}}); v.Code/100 != 3 || w.sessionsOf(adminAddr) != 2 {
		t.Fatalf("B's own code: %d, sessions %d", v.Code, w.sessionsOf(adminAddr))
	}
}

// A visitor can never name where a code goes: the choice is exactly admin
// or member, once; no address field is read; and the mailbox keeps nothing
// for an address that is not an open delivery.
func TestDemoDeliveryCannotBeAddressed(t *testing.T) {
	w := newDemoWorld(t)
	c := newClient(t, w.srv.Handler())
	c.get("/login", nil)
	csrf := demoCSRF(c)
	other := newClient(t, w.srv.Handler())
	w.choose(t, other, "member")
	delivery := w.stateOf(t, other).Email
	for name, form := range map[string]url.Values{
		"no choice":        {"csrf": {csrf}},
		"an address":       {"csrf": {csrf}, "as": {adminAddr}},
		"a delivery":       {"csrf": {csrf}, "as": {delivery}},
		"another key":      {"csrf": {csrf}, "as": {"owner"}},
		"capitals":         {"csrf": {csrf}, "as": {"Admin"}},
		"two choices":      {"csrf": {csrf}, "as": {"admin", "member"}},
		"twice the same":   {"csrf": {csrf}, "as": {"admin", "admin"}},
		"two destinations": {"csrf": {csrf}, "as": {"admin"}, "rd": {testRD, "https://evil.example/"}},
	} {
		before := w.mail.Len()
		rec := w.ownPost(c, "/demo/send", form)
		if rec.Code != http.StatusBadRequest || w.mail.Len() != before {
			t.Errorf("%s: %d, deliveries %d to %d", name, rec.Code, before, w.mail.Len())
		}
	}
	// An email field beside a good choice is ignored: the code goes to a
	// delivery for the choice.
	rec := w.ownPost(c, "/demo/send", url.Values{"csrf": {csrf}, "as": {"member"}, "email": {"someone@example.org"}, "to": {delivery}})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("a choice with an email field: %d", rec.Code)
	}
	if st := w.stateOf(t, c); !strings.HasPrefix(st.Email, "member.") || st.Email == delivery {
		t.Errorf("the code went to %q", st.Email)
	}
	// /request, which takes a typed address, is closed.
	if r := w.ownPost(newClient(t, w.srv.Handler()), "/request", url.Values{"email": {delivery}}); r.Code != http.StatusNotFound {
		t.Errorf("/request: %d", r.Code)
	}
	// The mailbox keeps a message only for an open delivery.
	ctx := context.Background()
	for _, to := range []string{"someone@example.org", "admin.aaaaaaaaaaaaaaaa@demo.example.invalid", "x@demo.example.invalid"} {
		if err := w.mail.Send(ctx, email.Message{To: to, Text: "123456"}); err == nil {
			t.Errorf("the mailbox kept a message for %s", to)
		}
	}
	if err := w.mail.Send(ctx, email.Message{To: adminAddr, Text: "a notice"}); err != nil {
		t.Errorf("a notice to a shared account: %v", err)
	}
}

// 4: GET /demo/switch only shows a page; only the confirmation's
// same-origin POST with the form token signs out and sends the other
// account's code. The query is read strictly.
func TestDemoSwitch(t *testing.T) {
	w := newDemoWorld(t)
	c := newClient(t, w.srv.Handler())
	w.signIn(t, c, "admin")
	// A GET of every shape changes nothing.
	for _, q := range []string{"as=member", "as=member&rd=" + url.QueryEscape(testRD), "as=admin", "as=owner", "as=", "", "as=member&as=admin",
		"as=member&x=1", "as=Member", "as=member@example.com", "rd=" + url.QueryEscape(testRD)} {
		rec := c.get("/demo/switch?"+q, nil)
		if w.sessionsOf(adminAddr) != 1 || w.sessionsOf(memberAddr) != 0 || w.mail.Len() != 0 {
			t.Fatalf("GET /demo/switch?%s changed something: %d", q, rec.Code)
		}
		switch q {
		case "as=member", "as=member&rd=" + url.QueryEscape(testRD):
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), fmt.Sprintf(msgDemoSwitchTitle, "member")) ||
				!strings.Contains(rec.Body.String(), `name="as" value="member"`) {
				t.Errorf("the confirmation for %q: %d %.300s", q, rec.Code, rec.Body)
			}
		case "as=admin":
			if rec.Code != http.StatusSeeOther {
				t.Errorf("a switch to the current account: %d", rec.Code)
			}
		default:
			if rec.Code != http.StatusBadRequest {
				t.Errorf("GET /demo/switch?%s: %d", q, rec.Code)
			}
		}
	}
	page := c.get("/demo/switch?as=member", nil)
	tok := formValue(page.Body.String(), "csrf")
	// A POST without the form token, or from another site, ends nothing.
	if p := w.ownPost(c, "/demo/switch", url.Values{"as": {"member"}}); p.Code != http.StatusForbidden || w.sessionsOf(adminAddr) != 1 {
		t.Errorf("a switch without the form token: %d", p.Code)
	}
	// (Origin: null without Sec-Fetch-Site is requireSameOrigin's accepted
	// residual; the form token, which another site cannot read, still
	// refuses it, as above.)
	for _, hdr := range []map[string]string{
		{"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"},
		{"Origin": "https://evil.example"},
		{"Origin": "https://auth.demo.test.evil.example"},
		{"Sec-Fetch-Site": "cross-site"},
		{"Origin": "null", "Sec-Fetch-Site": "cross-site"},
	} {
		req := httptest.NewRequest(http.MethodPost, "/demo/switch", strings.NewReader(url.Values{"csrf": {tok}, "as": {"member"}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		if p := c.do(req); p.Code != http.StatusForbidden || w.sessionsOf(adminAddr) != 1 {
			t.Errorf("a cross-origin switch %v: %d", hdr, p.Code)
		}
	}
	// A bad choice with the form token ends nothing.
	if p := w.ownPost(c, "/demo/switch", url.Values{"csrf": {tok}, "as": {"owner"}}); p.Code != http.StatusBadRequest || w.sessionsOf(adminAddr) != 1 {
		t.Errorf("a switch to no account: %d", p.Code)
	}
	p := w.ownPost(c, "/demo/switch", url.Values{"csrf": {tok}, "as": {"member"}, "rd": {testRD}})
	if p.Code != http.StatusSeeOther || p.Header().Get("Location") != "/demo/code" {
		t.Fatalf("the switch: %d %q", p.Code, p.Header().Get("Location"))
	}
	if w.sessionsOf(adminAddr) != 0 {
		t.Error("the administrator is still signed in after the switch")
	}
	code := inboxCode(w.codePage(t, c))
	if st := w.stateOf(t, c); !strings.HasPrefix(st.Email, "member.") || code == "" {
		t.Fatalf("the switch sent the code to %q", st.Email)
	}
	if v := w.ownPost(c, "/verify-code", url.Values{"code": {code}, "rd": {testRD}}); v.Code/100 != 3 || w.sessionsOf(memberAddr) != 1 {
		t.Errorf("the member's code: %d", v.Code)
	}
	// Not signed in, the switch link shows the sign-in page with the
	// account chosen, and sends nothing.
	fresh := newClient(t, w.srv.Handler())
	if rec := fresh.get("/demo/switch?as=admin", nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `value="admin" data-address="admin@example.com" required checked`) || w.mail.Len() != 0 {
		t.Errorf("the switch link signed out: %d %.400s", rec.Code, rec.Body)
	}
	// Choosing the other account while signed in shows the confirmation
	// and sends nothing.
	if rec := w.choose(t, c, "admin"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), fmt.Sprintf(msgDemoSwitchTitle, "administrator")) || w.sessionsOf(memberAddr) != 1 || w.mail.Len() != 0 {
		t.Errorf("choosing the other account while signed in: %d", rec.Code)
	}
}

// formValue is a hidden field's value in a page.
func formValue(page, name string) string {
	i := strings.Index(page, `name="`+name+`" value="`)
	if i < 0 {
		return ""
	}
	rest := page[i+len(`name="`+name+`" value="`):]
	return rest[:strings.Index(rest, `"`)]
}

// /demo/send and the code's POSTs refuse another origin and a missing
// form token.
func TestDemoSendIsSameOriginWithTheFormToken(t *testing.T) {
	w := newDemoWorld(t)
	c := newClient(t, w.srv.Handler())
	c.get("/login", nil)
	if rec := w.ownPost(c, "/demo/send", url.Values{"as": {"admin"}}); rec.Code != http.StatusForbidden || w.mail.Len() != 0 {
		t.Errorf("no form token: %d", rec.Code)
	}
	if rec := w.ownPost(c, "/demo/send", url.Values{"as": {"admin"}, "csrf": {"forged"}}); rec.Code != http.StatusForbidden || w.mail.Len() != 0 {
		t.Errorf("a forged form token: %d", rec.Code)
	}
	req := httptest.NewRequest(http.MethodPost, "/demo/send", strings.NewReader(url.Values{"as": {"admin"}, "csrf": {demoCSRF(c)}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	if rec := c.do(req); rec.Code != http.StatusForbidden || w.mail.Len() != 0 {
		t.Errorf("another origin: %d", rec.Code)
	}
}

// 5: Your sessions is closed, and "Sign out on every device" signs out this
// browser alone, so one visitor can neither see nor end another's session.
func TestDemoSessionsAreClosed(t *testing.T) {
	w := newDemoWorld(t)
	a, b := newClient(t, w.srv.Handler()), newClient(t, w.srv.Handler())
	w.signIn(t, a, "admin")
	w.signIn(t, b, "admin")
	if w.sessionsOf(adminAddr) != 2 {
		t.Fatalf("sessions: %d", w.sessionsOf(adminAddr))
	}
	for _, p := range []string{"/sessions", "/sessions/end-one", "/sessions/end-others"} {
		if rec := a.get(p, nil); rec.Code != http.StatusNotFound {
			t.Errorf("GET %s: %d", p, rec.Code)
		}
		if rec := w.ownPost(a, p, url.Values{"csrf": {demoCSRF(a)}}); rec.Code != http.StatusNotFound || w.sessionsOf(adminAddr) != 2 {
			t.Errorf("POST %s: %d", p, rec.Code)
		}
	}
	if welcome := a.get("/welcome", nil).Body.String(); strings.Contains(welcome, `href="/sessions"`) {
		t.Error("the welcome page links to Your sessions")
	}
	out := a.get("/account/session", nil).Body.String()
	if strings.Contains(out, "everywhere") || strings.Contains(out, "every device") || !strings.Contains(out, fmt.Sprintf(msgDemoSignOutBody, adminAddr)) {
		t.Errorf("the sign-out page: %.600s", out)
	}
	// A crafted "every device" signs out A alone.
	if rec := w.ownPost(a, "/_backbar/sign-out", url.Values{"everywhere": {"1"}}); rec.Code/100 != 3 && rec.Code != http.StatusOK {
		t.Fatalf("sign out: %d", rec.Code)
	}
	if w.sessionsOf(adminAddr) != 1 {
		t.Errorf("A's sign-out on every device left %d sessions, want B's alone", w.sessionsOf(adminAddr))
	}
	if v := guardAsks(b, "user"); v.Code != http.StatusOK {
		t.Errorf("B after A's sign-out: %d", v.Code)
	}
}

// Every route that takes a typed address, enrols a credential or lists
// sessions answers as an unknown path. A new route of that kind fails here
// until it is decided on.
func TestDemoClosedRoutes(t *testing.T) {
	w := newDemoWorld(t)
	answersAsUnknown(t, "public listener", w.srv.Handler(), []string{
		"/request", "/invite/sometoken", "/invite/send", "/invite/done",
		"/passkey/login", "/passkey.js", "/passkeys", "/passkeys/confirm", "/passkeys/register", "/passkeys/1/remove",
		"/break", "/break/sometoken", "/break/activate", "/card-logo/1",
		"/account/delete", "/totp", "/totp/setup", "/totp/setup/confirm",
		"/admin", "/admin/", "/admin/people", "/admin/apps", "/visit",
		"/sessions", "/sessions/end-one", "/sessions/end-others",
		"/demo/start", "/demo/frame.js",
	})
	decided := map[string]bool{}
	for _, p := range []string{"GET /verify", "GET /login", "POST /verify-code", "POST /resend-code", "GET /code.js", "GET /pow-worker.js",
		"GET /account/session", "GET /healthz", "GET /features", "/smoke-session", "GET /denied", "GET /welcome", "GET " + signedInPath,
		"GET /logo.img", "GET /favicon.ico", "GET /icon/{version}/icon.svg", "/",
		"GET /demo/panel.js", "POST /demo/send", "GET /demo/switch", "POST /demo/switch", "GET /demo/code"} {
		decided[p] = true
	}
	for _, p := range registeredRoutes(t) {
		path := p
		if _, rest, ok := strings.Cut(p, " "); ok {
			path = rest
		}
		concrete := strings.NewReplacer("{token}", "x", "{id}", "1").Replace(path)
		if !decided[p] && !demoClosed(concrete) {
			t.Errorf("route %q is neither closed nor decided on for the demonstration build", p)
		}
	}
}

// registeredRoutes are the patterns routes and demoRoutes register, read
// from the source, so that a route added anywhere is seen.
func registeredRoutes(t *testing.T) []string {
	t.Helper()
	fset := token.NewFileSet()
	var out []string
	for _, f := range []string{"server.go", "signin_demo.go"} {
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || (fn.Name.Name != "routes" && fn.Name.Name != "demoRoutes") {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || len(call.Args) != 2 {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || (sel.Sel.Name != "HandleFunc" && sel.Sel.Name != "Handle") {
					return true
				}
				if lit, ok := call.Args[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
					v, _ := strconv.Unquote(lit.Value)
					out = append(out, v)
					return true
				}
				if bin, ok := call.Args[0].(*ast.BinaryExpr); ok {
					lit, lok := bin.X.(*ast.BasicLit)
					id, iok := bin.Y.(*ast.Ident)
					if lok && iok && lit.Value == `"GET "` && id.Name == "signedInPath" {
						out = append(out, "GET "+signedInPath)
						return true
					}
				}
				t.Errorf("%s: a route whose pattern is not a string literal, which this check cannot read", fset.Position(call.Pos()))
				return true
			})
		}
	}
	if len(out) < 30 {
		t.Fatalf("found only %d routes; the walk is not seeing them", len(out))
	}
	return out
}

// 7: no page of the demonstration build may be framed, the script is
// panel.js alone by integrity, and nothing listens for or posts a message.
func TestDemoFraming(t *testing.T) {
	w := newDemoWorld(t)
	c := newClient(t, w.srv.Handler())
	w.signIn(t, newClient(t, w.srv.Handler()), "admin")
	for _, p := range registeredRoutes(t) {
		method, path, ok := strings.Cut(p, " ")
		if !ok {
			method, path = http.MethodGet, p
		}
		path = strings.NewReplacer("{token}", "x", "{id}", "1", "{version}", "1").Replace(path)
		if strings.HasSuffix(path, "/") && path != "/" {
			path += "x"
		}
		req := httptest.NewRequest(method, path, strings.NewReader(""))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := c.do(req)
		csp := rec.Header().Get("Content-Security-Policy")
		if rec.Header().Get("X-Frame-Options") != "DENY" || !strings.Contains(csp, "frame-ancestors 'none'") || strings.Count(csp, "frame-ancestors") != 1 {
			t.Errorf("%s %s may be framed: %q %q", method, path, rec.Header().Get("X-Frame-Options"), csp)
		}
		if i := strings.Index(csp, "script-src"); i >= 0 && strings.Contains(strings.SplitN(csp[i:], ";", 2)[0], "'unsafe-inline'") {
			t.Errorf("%s %s allows inline script", method, path)
		}
	}
	// The sign-in and code pages load panel.js by integrity.
	ac := newClient(t, w.srv.Handler())
	for name, page := range map[string]*httptest.ResponseRecorder{"sign-in": ac.get("/login", nil)} {
		if !strings.Contains(html.UnescapeString(page.Body.String()), `src="/demo/panel.js" integrity="`+demoPanelSRI+`"`) ||
			!strings.Contains(page.Header().Get("Content-Security-Policy"), w.srv.publicOrigin()+"/demo/panel.js") {
			t.Errorf("the %s page's script: %.300s", name, page.Header().Get("Content-Security-Policy"))
		}
	}
	files, _ := fs.Glob(demoTemplatesFS, "templates_demo/*.html")
	for _, f := range files {
		b, _ := fs.ReadFile(demoTemplatesFS, f)
		for _, bad := range []string{"_top", "_parent", "window.top", "<iframe", "postMessage"} {
			if bytes.Contains(b, []byte(bad)) {
				t.Errorf("%s holds %q", f, bad)
			}
		}
	}
	js := string(demoPanelJS)
	for _, bad := range []string{"window.top", "window.parent", "postMessage", "\"message\"", "location", "document.cookie", "fetch(", "XMLHttpRequest", "innerHTML", "eval(", "localStorage", "sessionStorage"} {
		if strings.Contains(js, bad) {
			t.Errorf("panel.js holds %q", bad)
		}
	}
	if pj := c.get("/demo/panel.js", nil); pj.Code != http.StatusOK || !strings.HasPrefix(pj.Header().Get("Content-Type"), "text/javascript") || pj.Body.String() != js {
		t.Errorf("/demo/panel.js: %d %q", pj.Code, pj.Header().Get("Content-Type"))
	}
}

// The code page loads code.js, its proof of work and panel.js, and its
// code button works without either script.
func TestDemoCodePageScripts(t *testing.T) {
	w := newDemoWorld(t)
	c := newClient(t, w.srv.Handler())
	w.choose(t, c, "member")
	rec := c.get("/demo/code", nil)
	csp := rec.Header().Get("Content-Security-Policy")
	for _, s := range []string{"/code.js", "/demo/panel.js"} {
		if !strings.Contains(csp, w.srv.publicOrigin()+s) {
			t.Errorf("the code page's script-src lacks %s: %q", s, csp)
		}
	}
	page := rec.Body.String()
	code := inboxCode(page)
	if !strings.Contains(page, `<button type="submit" class="demo-code" name="code" value="`+code+`"`) ||
		!strings.Contains(page, `aria-label="`+html.EscapeString(fmt.Sprintf(msgDemoInboxButton, code))+`"`) {
		t.Errorf("the code's button: %.2000s", page)
	}
	if !strings.Contains(page, `id="code-form"`) || !strings.Contains(page, html.EscapeString(msgDemoInboxHint)) {
		t.Error("the code page lacks the code form or the hint")
	}
}

// The panel shows only the message carrying the live code: after a resend,
// the new code, even if the old message arrives late; while no message has
// arrived, the empty inbox.
func TestDemoPanelShowsTheLiveCode(t *testing.T) {
	w := newDemoWorld(t)
	w.srv.cfg.OTPResendCooldown = time.Minute
	c := newClient(t, w.srv.Handler())
	w.choose(t, c, "admin")
	first := inboxCode(w.codePage(t, c))
	later := w.srv.now().Add(2 * time.Minute)
	w.srv.now = func() time.Time { return later }
	rec := w.ownPost(c, "/resend-code", url.Values{"rd": {testRD}})
	second := inboxCode(rec.Body.String())
	if rec.Code != http.StatusOK || second == "" || second == first {
		t.Fatalf("after a resend: %d, %q then %q", rec.Code, first, second)
	}
	// The replaced code's message, arriving after the live one's, is not shown.
	st := w.stateOf(t, c)
	if err := w.mail.Send(context.Background(), email.Message{To: st.Email, Subject: "Late", Text: first, OTPCode: first}); err != nil {
		t.Fatal(err)
	}
	if got := inboxCode(w.codePage(t, c)); got != second {
		t.Errorf("after the old message arrived late the panel shows %q, want the live code %q", got, second)
	}
	// An open delivery with no message shows the empty inbox.
	w.mail.Close(st.Email)
	addr, nonce, err := w.mail.Open(demo.Accounts[0], demo.Client{Visitor: "test", Network: "test"})
	if err != nil {
		t.Fatal(err)
	}
	empty := newClient(t, w.srv.Handler())
	set := httptest.NewRecorder()
	w.srv.sessions.SetState(set, session.State{Email: addr, Redirect: testRD, Handoff: nonce}, w.srv.cfg.OTPTTL, w.srv.now())
	for _, ck := range set.Result().Cookies() {
		empty.cookies[ck.Name] = ck
	}
	start := time.Now()
	page := w.codePage(t, empty)
	if inboxCode(page) != "" || !strings.Contains(page, msgDemoInboxEmpty) || time.Since(start) > 5*time.Second {
		t.Errorf("an empty inbox: %.1500s", page)
	}
}

// 2: the per-address limits count one sign-in, so many sign-ins as one
// shared account are never locked out by them; the per-client limits still
// bound one client.
func TestDemoCodeLimitsHold(t *testing.T) {
	w := newDemoWorld(t)
	// More sign-ins as admin than one address may be sent in an hour (12)
	// or a day (20), from one client, all succeed.
	n := w.srv.cfg.RateLimitPerEmailDaily.Count + 5
	if n < 25 {
		n = 25
	}
	for i := range n {
		c := newClient(t, w.srv.Handler())
		w.signIn(t, c, "admin")
		if i == 0 && w.sessionsOf(adminAddr) != 1 {
			t.Fatal("no session")
		}
	}
	if w.sessionsOf(adminAddr) != n {
		t.Errorf("%d sign-ins, %d sessions", n, w.sessionsOf(adminAddr))
	}
	// One client sends at most the per-client number of codes; past it,
	// the requests are refused.
	c := newClient(t, w.srv.Handler())
	c.get("/login", nil)
	refused := false
	for range 200 {
		rec := w.ownPost(c, "/demo/send", url.Values{"csrf": {demoCSRF(c)}, "as": {"member"}})
		if rec.Code == http.StatusTooManyRequests {
			refused = true
			break
		}
	}
	if !refused {
		t.Error("one client was never refused")
	}
}

// Each delivery keeps /request's limits: wrong codes are counted and, past
// OTP_MAX_ATTEMPTS, the right one is refused as well.
func TestDemoWrongCodeLimit(t *testing.T) {
	w := newDemoWorld(t)
	w.srv.cfg.OTPMaxAttempts = 3
	c := newClient(t, w.srv.Handler())
	w.choose(t, c, "admin")
	code := inboxCode(w.codePage(t, c))
	wrong := "000000"
	if wrong == code {
		wrong = "111111"
	}
	for range w.srv.cfg.OTPMaxAttempts {
		w.ownPost(c, "/verify-code", url.Values{"code": {wrong}, "rd": {testRD}})
	}
	w.ownPost(c, "/verify-code", url.Values{"code": {code}, "rd": {testRD}})
	if w.sessionsOf(adminAddr) != 0 {
		t.Fatal("the right code started a session after the attempts ran out")
	}
}

// "Send a new code" waits out the cooldown; after it, the new code
// replaces the old one.
func TestDemoResendCooldown(t *testing.T) {
	w := newDemoWorld(t)
	w.srv.cfg.OTPResendCooldown = time.Minute
	c := newClient(t, w.srv.Handler())
	w.choose(t, c, "admin")
	st := w.stateOf(t, c)
	first := inboxCode(w.codePage(t, c))
	h1, _, _ := w.st.DemoCodeHash(context.Background(), st.Email, w.srv.now())
	w.ownPost(c, "/resend-code", url.Values{"rd": {testRD}})
	if h, _, _ := w.st.DemoCodeHash(context.Background(), st.Email, w.srv.now()); h != h1 {
		t.Fatal("a resend within the cooldown sent a code")
	}
	later := w.srv.now().Add(w.srv.cfg.OTPResendCooldown + time.Second)
	w.srv.now = func() time.Time { return later }
	second := inboxCode(w.ownPost(c, "/resend-code", url.Values{"rd": {testRD}}).Body.String())
	if second == "" || second == first {
		t.Fatalf("the resend after the cooldown: %q (first %q)", second, first)
	}
	w.ownPost(c, "/verify-code", url.Values{"code": {first}, "rd": {testRD}})
	if w.sessionsOf(adminAddr) != 0 {
		t.Fatal("the replaced code still signs in")
	}
	if rec := w.ownPost(c, "/verify-code", url.Values{"code": {second}, "rd": {testRD}}); rec.Code/100 != 3 {
		t.Errorf("the new code: %d", rec.Code)
	}
}

// The code, and its delivery, last OTP_TTL and no longer.
func TestDemoCodeExpires(t *testing.T) {
	w := newDemoWorld(t)
	c := newClient(t, w.srv.Handler())
	w.choose(t, c, "admin")
	code := inboxCode(w.codePage(t, c))
	later := w.srv.now().Add(w.srv.cfg.OTPTTL + time.Second)
	w.srv.now = func() time.Time { return later }
	w.ownPost(c, "/verify-code", url.Values{"code": {code}, "rd": {testRD}})
	if w.sessionsOf(adminAddr) != 0 {
		t.Error("an expired code signed in")
	}
	if w.mail.Len() != 0 {
		t.Error("an expired delivery is still open")
	}
}

// A delivery closed or forgotten (a restart) signs nobody in, though its
// code is right; the visitor is told to choose again.
func TestDemoClosedDeliverySignsNobodyIn(t *testing.T) {
	w := newDemoWorld(t)
	c := newClient(t, w.srv.Handler())
	w.choose(t, c, "admin")
	code := inboxCode(w.codePage(t, c))
	w.mail.Close(w.stateOf(t, c).Email)
	if rec := c.get("/demo/code", nil); rec.Code != http.StatusGone || !strings.Contains(rec.Body.String(), msgDemoSignInGoneTitle) {
		t.Errorf("the code page of a closed delivery: %d", rec.Code)
	}
	if rec := w.ownPost(c, "/verify-code", url.Values{"code": {code}, "rd": {testRD}}); rec.Code != http.StatusGone || w.sessionsOf(adminAddr) != 0 {
		t.Errorf("a closed delivery's code: %d", rec.Code)
	}
}

// The verification itself refuses a delivery that is not open, even past
// the route's guard.
func TestDemoAccountForNeedsAnOpenDelivery(t *testing.T) {
	w := newDemoWorld(t)
	addr, nonce, _ := w.mail.Open(demo.Accounts[1], demo.Client{Visitor: "test", Network: "test"})
	for _, st := range []session.State{
		{Email: addr, Handoff: "wrong"}, {Email: addr}, {Email: memberAddr, Handoff: nonce}, {Email: "someone@example.org"},
	} {
		rec := httptest.NewRecorder()
		if w.srv.demoAccountFor(rec, &st) || rec.Code != http.StatusGone {
			t.Errorf("%+v was accepted", st)
		}
	}
	st := session.State{Email: addr, Handoff: nonce}
	if !w.srv.demoAccountFor(httptest.NewRecorder(), &st) || st.Email != memberAddr {
		t.Fatalf("an open delivery: %+v", st)
	}
	if _, open := w.mail.Account(addr, nonce); open {
		t.Error("the delivery is still open")
	}
}

// No session ever carries a throwaway delivery's address.
func TestDemoNoSessionForADelivery(t *testing.T) {
	w := newDemoWorld(t)
	ctx := context.Background()
	for _, a := range []string{adminAddr, memberAddr} {
		if err := w.srv.demoSignInAllowed(ctx, a); err != nil {
			t.Errorf("%s: %v", a, err)
		}
	}
	addr, _, _ := w.mail.Open(demo.Accounts[0], demo.Client{Visitor: "test", Network: "test"})
	for _, a := range []string{addr, strings.ToUpper(addr), "x@demo.example.invalid"} {
		if err := w.srv.demoSignInAllowed(ctx, a); err == nil {
			t.Errorf("%q may sign in", a)
		}
	}
}

// The role map gives each account only declared app roles, never a card
// role, and only to the two accounts.
func TestDemoRoleMapIsChecked(t *testing.T) {
	for name, m := range map[string]string{
		"an undeclared app":    "admin\tnosuch\tuser\nmember\tcanteen\tuser\n",
		"an undeclared role":   "admin\tcanteen\towner\nmember\tcanteen\tuser\n",
		"a card role":          "admin\tcanteen\temergency\nmember\tcanteen\tuser\n",
		"not an account":       "boss\tcanteen\tadmin\nadmin\tcanteen\tadmin\nmember\tcanteen\tuser\n",
		"an account with none": "admin\tcanteen\tadmin\n",
		"the old personas":     "volunteer\tcanteen\tuser\nadmin\tcanteen\tadmin\nmember\tcanteen\tuser\n",
	} {
		w := newDemoWorldWith(t, 5, nil)
		dir := t.TempDir()
		manifest := filepath.Join(dir, "app-roles.tsv")
		os.WriteFile(manifest, []byte(testAppRoles+"canteen\temergency\tEmergency\tcanteen.{$DOMAIN}\n@card-role\tcanteen\temergency\n"), 0o600)
		srv, _ := testServerNoStaff(t, func(c *config.Config) { c.AppRolesFile = manifest; c.AdminEmails = nil })
		srv.sender = w.mail
		path := filepath.Join(dir, "roles.tsv")
		os.WriteFile(path, []byte(m), 0o600)
		srv.cfg.DemoPersonaRolesFile = path
		if err := srv.StartDemo(srv.store.(*store.SQLite)); err == nil {
			t.Errorf("%s: the role map was accepted", name)
		}
	}
	// A server whose sender is not the mailbox does not start.
	srv, _ := testServerNoStaff(t, nil)
	if err := srv.StartDemo(srv.store.(*store.SQLite)); err == nil {
		t.Error("a demonstration started with another mail transport")
	}
}

// A full mailbox refuses a new sign-in with a plain message.
func TestDemoMailboxFull(t *testing.T) {
	w := newDemoWorldWith(t, 2, nil)
	for range 2 {
		w.choose(t, newClient(t, w.srv.Handler()), "member")
	}
	rec := w.choose(t, newClient(t, w.srv.Handler()), "member")
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), msgDemoFullTitle) {
		t.Errorf("a full mailbox: %d %.300s", rec.Code, rec.Body)
	}
}

// A delivery's address never reaches the log; the shared accounts' do.
func TestDemoRedactsDeliveries(t *testing.T) {
	addr := "admin.abcdefghijklmnop@demo.example.invalid"
	if got := logValue(addr); strings.Contains(got, "abcdefghijklmnop") {
		t.Errorf("logValue(%q) = %q", addr, got)
	}
	if got := logValue(adminAddr); got != adminAddr {
		t.Errorf("logValue(%q) = %q", adminAddr, got)
	}
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(old)
	w := newDemoWorld(t)
	c := newClient(t, w.srv.Handler())
	w.choose(t, c, "admin")
	delivery := w.stateOf(t, c).Email
	w.ownPost(c, "/verify-code", url.Values{"code": {"000000"}, "rd": {testRD}})
	if strings.Contains(buf.String(), delivery) {
		t.Errorf("the log names the delivery: %s", buf.String())
	}
}

// The sign-in page's text is the demonstration's own; a choice in the
// query is taken only when it is exactly an account's key.
func TestDemoLoginPage(t *testing.T) {
	w := newDemoWorld(t)
	c := newClient(t, w.srv.Handler())
	for q, checked := range map[string]string{"": "", "?as=member": "member", "?as=owner": "", "?as=member&as=admin": "", "?as=ADMIN": ""} {
		page := c.get("/login"+q, nil).Body.String()
		got := ""
		for _, k := range []string{"admin", "member"} {
			if strings.Contains(page, `value="`+k+`" data-address="`+k+`@example.com" required checked`) {
				got += k
			}
		}
		if got != checked {
			t.Errorf("/login%s chose %q, want %q", q, got, checked)
		}
	}
	if rec := c.postForm("/login", url.Values{"email": {adminAddr}}); rec.Code != http.StatusNotFound {
		t.Errorf("POST /login: %d", rec.Code)
	}
}

// sendFrom posts /demo/send for c as if from the client address addr.
func (w *demoWorld) sendFrom(c *client, addr, as string) int {
	req := httptest.NewRequest(http.MethodPost, "/demo/send", strings.NewReader(url.Values{"csrf": {demoCSRF(c)}, "as": {as}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", w.srv.publicOrigin())
	for _, ck := range c.cookies {
		req.AddCookie(ck)
	}
	req.RemoteAddr = addr
	rec := httptest.NewRecorder()
	c.h.ServeHTTP(rec, req)
	for _, ck := range rec.Result().Cookies() {
		c.cookies[ck.Name] = ck
	}
	return rec.Code
}

// M1 (the review of #26): the cap on open deliveries counts a visitor by an
// IPv4 address or an IPv6 /56. One /56's 166 /64s hold at most ten; ten
// browsers behind one IPv4 address all keep their sign-ins; one IPv4 /24
// holds at most 50 (F1 of the break test of 15 December 2026); filling the
// 500 needs ten such networks, and a newcomer from another network still
// signs in, taking the place of the busiest network's oldest; and a visitor
// who presses Send twice holds a single delivery.
func TestDemoClientsCannotFillTheDemonstration(t *testing.T) {
	w := newDemoWorldWith(t, 500, func(c *config.Config) {
		c.RateLimitPerIP = config.RateLimit{Count: 60, Window: 15 * time.Minute}
	})
	send := func(addr, as string) *client {
		t.Helper()
		c := newClient(t, w.srv.Handler())
		c.get("/login", nil)
		if code := w.sendFrom(c, addr, as); code != http.StatusSeeOther {
			t.Fatalf("a send from %s: %d", addr, code)
		}
		return c
	}
	// 166 /64s inside one /56, three browsers each, hold ten.
	for i := 0; i < 166; i++ {
		for range 3 {
			send(fmt.Sprintf("[2001:db8:0:%x::1]:1234", i), "admin")
		}
	}
	if n := w.mail.Len(); n != 10 {
		t.Errorf("one /56 holds %d deliveries, not 10", n)
	}
	// Ten browsers behind one IPv4 address all keep their sign-ins.
	var room []*client
	for range 10 {
		room = append(room, send("192.0.2.200:1234", "member"))
	}
	for i, c := range room {
		st := w.stateOf(t, c)
		if _, open := w.mail.Account(st.Email, st.Handoff); !open {
			t.Errorf("visitor %d of ten behind one address lost the sign-in", i+1)
		}
	}
	// One /24's 48 addresses of ten browsers each hold 50.
	for ip := 1; ip <= 48; ip++ {
		for range 10 {
			send("198.51.100."+strconv.Itoa(ip)+":1234", "admin")
		}
	}
	if n := w.mail.Len(); n != 70 {
		t.Fatalf("the /56, the room and one /24 hold %d deliveries, not 70", n)
	}
	// Eight more /24s of 50 each, and 48 from a ninth, fill the 500: the
	// ninth's last 18 take the places of the busiest networks' oldest, until
	// every /24 holds 48. The room keeps its sign-ins, and a 49th from the
	// ninth, whose network is now as busy as any, is turned away.
	for n := 1; n <= 9; n++ {
		for i := range 50 {
			if n == 9 && i == 48 {
				break
			}
			send(fmt.Sprintf("203.0.%d.%d:1234", n, 1+i/10), "admin")
		}
	}
	if n := w.mail.Len(); n != 500 {
		t.Fatalf("ten /24s, the /56 and the room hold %d deliveries, not 500", n)
	}
	for i, c := range room {
		st := w.stateOf(t, c)
		if _, open := w.mail.Account(st.Email, st.Handoff); !open {
			t.Errorf("visitor %d of the room lost the sign-in to the busiest networks", i+1)
		}
	}
	full := newClient(t, w.srv.Handler())
	full.get("/login", nil)
	if code := w.sendFrom(full, "203.0.9.6:1234", "admin"); code != http.StatusServiceUnavailable {
		t.Errorf("a 49th from a network as busy as any, with the 500 full: %d", code)
	}
	// A newcomer from another network is not turned away.
	c := newClient(t, w.srv.Handler())
	c.get("/login", nil)
	if code := w.sendFrom(c, "100.64.0.1:1234", "admin"); code != http.StatusSeeOther {
		t.Errorf("a newcomer with the 500 full: %d", code)
	}
	if n := w.mail.Len(); n != 500 {
		t.Errorf("the mailbox holds %d, not 500", n)
	}

	// Pressing Send twice in one browser holds a single delivery, and the
	// first sign-in state no longer opens anything.
	w2 := newDemoWorld(t)
	d := newClient(t, w2.srv.Handler())
	w2.choose(t, d, "admin")
	first := w2.stateOf(t, d)
	w2.choose(t, d, "admin")
	if n := w2.mail.Len(); n != 1 {
		t.Errorf("two sends from one browser hold %d deliveries", n)
	}
	if _, open := w2.mail.Account(first.Email, first.Handoff); open {
		t.Error("the first delivery is still open")
	}
}

// The re-check of #26's IPv6 probe: 200 /64s of one /56, three browsers
// each, never fill the demonstration and hold ten deliveries, while a
// visitor in another /56 still signs in.
func TestDemoIPv6SiteCannotFillTheDemonstration(t *testing.T) {
	w := newDemoWorldWith(t, 500, func(c *config.Config) {
		c.RateLimitPerIP = config.RateLimit{Count: 60, Window: 15 * time.Minute}
	})
	for i := 0; i < 200; i++ {
		for range 3 {
			c := newClient(t, w.srv.Handler())
			c.get("/login", nil)
			if code := w.sendFrom(c, fmt.Sprintf("[2001:db8:0:%x::1]:1", i), "admin"); code != http.StatusSeeOther {
				t.Fatalf("/64 %d: %d", i, code)
			}
		}
	}
	if n := w.mail.Len(); n != 10 {
		t.Errorf("one /56 holds %d deliveries, not 10", n)
	}
	c := newClient(t, w.srv.Handler())
	c.get("/login", nil)
	if code := w.sendFrom(c, "[2001:db8:1::1]:1", "member"); code != http.StatusSeeOther {
		t.Errorf("a visitor in another /56: %d", code)
	}
}

// F1 of the break test of 15 December 2026: 50 /56s of one IPv6 /48, ten
// browsers each, hold 50 deliveries, not the 500, and an ordinary visitor
// still signs in.
func TestDemoIPv6NetworkCannotFillTheDemonstration(t *testing.T) {
	w := newDemoWorldWith(t, 500, func(c *config.Config) {
		c.RateLimitPerIP = config.RateLimit{Count: 60, Window: 15 * time.Minute}
	})
	for n := range 50 {
		for k := range 10 {
			c := newClient(t, w.srv.Handler())
			c.get("/login", nil)
			if code := w.sendFrom(c, fmt.Sprintf("[2001:db8:ab:%02x00::%x]:1", n, k+1), "member"); code != http.StatusSeeOther {
				t.Fatalf("/56 %d, browser %d: %d", n, k, code)
			}
		}
	}
	if n := w.mail.Len(); n != 50 {
		t.Errorf("one /48 holds %d deliveries, not 50", n)
	}
	c := newClient(t, w.srv.Handler())
	c.get("/login", nil)
	if code := w.sendFrom(c, "192.0.2.77:1", "member"); code != http.StatusSeeOther {
		t.Errorf("an ordinary visitor: %d", code)
	}
}

// demoCapKey counts IPv4 by address and IPv6 by /56, and demoNetworkKey
// counts IPv4 by /24 and IPv6 by /48; the rate limits keep their /64.
func TestDemoCapKey(t *testing.T) {
	for ip, want := range map[string]string{
		"192.0.2.7":             "192.0.2.0/24",
		"::ffff:192.0.2.7":      "192.0.2.0/24",
		"2001:db8:0:a5::1":      "2001:db8::/48",
		"2001:db8:ab:3100::1":   "2001:db8:ab::/48",
		"2001:db8:1:ff:1:2:3:4": "2001:db8:1::/48",
		"fe80::1%eth0":          "fe80::/48",
		"not an address":        "not an address",
	} {
		if got := demoNetworkKey(ip); got != want {
			t.Errorf("demoNetworkKey(%q) = %q, want %q", ip, got, want)
		}
	}
	for ip, want := range map[string]string{
		"192.0.2.7":             "192.0.2.7",
		"::ffff:192.0.2.7":      "192.0.2.7",
		"2001:db8:0:a5::1":      "2001:db8::/56",
		"2001:db8:0:ff:1:2:3:4": "2001:db8::/56",
		"2001:db8:0:100::1":     "2001:db8:0:100::/56",
		"fe80::1%eth0":          "fe80::/56",
		"not an address":        "not an address",
	} {
		if got := demoCapKey(ip); got != want {
			t.Errorf("demoCapKey(%q) = %q, want %q", ip, got, want)
		}
	}
	if got := limitKey("2001:db8:0:a5::1"); got != "2001:db8:0:a5::/64" {
		t.Errorf("limitKey changed: %q", got)
	}
}

// L1 (the review of #26): every demonstration route has the 64 KiB body
// ceiling, including the ones demoFilter answers itself.
func TestDemoRoutesHaveTheBodyCeiling(t *testing.T) {
	w := newDemoWorld(t)
	c := newClient(t, w.srv.Handler())
	w.choose(t, c, "admin")
	big := "rd=&pad=" + strings.Repeat("a", 2<<20)
	for _, p := range []string{"/resend-code", "/verify-code", "/_backbar/sign-out", "/demo/send", "/demo/switch"} {
		req := httptest.NewRequest(http.MethodPost, p, strings.NewReader(big))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Host = w.srv.authHost()
		req.Header.Set("Origin", w.srv.publicOrigin())
		if rec := c.do(req); rec.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("a 2 MiB POST to %s: %d", p, rec.Code)
		}
	}
}
