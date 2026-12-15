//go:build demo

// The demonstration build's sign-in. A visitor chooses one of two shared
// accounts, admin@example.com or member@example.com, on /login, and no
// address is ever typed. /demo/send opens a throwaway delivery for that one
// sign-in in the gateway's own mailbox (demo.Mailbox) and sends a genuine
// code to it, under exactly /request's limits (issueCode); the per-address
// limits therefore count one sign-in and never every visitor's. The code
// page shows the delivered message beside the code field, only to the
// browser whose signed sign-in state names the delivery and its nonce, and
// the ordinary /verify-code checks the code. Once the code is accepted, the
// session carries the shared account's address (demoAccountFor), and apps
// read Remote-Email and the account's roles as for anyone else.
//
// /demo/switch moves a signed-in visitor to the other account: a GET only
// shows the confirmation, and only the confirmation's same-origin POST with
// the form token signs the visitor out and sends the other account's code.
//
// Visitors share the two accounts, so the demonstration closes /sessions
// and "Sign out on every device", which would show or end other visitors'
// sessions. No page may be framed.

package server

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/backbar-dev/interlock/internal/authz"
	"github.com/backbar-dev/interlock/internal/demo"
	"github.com/backbar-dev/interlock/internal/restoreguard"
	"github.com/backbar-dev/interlock/internal/session"
	"github.com/backbar-dev/interlock/internal/store"
)

//go:embed templates_demo/*.html
var demoTemplatesFS embed.FS

//go:embed static_demo/panel.js
var demoPanelJS []byte

// demoPanelSRI is panel.js's Subresource Integrity value.
var demoPanelSRI = func() string {
	sum := sha256.Sum256(demoPanelJS)
	return "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
}()

// The restore guard's kinds of the retired visits, "demo-team" and its
// earlier name "demo-workspace", which a ledger written by an earlier // retired-term-ok
// demonstration release may still hold, in lines that are never rewritten.
// Visits, their personas and their tables are gone, and no address they
// held can sign in (demoSignInAllowed), so a replay of either makes nothing.
// Nothing writes either kind any more.
func init() {
	for _, kind := range []string{"demo-team", "demo-workspace"} { // retired-term-ok
		restoreguard.RegisterReplay(kind, 1, func(context.Context, restoreguard.DB, []string) error { return nil })
	}
}

// demoSignIn is the demonstration sign-in's state: the mailbox the
// throwaway deliveries are opened in, and the raw store the code page
// reads the live code's hash from.
type demoSignIn struct {
	mail *demo.Mailbox
	st   *store.SQLite
}

// StartDemo starts the demonstration sign-in over the raw store st. The
// server's sender must be the demonstration's mailbox. Each shared account
// is given exactly the roles DEMO_PERSONA_ROLES_FILE names, each an app role
// APP_ROLES_FILE declares and never a card role.
func (s *Server) StartDemo(st *store.SQLite) error {
	mb, ok := s.sender.(*demo.Mailbox)
	if !ok {
		return errors.New("the demonstration build's mail transport must be its own mailbox")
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
	mb.Now = func() time.Time { return s.now() }
	s.demo = &demoSignIn{mail: mb, st: st}
	return nil
}

// demoSignInAllowed refuses, under the lock a sign-in takes to start a
// session, a session for a throwaway delivery's address: a delivery only
// ever receives a code, and the session it leads to carries the shared
// account's address (demoAccountFor). The demonstration build has no route
// that signs in any other address: /verify-code takes only a delivery's
// state (demoStateGuard), and every route that takes a typed address or a
// credential is closed (demoClosed).
func (s *Server) demoSignInAllowed(_ context.Context, email string) error {
	if strings.HasSuffix(strings.ToLower(email), "@"+demo.DeliveryDomain) {
		return errGrantGone
	}
	return nil
}

// demoAccountFor turns a sign-in state whose code was just accepted into
// the shared account it was for: the state's delivery and nonce must name an
// open delivery, which is then closed, and the state's address becomes the
// account's. Otherwise the visitor is told the sign-in can no longer be
// used, and false is returned.
func (s *Server) demoAccountFor(w http.ResponseWriter, st *session.State) bool {
	if s.demo != nil && demo.ValidDelivery(st.Email) {
		if a, ok := s.demo.mail.Account(st.Email, st.Handoff); ok {
			s.demo.mail.Close(st.Email)
			st.Email = a.Address
			return true
		}
	}
	s.sessions.ClearState(w)
	s.demoGone(w)
	return false
}

// demoChoice is one account on the sign-in page.
type demoChoice struct {
	Key, Label, Address string
	Checked             bool
}

// demoInbox is the message the code page shows beside the code field.
type demoInbox struct {
	Code, Subject, CodeLabel string
	Paragraphs               []string
}

// demoView is a demonstration page's text, and its script's integrity.
type demoView struct {
	Title, Body, Label, Field, Button, Note, Stay, Late, Other string
	Choices                                                    []demoChoice
	Address                                                    string // the checked account's, on the sign-in page
	As                                                         string // the account a switch is to
	InboxLabel, InboxEmpty, InboxHint                          string
	Inbox                                                      *demoInbox
	ScriptSRI                                                  string
}

// loadDemoTemplates adds the demonstration pages, each on a clone of base.
func loadDemoTemplates(out pages, base *template.Template) error {
	for _, name := range []string{"demo_login", "demo_switch", "demo_code", "demo_logout"} {
		t, err := base.Clone()
		if err != nil {
			return err
		}
		if _, err := t.ParseFS(demoTemplatesFS, "templates_demo/"+name+".html", "templates_demo/demo_script.html"); err != nil {
			return err
		}
		out[name] = t
	}
	return nil
}

// view fills a page's script integrity.
func (s *Server) view(v demoView) *demoView {
	v.ScriptSRI = demoPanelSRI
	return &v
}

// demoPage draws the demonstration's code, sign-out and welcome pages in
// place of the standard ones.
func (s *Server) demoPage(page string, data *pageData) string {
	switch page {
	case "code":
		s.fillInbox(data)
		return "demo_code"
	case "logout":
		if data.Demo == nil {
			data.Demo = s.view(demoView{Title: msgDemoSignOutTitle, Body: fmt.Sprintf(msgDemoSignOutBody, data.Identity)})
		}
		return "demo_logout"
	case "welcome":
		// Your sessions is closed: visitors share the accounts.
		data.SessionsLink = false
	}
	return page
}

// demoInboxWait is how long the code page waits for the message carrying
// the live code, which is sent a moment after the code is stored.
const demoInboxWait = 1500 * time.Millisecond

// fillInbox fills the code page's inbox panel: the message carrying the
// code stored for the page's delivery, if one has arrived. The page then
// names the shared account, never the delivery. The page's address comes
// from the signed sign-in state, and every request that draws this page
// has had its state's delivery and nonce checked (demoStateGuard,
// handleDemoCode).
func (s *Server) fillInbox(data *pageData) {
	v := demoView{Late: msgDemoCodeLate, Other: msgDemoCodeOther, InboxEmpty: msgDemoInboxEmpty, InboxHint: msgDemoInboxHint}
	if s.demo != nil && demo.ValidDelivery(data.Email) {
		if a, ok := s.demo.mail.AccountOf(data.Email); ok {
			v.InboxLabel = fmt.Sprintf(msgDemoInboxLabel, a.Address)
			ctx, cancel := context.WithTimeout(context.Background(), demoInboxWait+time.Second)
			defer cancel()
			if msg, ok := s.demo.mail.FindByAddress(ctx, data.Email, demoInboxWait, func(code string) bool {
				h, live, err := s.demo.st.DemoCodeHash(ctx, data.Email, s.now())
				return err == nil && live && code != "" && h == s.hashCode(code)
			}); ok {
				v.Inbox = inboxOf(msg)
			}
			data.Email = a.Address
		}
	}
	data.Demo = s.view(v)
}

// inboxOf lays a message out for the panel: its subject, its code as a
// button, and the text's other paragraphs.
func inboxOf(m demo.Message) *demoInbox {
	in := &demoInbox{Code: m.Code, Subject: m.Subject, CodeLabel: fmt.Sprintf(msgDemoInboxButton, m.Code)}
	for _, p := range strings.Split(m.Text, "\n\n") {
		if p = strings.TrimSpace(p); p != "" && p != m.Code {
			in.Paragraphs = append(in.Paragraphs, p)
		}
	}
	return in
}

// demoScripts lets a demonstration page load panel.js.
func (s *Server) demoScripts(data pageData) []string {
	if data.Demo == nil {
		return nil
	}
	return []string{s.publicOrigin() + "/demo/panel.js"}
}

// The routes the demonstration build closes: every page that takes a typed
// address or enrols a credential, and Your sessions, which would show or
// end the sessions of other visitors sharing an account. Each answers as an
// unknown path does.
var demoClosedExact = map[string]bool{
	"/request": true, "/passkey/login": true, "/passkey.js": true, "/passkeys": true,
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

// demoFilter answers a closed route as an unknown path, draws the sign-in
// page with the demonstration's own, guards the code routes' sign-in state,
// and makes every sign-out a sign-out of this browser alone.
func (s *Server) demoFilter(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case demoClosed(r.URL.Path):
			http.NotFound(w, r)
		case r.URL.Path == "/login":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				http.NotFound(w, r)
				return
			}
			s.handleDemoLogin(w, r)
		case r.URL.Path == "/logout" && r.Method == http.MethodPost:
			// Visitors share the accounts, so "Sign out on every device"
			// would sign out every other visitor: the field is dropped, and
			// the sign-out ends this browser's session only. limitBodies
			// has already capped the body.
			if err := r.ParseForm(); err != nil {
				http.Error(w, "Bad Request", http.StatusBadRequest)
				return
			}
			r.PostForm.Del("everywhere")
			r.Form.Del("everywhere")
			next.ServeHTTP(w, r)
		case (r.URL.Path == "/verify-code" || r.URL.Path == "/resend-code") && !s.demoStateGuard(w, r):
		case r.URL.Path == "/resend-code" && r.Method == http.MethodPost:
			s.handleDemoResend(w, r)
		default:
			next.ServeHTTP(w, r)
		}
	})
}

// demoStateGuard lets a code route through when the request carries no
// sign-in state (the standard handler then starts the visitor again), or a
// state whose delivery and nonce name an open delivery. Any other state is
// refused here, so that no standard handler draws a code page for it.
func (s *Server) demoStateGuard(w http.ResponseWriter, r *http.Request) bool {
	st, ok := s.sessions.ReadState(r, s.now())
	if !ok {
		return true
	}
	if s.demo != nil && demo.ValidDelivery(st.Email) {
		if _, open := s.demo.mail.Account(st.Email, st.Handoff); open {
			return true
		}
	}
	s.sessions.ClearState(w)
	s.demoGone(w)
	return false
}

// demoRoutes adds the demonstration sign-in's routes.
func (s *Server) demoRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /demo/panel.js", s.handleDemoPanelJS)
	mux.HandleFunc("POST /demo/send", s.handleDemoSend)
	mux.HandleFunc("GET /demo/switch", s.handleDemoSwitchPage)
	mux.HandleFunc("POST /demo/switch", s.handleDemoSwitch)
	mux.HandleFunc("GET /demo/code", s.handleDemoCode)
}

func (s *Server) handleDemoPanelJS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Write(demoPanelJS)
}

// demoPoWSubject is what the sign-in page's proof of work is bound to: the
// page names no address, and the code's delivery is opened only when the
// form is sent.
const demoPoWSubject = "demo:sign-in"

func (s *Server) demoRefusal(w http.ResponseWriter, status int, title, body string) {
	s.render(w, status, "message", pageData{Title: title, Message: body, LinkHref: "/login", LinkText: msgDemoChooseAgain})
}

// demoGone is the answer for a sign-in state that names no open delivery.
func (s *Server) demoGone(w http.ResponseWriter) {
	s.demoRefusal(w, http.StatusGone, msgDemoSignInGoneTitle, msgDemoSignInGone)
}

func (s *Server) somethingWrong(w http.ResponseWriter) {
	s.render(w, http.StatusInternalServerError, "message", pageData{Title: "Something went wrong"})
}

func (s *Server) tooMany(w http.ResponseWriter) {
	s.render(w, http.StatusTooManyRequests, "message", pageData{Title: "Too many requests", Message: "Please wait a little while and try again."})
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

// renderDemoLogin draws the sign-in page, with the account named by as
// chosen ("" for none).
func (s *Server) renderDemoLogin(w http.ResponseWriter, r *http.Request, status int, as, rd, errMsg string) {
	now := s.now()
	csrf, err := s.sessions.EnsureCSRF(w, r, csrfTTL, now)
	if err != nil {
		s.somethingWrong(w)
		return
	}
	v := demoView{Title: msgDemoLoginTitle, Body: msgDemoLoginBody, Label: msgDemoLoginChoose, Field: msgDemoLoginField,
		Button: msgDemoStartButton, Note: msgDemoLoginShared}
	for _, a := range demo.Accounts {
		label := msgDemoLoginMember
		if a.Key == "admin" {
			label = msgDemoLoginAdmin
		}
		v.Choices = append(v.Choices, demoChoice{Key: a.Key, Label: label, Address: a.Address, Checked: a.Key == as})
		if a.Key == as {
			v.Address = a.Address
		}
	}
	s.render(w, status, "demo_login", pageData{CSRF: csrf, Redirect: rd, Error: errMsg,
		PoW: s.powFor(r, demoPoWSubject, now, false), Demo: s.view(v)})
}

// handleDemoLogin is the sign-in page: the two accounts, and a button that
// sends the chosen account's code. It takes no address.
func (s *Server) handleDemoLogin(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	rd, _ := oneValue(q, "rd")
	as, _ := oneValue(q, "as")
	if _, ok := demo.AccountByKey(as); !ok {
		as = ""
	}
	s.renderDemoLogin(w, r, http.StatusOK, as, authz.SafeRedirect(rd, s.cfg.Domain, ""), "")
}

// postedAccount is the account a POST names in its one "as" field, exactly
// admin or member, and its destination.
func (s *Server) postedAccount(r *http.Request) (demo.Account, string, bool) {
	if err := r.ParseForm(); err != nil {
		return demo.Account{}, "", false
	}
	rd, okRD := oneValue(r.PostForm, "rd")
	as, okAs := oneValue(r.PostForm, "as")
	a, ok := demo.AccountByKey(as)
	return a, authz.SafeRedirect(rd, s.cfg.Domain, ""), ok && okAs && okRD
}

// handleDemoSend sends the chosen account's code: a same-origin POST with
// the form token. A visitor signed in as the other account is shown the
// switch confirmation instead, and nothing is sent.
func (s *Server) handleDemoSend(w http.ResponseWriter, r *http.Request) {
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
	a, rd, ok := s.postedAccount(r)
	if !ok {
		s.renderDemoLogin(w, r, http.StatusBadRequest, "", rd, msgDemoLoginError)
		return
	}
	if id, signedIn := s.readSession(r, now); signedIn {
		if id.Email == a.Address {
			http.Redirect(w, r, s.loginRedirect(rd), http.StatusSeeOther)
			return
		}
		s.renderDemoSwitch(w, r, id.Email, a, rd)
		return
	}
	s.demoBegin(w, r, a, rd, s.powSolved(r, demoPoWSubject, now))
}

// demoBegin opens a throwaway delivery for a sign-in as a, sends its code
// under /request's limits, keeps the delivery and its nonce in the signed
// sign-in state, and goes to the code page.
func (s *Server) demoBegin(w http.ResponseWriter, r *http.Request, a demo.Account, rd string, solved bool) {
	now := s.now()
	if !s.ipLimiter.Allow(clientKey(r)) {
		s.tooMany(w)
		return
	}
	if s.demo == nil {
		s.demoGone(w)
		return
	}
	// This browser's sign-in under way, if any, gives its place to the new
	// one, so that pressing Send twice holds one delivery.
	if st, ok := s.sessions.ReadState(r, now); ok && demo.ValidDelivery(st.Email) {
		if _, open := s.demo.mail.Account(st.Email, st.Handoff); open {
			s.demo.mail.Close(st.Email)
		}
	}
	address, nonce, err := s.demo.mail.Open(a, demoClient(clientIP(r)))
	if errors.Is(err, demo.ErrFull) {
		s.render(w, http.StatusServiceUnavailable, "message", pageData{Title: msgDemoFullTitle, Message: msgDemoFull})
		return
	} else if err != nil {
		s.somethingWrong(w)
		return
	}
	if err := s.store.DeleteExpiredCodes(r.Context(), now); err != nil {
		slog.Error("prune expired codes", "err", logErr(err))
	}
	held := s.issueCode(r, address, true, solved, now)
	sent := now.Unix()
	if held {
		sent = 0
	}
	if err := s.sessions.SetState(w, session.State{Email: address, Redirect: rd, Sent: sent, Handoff: nonce}, s.cfg.OTPTTL, now); err != nil {
		s.somethingWrong(w)
		return
	}
	http.Redirect(w, r, "/demo/code", http.StatusSeeOther)
}

// renderDemoSwitch draws the confirmation of a switch from the account
// current to a. It changes nothing.
func (s *Server) renderDemoSwitch(w http.ResponseWriter, r *http.Request, current string, a demo.Account, rd string) {
	csrf, err := s.sessions.EnsureCSRF(w, r, csrfTTL, s.now())
	if err != nil {
		s.somethingWrong(w)
		return
	}
	stay := rd
	if stay == "" {
		stay = s.loginRedirect("")
	}
	s.render(w, http.StatusOK, "demo_switch", pageData{Redirect: rd, CSRF: csrf, LinkHref: stay, Demo: s.view(demoView{
		Title:  fmt.Sprintf(msgDemoSwitchTitle, a.Name),
		Body:   fmt.Sprintf(msgDemoSwitchBody, current, a.Address),
		Button: fmt.Sprintf(msgDemoSwitchGo, a.Address),
		Stay:   fmt.Sprintf(msgDemoSwitchStay, current),
		As:     a.Key,
	})})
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
	return a, authz.SafeRedirect(rd, s.cfg.Domain, ""), ok && okAs
}

// handleDemoSwitchPage is the link an app's header carries to switch
// account. It only ever shows a page: the confirmation, for a visitor
// signed in as the other account, or the sign-in page with the account
// chosen, for a visitor not signed in. A visitor signed in as the account
// already goes on to the destination. A GET never ends a session.
func (s *Server) handleDemoSwitchPage(w http.ResponseWriter, r *http.Request) {
	a, rd, ok := s.switchQuery(r)
	if !ok {
		s.renderDemoLogin(w, r, http.StatusBadRequest, "", "", msgDemoLoginError)
		return
	}
	id, signedIn := s.readSession(r, s.now())
	switch {
	case !signedIn:
		s.renderDemoLogin(w, r, http.StatusOK, a.Key, rd, "")
	case id.Email == a.Address:
		http.Redirect(w, r, s.loginRedirect(rd), http.StatusSeeOther)
	default:
		s.renderDemoSwitch(w, r, id.Email, a, rd)
	}
}

// handleDemoSwitch acts on the confirmation: a same-origin POST with the
// form token signs the current account out of this browser, then sends the
// chosen account's code at once.
func (s *Server) handleDemoSwitch(w http.ResponseWriter, r *http.Request) {
	if !s.requireSameOrigin(w, r) {
		return
	}
	now := s.now()
	if !s.sessions.VerifyCSRF(r, r.PostFormValue("csrf"), now) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	a, rd, ok := s.postedAccount(r)
	if !ok {
		s.renderDemoLogin(w, r, http.StatusBadRequest, "", rd, msgDemoLoginError)
		return
	}
	if id, signedIn := s.readSession(r, now); signedIn {
		if id.Email == a.Address {
			http.Redirect(w, r, s.loginRedirect(rd), http.StatusSeeOther)
			return
		}
		if err := s.endOwnSession(r, id); err != nil {
			slog.Error("demo: the current account could not be signed out", "err", logErr(err))
			s.render(w, http.StatusServiceUnavailable, "message", pageData{Title: msgSignOutFailedTitle, Message: msgSignOutFailed})
			return
		}
		s.sessions.ClearSession(w)
	}
	s.demoBegin(w, r, a, rd, false)
}

// demoCapPrefix is the IPv6 network the cap on open deliveries counts as one
// visitor: a /56, an ordinary allocation to one site, so that one site's
// many /64s cannot fill the demonstration. The per-client rate limits keep
// their own key (limitKey, a /64).
const demoCapPrefix = 56

// demoNetworkPrefix and demoNetworkPrefix4 are the wider networks the
// coarser cap on open deliveries counts as one: an IPv6 /48, which a free
// tunnel broker hands to anyone and which holds 256 /56s, and an IPv4 /24.
const (
	demoNetworkPrefix  = 48
	demoNetworkPrefix4 = 24
)

// demoClient is who the mailbox counts the client address ip as: the
// visitor (demoCapKey) and its wider network (demoNetworkKey).
func demoClient(ip string) demo.Client {
	return demo.Client{Visitor: demoCapKey(ip), Network: demoNetworkKey(ip)}
}

// demoNetworkKey is the key the coarser cap on open deliveries counts the
// client address ip by: an IPv4 address, or an IPv4-mapped IPv6 address, as
// its demoNetworkPrefix4 network, and any other IPv6 address as its
// demoNetworkPrefix network. A value that is not an address is returned as
// it is.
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

// demoCapKey is the key the cap on open deliveries counts the client
// address ip by: an IPv4 address as it is, an IPv4-mapped IPv6 address as
// its IPv4 address, and any other IPv6 address as its demoCapPrefix
// network. A value that is not an address is returned as it is.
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

// handleDemoResend is "Send a new code" on the demonstration's code page:
// /resend-code's own steps (handleResendCode) for the delivery the sign-in
// state names, which is always sent a real code. The address comes only
// from the state cookie, never from the form.
func (s *Server) handleDemoResend(w http.ResponseWriter, r *http.Request) {
	if !s.requireSignInOrigin(w, r, s.onwardFromSignIn(r)) {
		return
	}
	now := s.now()
	if !s.ipLimiter.Allow(clientKey(r)) {
		s.tooMany(w)
		return
	}
	st, ok := s.sessions.ReadState(r, now)
	if !ok || !demo.ValidDelivery(st.Email) {
		http.Redirect(w, r, s.cfg.PublicURL+"/login", http.StatusSeeOther)
		return
	}
	rd := authz.SafeRedirect(st.Redirect, s.cfg.Domain, "")
	resent, sent, auto := false, st.Sent, false
	if s.resendWait(st.Sent, now) == 0 {
		held := s.issueCode(r, st.Email, true, s.powSolved(r, st.Email, now), now)
		sent = now.Unix()
		if held {
			sent = 0
		}
		auto = powAuto(r, held)
		if err := s.sessions.SetState(w, session.State{Email: st.Email, Redirect: rd, Sent: sent, Handoff: st.Handoff}, s.cfg.OTPTTL, now); err != nil {
			s.somethingWrong(w)
			return
		}
		resent = r.PostFormValue("auto") == ""
	}
	s.render(w, http.StatusOK, "code", pageData{Email: st.Email, Redirect: rd, Resent: resent,
		ResendWait: s.resendWait(sent, now), PoW: s.powFor(r, st.Email, now, auto)})
}

// handleDemoCode is the code page as a GET, so that a refresh or Back shows
// the pending code without sending another. A visitor already signed in is
// sent on to the app.
func (s *Server) handleDemoCode(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	st, ok := s.sessions.ReadState(r, now)
	if _, signedIn := s.readSession(r, now); signedIn {
		rd := ""
		if ok {
			rd = st.Redirect
		}
		http.Redirect(w, r, authz.SafeRedirect(rd, s.cfg.Domain, s.cfg.DefaultRedirect), http.StatusSeeOther)
		return
	}
	if !ok || s.demo == nil || !demo.ValidDelivery(st.Email) {
		s.demoGone(w)
		return
	}
	if _, open := s.demo.mail.Account(st.Email, st.Handoff); !open {
		s.demoGone(w)
		return
	}
	s.render(w, http.StatusOK, "code", pageData{Email: st.Email, Redirect: st.Redirect,
		ResendWait: s.resendWait(st.Sent, now), PoW: s.powFor(r, st.Email, now, false)})
}

// demoRedact keeps a throwaway delivery's address out of the log: the log
// names it as a delivery and no more.
func demoRedact(v string) string {
	if strings.HasSuffix(strings.ToLower(v), "@"+demo.DeliveryDomain) {
		return "(a delivery)"
	}
	return v
}
