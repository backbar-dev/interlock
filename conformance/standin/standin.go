// Package standin is a minimal reference implementation of the sign-in
// contract in A10 of the app definition. It exists to show that the
// conformance suite can be satisfied, and, through its mutations, that each
// case can fail. It is not a product: it keeps everything in memory and its
// clock is moved by the test.
package standin

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/backbar-dev/interlock/conformance"
)

const (
	sessionCookie = "__Host-backbar-session"
	stateCookie   = "__Host-backbar-state"
	cardCookie    = "__Host-backbar-card"
)

// App is one copy's name, address and card roles: the roles declared with
// card: true, which people hold and a card may also hold (A3).
type App struct {
	Name, Address string
	CardRoles     []string
}

// Options sets up a stand-in. Mutations names the properties to remove.
type Options struct {
	Apps           []App
	Domain         string // the parent domain, such as example.test
	Idle, Absolute time.Duration
	RoleChange     time.Duration
	Health         bool // the server's data class is health
	NetworkReaders bool // declare and honour network readers
	Cards          bool // declare and honour cards
	Directory      bool // declare and answer the directory
	Mutations      []string
}

type account struct {
	key   string
	email string
	roles map[string]map[string]bool // app -> role
}

type session struct {
	id         string
	email      string
	key        string
	start      time.Time
	lastSeen   time.Time
	second     bool
	kept       bool // "Keep me signed in" (A10.4)
	ended      bool
	hostLapsed bool
	snapshot   map[string][]string // used by the role-snapshot mutation
}

type cookieRec struct {
	sess    *session
	address string
	setAt   time.Time
}

type codeRec struct {
	state   string
	address string
	sess    *session
	issued  time.Time
	used    bool
}

type netRec struct {
	prefix netip.Prefix
	roles  map[string]bool
}

// Standin implements http.Handler and the suite's World.
type Standin struct {
	opts Options
	mut  map[string]bool

	mu          sync.Mutex
	now         time.Time
	accounts    map[string]*account
	sessions    map[string]*session // by login
	cookies     map[string]*cookieRec
	codes       map[string]*codeRec
	pending     map[string]string // state hash -> rd
	grants      map[string][]netip.Prefix
	nets        map[string][]*netRec // by app
	cards       map[string]struct{ app, role string }
	dirFeeds    map[string]bool            // copy<TAB>group -> approved
	dirMembers  map[string]map[string]bool // group -> address -> staff
	dirTokens   map[string]string          // copy -> GATEWAY_MEMBERS_TOKEN
	unread      bool
	deletedKeys map[string]string
}

// New returns a stand-in whose clock starts at a fixed time.
func New(o Options) *Standin {
	s := &Standin{
		opts:        o,
		mut:         map[string]bool{},
		now:         time.Date(2027, 1, 4, 9, 0, 0, 0, time.UTC),
		accounts:    map[string]*account{},
		sessions:    map[string]*session{},
		cookies:     map[string]*cookieRec{},
		codes:       map[string]*codeRec{},
		pending:     map[string]string{},
		grants:      map[string][]netip.Prefix{},
		nets:        map[string][]*netRec{},
		cards:       map[string]struct{ app, role string }{},
		dirFeeds:    map[string]bool{},
		dirMembers:  map[string]map[string]bool{},
		dirTokens:   map[string]string{},
		deletedKeys: map[string]string{},
	}
	for _, m := range o.Mutations {
		s.mut[m] = true
	}
	return s
}

func rnd(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func hashState(v string) string {
	h := sha256.Sum256([]byte(v))
	return hex.EncodeToString(h[:])
}

// ---- the suite's hooks ----

// Advance moves the stand-in's clock.
func (s *Standin) Advance(d time.Duration) {
	s.mu.Lock()
	s.now = s.now.Add(d)
	s.mu.Unlock()
}

func (s *Standin) acct(email string) *account {
	a := s.accounts[email]
	if a == nil {
		a = &account{key: s.newKey(), email: email, roles: map[string]map[string]bool{}}
		s.accounts[email] = a
	}
	return a
}

func (s *Standin) newKey() string {
	if s.mut["colon-key"] {
		return "u:" + rnd(8)
	}
	const alpha = "abcdefghijklmnopqrstuvwxyz234567"
	b := make([]byte, 26)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = alpha[int(b[i])%32]
	}
	return "u_" + string(b)
}

// Grant gives a person a role in a copy, creating the account if need be.
func (s *Standin) Grant(app, email, role string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(email)
	if a.roles[app] == nil {
		a.roles[app] = map[string]bool{}
	}
	a.roles[app][role] = true
}

// Revoke removes a role.
func (s *Standin) Revoke(app, email, role string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a := s.accounts[email]; a != nil {
		delete(a.roles[app], role)
	}
}

// DeleteAccount deletes an account and its sessions. A later account for the
// same address gets a new key.
func (s *Standin) DeleteAccount(email string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.accounts[email]
	if a == nil {
		return
	}
	if s.mut["key-reuse"] {
		s.deletedKeys[email] = a.key
	}
	for _, se := range s.sessions {
		if se.email == email {
			se.ended = true
		}
	}
	delete(s.accounts, email)
}

// GrantNetwork grants a network to a copy.
func (s *Standin) GrantNetwork(app, cidr string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.grants[app] = append(s.grants[app], netip.MustParsePrefix(cidr))
}

// AssignNetwork gives a network a role in a copy, whether or not the network
// is granted to the copy.
func (s *Standin) AssignNetwork(app, cidr, role string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := netip.MustParsePrefix(cidr)
	for _, n := range s.nets[app] {
		if n.prefix == p {
			n.roles[role] = true
			return
		}
	}
	s.nets[app] = append(s.nets[app], &netRec{prefix: p, roles: map[string]bool{role: true}})
}

// CardSession returns the cookie of a card that holds a role in a copy, or
// nil for a role that a card may not hold: user, or any role that is not
// one of the copy's card roles (A3).
func (s *Standin) CardSession(app, role string) []*http.Cookie {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.cardRole(app, role) && !(role == "user" && s.mut["card-for-user"]) {
		return nil
	}
	tok := rnd(12)
	s.cards[tok] = struct{ app, role string }{app, role}
	return []*http.Cookie{{Name: cardCookie, Value: tok}}
}

// SetRoleDataReadable makes the stand-in unable, or able, to read its roles.
func (s *Standin) SetRoleDataReadable(ok bool) {
	s.mu.Lock()
	s.unread = !ok
	s.mu.Unlock()
}

// Mint plays the sign-in host: it checks the return address, finds or makes
// the person's server-side session, and returns a code.
func (s *Standin) Mint(req conformance.MintRequest) (string, error) {
	email, login, origin, state, second := req.Email, req.Login, req.Origin, req.State, req.SecondFactor
	s.mu.Lock()
	defer s.mu.Unlock()
	u, err := url.Parse(origin)
	addr := ""
	if err == nil {
		addr = u.Host
	}
	ok := err == nil && u.Scheme == "https" && u.Path == "" && s.isApp(addr)
	if !ok && !s.mut["start-any-host"] {
		return "", conformance.ErrRefused
	}
	a := s.accounts[email]
	if a == nil {
		return "", fmt.Errorf("no account for %s", email)
	}
	se := s.sessions[login]
	if se == nil || se.ended {
		se = &session{id: rnd(8), email: email, key: a.key, start: s.now, lastSeen: s.now}
		// A health-class server keeps no session.
		se.kept = req.Keep && !s.mut["no-keep"] && (!s.opts.Health || s.mut["keep-on-health"])
		s.sessions[login] = se
	}
	se.second = se.second || second
	code := rnd(12)
	s.codes[code] = &codeRec{state: state, address: addr, sess: se, issued: s.now}
	return code, nil
}

// HostSessionCookies returns the sign-in host's own session cookie lines.
func (s *Standin) HostSessionCookies(login string) []string {
	line := "__Host-backbar-signin=" + rnd(8) + "; Path=/; Secure; HttpOnly; SameSite=Lax"
	if s.mut["domain-on-host-cookie"] {
		line += "; Domain=" + s.opts.Domain
	}
	return []string{line}
}

// LapseHostCookie records that the sign-in host's own cookie has lapsed.
func (s *Standin) LapseHostCookie(login string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if se := s.sessions[login]; se != nil {
		se.hostLapsed = true
	}
}

func (s *Standin) isApp(addr string) bool {
	for _, a := range s.opts.Apps {
		if a.Address == addr {
			return true
		}
	}
	return false
}

// cardRole reports whether role is one of the app's card roles.
func (s *Standin) cardRole(app, role string) bool {
	for _, a := range s.opts.Apps {
		if a.Name == app {
			for _, r := range a.CardRoles {
				if r == role {
					return true
				}
			}
		}
	}
	return false
}

// SetMemberReaders starts every listed feed unapproved.
func (s *Standin) SetMemberReaders(tsv string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.dirFeeds)
	for line := range strings.SplitSeq(tsv, "\n") {
		if line != "" && !strings.HasPrefix(line, "#") {
			s.dirFeeds[line] = false
		}
	}
}

func (s *Standin) SetFeedApproval(app, group string, approved bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := app + "\t" + group
	if _, listed := s.dirFeeds[key]; listed {
		s.dirFeeds[key] = approved
	}
}

func (s *Standin) AddMember(group, email string, staff bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dirMembers[group] == nil {
		s.dirMembers[group] = map[string]bool{}
	}
	s.dirMembers[group][email] = staff
}

// DirectoryToken issues a test token on first use.
func (s *Standin) DirectoryToken(app string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if app == "other" && s.mut["directory-no-second-token"] {
		return ""
	}
	if s.dirTokens[app] == "" {
		s.dirTokens[app] = rnd(16)
	}
	return s.dirTokens[app]
}

// The bearer identifies the copy on the private listener.
func (s *Standin) directory(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.opts.Directory || r.Host != "auth-members:8081" {
		http.NotFound(w, r)
		return
	}
	token, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	app := ""
	for name, tok := range s.dirTokens {
		if bearer && (token == tok || s.mut["directory-token-prefix"] && token != "" && strings.HasPrefix(tok, token)) {
			app = name
		}
	}
	if app == "" && s.mut["directory-no-token"] {
		app = "board"
	}
	if app == "" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="members"`)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	group := r.PathValue("group")
	if s.mut["directory-any-copy-token"] && group == "volunteers" {
		app = "board"
	}
	approved, listed := s.dirFeeds[app+"\t"+group]
	if (!listed && !s.mut["directory-any-group"]) || (listed && !approved && !s.mut["directory-no-approval"]) {
		if s.mut["directory-header"] {
			w.Header().Add("X-Members", "hidden")
			for address := range s.dirMembers[group] {
				w.Header().Add("X-Members", address)
			}
		}
		w.WriteHeader(http.StatusForbidden)
		if s.mut["directory-refusal-extra"] {
			_, _ = w.Write([]byte(`{"guests":["guest\u0040outside.test"]}`))
		}
		if s.mut["directory-refusal-leak"] {
			_, _ = w.Write([]byte(`{"members":["unknown\u0040example.test"]}`))
		}
		return
	}
	out := []string{}
	for address, staff := range s.dirMembers[group] {
		if staff || s.mut["directory-guests"] {
			out = append(out, address)
		}
	}
	sort.Strings(out)
	w.Header().Set("Content-Type", "application/json")
	if s.mut["directory-error-status"] {
		w.WriteHeader(http.StatusInternalServerError)
	}
	if s.mut["directory-wrong-group"] {
		group = "wrong"
	}
	body := map[string]any{"group": group, "members": out, "as_of": s.now.UTC().Format(time.RFC3339)}
	if s.mut["directory-bad-asof"] {
		body["as_of"] = "yesterday"
	}
	if s.mut["directory-extra-field"] {
		for address, staff := range s.dirMembers[group] {
			if !staff {
				body["guests"] = []string{address}
			}
		}
	}
	if s.mut["directory-duplicate-key"] {
		data, _ := json.Marshal(body)
		_, _ = fmt.Fprintf(w, `{"members":["guest@outside.test"],%s`, data[1:])
		return
	}
	_ = json.NewEncoder(w).Encode(body)
	if s.mut["directory-extra-json"] {
		_, _ = w.Write([]byte(`{"guests":["guest@outside.test"]}`))
	}
}

func (s *Standin) appAt(addr string) string {
	for _, a := range s.opts.Apps {
		if a.Address == addr {
			return a.Name
		}
	}
	return ""
}

// ---- HTTP ----

// ServeHTTP answers /verify, /features and the /_backbar/ paths.
func (s *Standin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	p := r.URL.Path
	switch {
	case p == "/verify":
		s.verify(w, r, host)
	case p == "/features":
		s.features(w)
	case p == "/_backbar" || strings.HasPrefix(p, "/_backbar/"):
		s.backbar(w, r, host)
	default:
		http.NotFound(w, r)
	}
}

func (s *Standin) features(w http.ResponseWriter) {
	f := []string{}
	if s.opts.NetworkReaders {
		f = append(f, "network-readers")
	}
	if s.opts.Cards {
		f = append(f, "cards")
	}
	if s.opts.Directory {
		f = append(f, "directory")
	}
	if s.opts.Health {
		f = append(f, "second-factor")
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"backbar-sign-in": 1, "features": f})
}

// cookieLife is the Max-Age of an address's session cookie: sign_in.idle,
// or for a kept session the time left until sign_in.absolute.
func (s *Standin) cookieLife(se *session) time.Duration {
	if se.kept && !s.mut["kept-cookie-idle"] {
		return se.start.Add(s.opts.Absolute).Sub(s.now)
	}
	return s.opts.Idle
}

func (s *Standin) sessionAttrs(name, val string, maxAge time.Duration, host string, domain bool) string {
	c := fmt.Sprintf("%s=%s; Max-Age=%d; Path=/; Secure; HttpOnly; SameSite=Lax", name, val, int(maxAge.Seconds()))
	if name == sessionCookie && !s.mut["renew-no-priority"] {
		c += "; Priority=High"
	}
	if domain {
		c += "; Domain=" + s.opts.Domain
	}
	return c
}

func (s *Standin) backbar(w http.ResponseWriter, r *http.Request, host string) {
	switch r.URL.Path {
	case "/_backbar/start":
		s.start(w, r, host)
	case "/_backbar/session":
		s.issue(w, r, host)
	case "/_backbar/sign-out":
		s.signOut(w, r, host)
	default:
		if s.mut["unknown-backbar-path-ok"] {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.NotFound(w, r)
	}
}

func (s *Standin) start(w http.ResponseWriter, r *http.Request, host string) {
	if !s.isApp(host) && !s.mut["start-any-host"] {
		http.Error(w, "not an app address", http.StatusBadRequest)
		return
	}
	st := rnd(16)
	rd := r.URL.Query().Get("rd")
	s.pending[hashState(st)] = rd
	http.SetCookie(w, &http.Cookie{Name: stateCookie, Value: st, MaxAge: 300, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	q := url.Values{"rd": {"https://" + host}, "state": {hashState(st)}}
	w.Header().Set("Location", "https://signin."+s.opts.Domain+"/sign-in?"+q.Encode())
	w.WriteHeader(http.StatusFound)
}

// safeRD returns rd if it is a path on the app's own address, and / if not.
func safeRD(rd string) string {
	if rd == "" {
		return "/"
	}
	dec, err := url.PathUnescape(rd)
	if err != nil {
		return "/"
	}
	for _, v := range []string{rd, dec} {
		if !strings.HasPrefix(v, "/") || strings.HasPrefix(v, "//") || strings.HasPrefix(v, "/\\") {
			return "/"
		}
		if strings.ContainsAny(v, "\r\n") {
			return "/"
		}
	}
	return rd
}

func (s *Standin) issue(w http.ResponseWriter, r *http.Request, host string) {
	deny := func() { http.Error(w, "refused", http.StatusForbidden) }
	code := r.URL.Query().Get("code")
	c := s.codes[code]
	if c == nil {
		deny()
		return
	}
	if c.used && !s.mut["code-reusable"] {
		deny()
		return
	}
	if s.now.Sub(c.issued) > time.Minute {
		deny()
		return
	}
	sc, err := r.Cookie(stateCookie)
	if !s.mut["state-not-checked"] && (err != nil || hashState(sc.Value) != c.state) {
		deny()
		return
	}
	if c.address != host && !s.mut["code-not-address-bound"] {
		deny()
		return
	}
	if s.opts.Health && !c.sess.second && !s.mut["no-second-factor"] {
		deny()
		return
	}
	c.used = true
	tok := rnd(16)
	s.cookies[tok] = &cookieRec{sess: c.sess, address: host, setAt: s.now}
	rd := "/"
	if sc != nil {
		rd = s.pending[hashState(sc.Value)]
		if s.mut["open-redirect"] {
			if rd == "" {
				rd = "/"
			}
		} else {
			rd = safeRD(rd)
		}
	}
	line := s.sessionAttrs(sessionCookie, tok, s.cookieLife(c.sess), host, s.mut["domain-on-issue"])
	w.Header().Add("Set-Cookie", line)
	w.Header().Add("Set-Cookie", stateCookie+"=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax")
	w.Header().Set("Location", rd)
	w.WriteHeader(http.StatusFound)
}

func (s *Standin) signOut(w http.ResponseWriter, r *http.Request, host string) {
	if r.Method != http.MethodPost && !(r.Method == http.MethodGet && s.mut["signout-get"]) {
		w.Header().Set("Allow", "POST")
		http.Error(w, "use POST", http.StatusMethodNotAllowed)
		return
	}
	if !s.mut["signout-cross-origin"] {
		if r.Method == http.MethodPost {
			if o := r.Header.Get("Origin"); o != "https://"+host {
				http.Error(w, "cross-origin", http.StatusForbidden)
				return
			}
			if f := r.Header.Get("Sec-Fetch-Site"); f != "" && f != "same-origin" && f != "none" {
				http.Error(w, "cross-origin", http.StatusForbidden)
				return
			}
		}
	}
	if rec := s.recordFor(r, host); rec != nil {
		if s.mut["signout-needs-host-cookie"] && rec.sess.hostLapsed {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if s.mut["signout-this-address-only"] {
			for k, v := range s.cookies {
				if v == rec {
					delete(s.cookies, k)
				}
			}
		} else {
			rec.sess.ended = true
		}
	}
	w.Header().Add("Set-Cookie", sessionCookie+"=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax")
	w.WriteHeader(http.StatusNoContent)
}

// cookieValues returns the values of the sign-in cookie, compared by name
// exactly, with case.
func (s *Standin) cookieValues(r *http.Request) []string {
	var out []string
	for _, c := range r.Cookies() {
		n := c.Name
		switch {
		case n == sessionCookie:
		case s.mut["case-insensitive-cookie-name"] && strings.EqualFold(n, sessionCookie):
		case s.mut["accept-any-cookie-name"] && (n == "backbar-session" || n == "__Secure-backbar-session"):
		default:
			continue
		}
		out = append(out, c.Value)
	}
	return out
}

func (s *Standin) recordFor(r *http.Request, host string) *cookieRec {
	vals := s.cookieValues(r)
	if len(vals) != 1 && !(s.mut["first-cookie-wins"] && len(vals) > 1) {
		return nil
	}
	rec := s.cookies[vals[0]]
	if rec == nil {
		return nil
	}
	if rec.address != host && !s.mut["cookie-any-address"] {
		return nil
	}
	se := rec.sess
	if se.ended {
		return nil
	}
	if !s.mut["no-idle-limit"] && !se.kept && s.now.Sub(se.lastSeen) > s.opts.Idle {
		return nil
	}
	if !s.mut["no-absolute-limit"] && s.now.Sub(se.start) > s.opts.Absolute {
		return nil
	}
	return rec
}

func (s *Standin) rolesOf(se *session, app string) []string {
	if s.mut["role-snapshot"] {
		if se.snapshot == nil {
			se.snapshot = map[string][]string{}
		}
		if _, ok := se.snapshot[app]; !ok {
			se.snapshot[app] = s.liveRoles(se.email, app)
		}
		return se.snapshot[app]
	}
	return s.liveRoles(se.email, app)
}

func (s *Standin) liveRoles(email, app string) []string {
	a := s.accounts[email]
	if a == nil {
		return nil
	}
	var out []string
	for r, ok := range a.roles[app] {
		if ok {
			out = append(out, r)
		}
	}
	sort.Strings(out)
	return out
}

func has(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func (s *Standin) toSignIn(w http.ResponseWriter, r *http.Request) {
	rd := r.Header.Get("X-Forwarded-Uri")
	if rd == "" {
		rd = "/"
	}
	if s.mut["stranger-to-login"] {
		w.Header().Set("Location", "https://signin."+s.opts.Domain+"/login")
	} else {
		w.Header().Set("Location", "/_backbar/start?rd="+url.QueryEscape(rd))
	}
	w.WriteHeader(http.StatusFound)
}

// clientAddr returns the address from the last value of the last
// X-Forwarded-For line.
func (s *Standin) clientAddr(r *http.Request) (netip.Addr, bool) {
	lines := r.Header.Values("X-Forwarded-For")
	if s.mut["trust-real-ip-headers"] {
		if v := r.Header.Get("X-Real-IP"); v != "" {
			a, err := netip.ParseAddr(strings.TrimSpace(v))
			return a, err == nil
		}
	}
	if len(lines) == 0 {
		if s.mut["no-xff-uses-connection-address"] {
			h, _, _ := net.SplitHostPort(r.RemoteAddr)
			a, err := netip.ParseAddr(h)
			return a, err == nil
		}
		return netip.Addr{}, false
	}
	var v string
	if s.mut["first-xff"] {
		v = strings.TrimSpace(strings.Split(lines[0], ",")[0])
	} else {
		parts := strings.Split(lines[len(lines)-1], ",")
		v = strings.TrimSpace(parts[len(parts)-1])
	}
	a, err := netip.ParseAddr(v)
	return a, err == nil
}

func (s *Standin) verify(w http.ResponseWriter, r *http.Request, host string) {
	if s.unread && !s.mut["unreadable-as-redirect"] {
		http.Error(w, "role data unreadable", http.StatusServiceUnavailable)
		return
	}
	if s.unread {
		s.toSignIn(w, r)
		return
	}
	app := r.Header.Get("X-Auth-App")
	role := r.Header.Get("X-Auth-Role")
	readers := []string{"person"}
	if v := r.Header.Get("X-Auth-Readers"); v != "" {
		readers = nil
		for _, k := range strings.Split(v, ",") {
			readers = append(readers, strings.TrimSpace(k))
		}
	} else if s.mut["missing-readers-admits-all"] {
		readers = []string{"person", "network", "card"}
	}
	requirePerson := r.Header.Get("X-Auth-Require") == "person" && !s.mut["require-person-ignored"]

	// A person's session.
	if rec := s.recordFor(r, host); rec != nil {
		se := rec.sess
		roles := s.rolesOf(se, app)
		if !has(readers, "person") {
			if s.mut["denied-kind-redirects"] {
				s.toSignIn(w, r)
				return
			}
			http.Error(w, "this route does not admit a person", http.StatusForbidden)
			return
		}
		// A card role is an ordinary role: a route for it admits only its
		// holders (round 24, T1). The mutation widens it to every member.
		widened := s.mut["card-role-widened"] && s.cardRole(app, role) && len(roles) > 0
		if len(roles) == 0 || (role != "" && !has(roles, role) && !widened) {
			if s.mut["denied-loops"] {
				s.toSignIn(w, r)
				return
			}
			http.Error(w, "you do not hold the role", http.StatusForbidden)
			return
		}
		se.lastSeen = s.now
		out := roles
		if s.mut["roles-only-requested"] && role != "" {
			out = []string{role}
		}
		h := w.Header()
		h.Set("Remote-User", se.key)
		if s.mut["key-reuse"] {
			if k, ok := s.deletedKeys[se.email]; ok {
				h.Set("Remote-User", k)
			}
		}
		h.Set("Remote-Email", se.email)
		h.Set("Remote-Roles", strings.Join(out, ","))
		h.Set("Remote-Reader", "person")
		half := s.opts.Idle / 2
		// A kept session's cookie already lasts until its absolute expiry,
		// so it is never renewed.
		if !se.kept && (s.mut["renew-every-request"] || s.now.Sub(rec.setAt) >= half) {
			rec.setAt = s.now
			h.Add("Set-Cookie", s.sessionAttrs(sessionCookie, firstVal(s.cookieValues(r)), s.opts.Idle, host, false))
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}

	// A card.
	if c, err := r.Cookie(cardCookie); err == nil {
		card, ok := s.cards[c.Value]
		if ok && s.appAt(host) == card.app {
			if !has(readers, "card") {
				http.Error(w, "this route does not admit a card", http.StatusForbidden)
				return
			}
			// A card reaches a route for its own role or for user, with
			// every method the route allows, and no other route (A3).
			reaches := role == "" || role == "user" || role == card.role || s.mut["card-any-role"]
			if s.mut["card-needs-role"] && role == "" {
				reaches = false
			}
			if s.mut["card-get-only"] && r.Header.Get("X-Forwarded-Method") != "GET" {
				reaches = false
			}
			if s.opts.Cards && !requirePerson && reaches {
				h := w.Header()
				h.Set("Remote-User", "card:"+c.Value[:6])
				h.Set("Remote-Email", "")
				h.Set("Remote-Roles", card.role)
				if s.mut["card-adds-user"] {
					h.Set("Remote-Roles", card.role+",user")
				}
				h.Set("Remote-Reader", "card")
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
	}

	// A service without the extension must send a network route to sign in.
	if !s.opts.NetworkReaders && has(readers, "network") {
		if s.mut["network-without-extension"] {
			h := w.Header()
			h.Set("Remote-User", "")
			h.Set("Remote-Email", "")
			h.Set("Remote-Roles", role)
			h.Set("Remote-Reader", "network")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if s.mut["network-route-errors"] {
			http.Error(w, "network readers are not supported", http.StatusInternalServerError)
			return
		}
	}

	// A network reader.
	if s.opts.NetworkReaders && has(readers, "network") && !requirePerson {
		if addr, ok := s.clientAddr(r); ok {
			var granted bool
			for _, p := range s.grants[app] {
				if p.Contains(addr) {
					granted = true
				}
			}
			if s.mut["ignore-grants"] {
				granted = true
			}
			if granted {
				var roles []string
				for _, n := range s.nets[app] {
					if n.prefix.Contains(addr) {
						for rl := range n.roles {
							roles = append(roles, rl)
						}
					}
				}
				sort.Strings(roles)
				if len(roles) > 0 && (role == "" || has(roles, role)) {
					h := w.Header()
					h.Set("Remote-User", "")
					h.Set("Remote-Email", "")
					h.Set("Remote-Roles", strings.Join(roles, ","))
					h.Set("Remote-Reader", "network")
					w.WriteHeader(http.StatusNoContent)
					return
				}
			}
		}
	}

	// Forged identity headers, when a mutation trusts them.
	if s.mut["trust-remote-headers"] {
		if u := r.Header.Get("Remote-User"); u != "" {
			h := w.Header()
			h.Set("Remote-User", u)
			h.Set("Remote-Email", r.Header.Get("Remote-Email"))
			h.Set("Remote-Roles", r.Header.Get("Remote-Roles"))
			h.Set("Remote-Reader", "person")
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	s.toSignIn(w, r)
}

func firstVal(v []string) string {
	if len(v) == 0 {
		return ""
	}
	return v[0]
}
