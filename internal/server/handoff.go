// The hand-off (A10.3): one session behind every app address, each address
// holding a host-only cookie of its own.
//
// A browser with no cookie on an app address is sent by /verify to that
// address's /_backbar/start, which sets the hand-off's state cookie and sends
// the browser to the sign-in host's /_backbar/hand-off with the return
// address and the state's hash. The sign-in host signs the person in, or
// finds that they already are, and sends the browser back to the address's
// /_backbar/session with a code that works once, lasts a minute and is bound
// to the state's hash, the address and the one server-side session. The
// address accepts the code only from the browser whose state cookie matches,
// sets its own __Host-backbar-session, which names that same session, and
// returns the browser to the page it asked for.
//
// No session cookie carries a Domain. A cookie that a page's script sets on
// the parent domain is therefore never read as a session, and a cookie issued
// for one address is refused on every other.

package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/backbar-dev/interlock/internal/session"
	"github.com/backbar-dev/interlock/internal/store"
)

// The paths under /_backbar. The proxy sends /_backbar and everything under
// it, on every address, to the gateway; any other path there is answered
// 404.
const (
	backbarPrefix = "/_backbar"
	// handoffPath is on the sign-in host.
	handoffPath = backbarPrefix + "/hand-off"
	// startPath and sessionPath are on each app address.
	startPath   = backbarPrefix + "/start"
	sessionPath = backbarPrefix + "/session"
	// signOutPath ends this session across all hosts on a same-origin POST.
	signOutPath = backbarPrefix + "/sign-out"
)

// handoffCodeTTL is how long a hand-off's code lasts.
const handoffCodeTTL = time.Minute

// The bounds on the codes held in memory: in all, and for one session.
const (
	maxHandoffCodes           = 10000
	maxHandoffCodesPerSession = 16
)

// addressKey marks a request for an app address, whose session cookie is
// that address's own token (resolveSession).
type addressKey struct{}

// withAddress marks r as a request for the app address host. An empty host
// is still an address: no session is found for it.
func withAddress(r *http.Request, host string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), addressKey{}, host))
}

// atAddress reports whether r is a request for an app address, and which.
func atAddress(r *http.Request) (string, bool) {
	host, ok := r.Context().Value(addressKey{}).(string)
	return host, ok
}

// resolveAddress finds the session named by the request's cookie at the app
// address host: a token issued for host whose session is live. A token
// issued for another address, and the sign-in host's own token, name no
// session here. The one exception is the deploy check's smoke session, whose
// token is accepted at every address so that the check can show a guard
// refusing it (smoke.go); every guard refuses that session.
func (s *Server) resolveAddress(r *http.Request, host string, now time.Time) (*store.Session, string) {
	value, ok := s.sessions.SessionToken(r)
	if !ok || host == "" {
		return nil, ""
	}
	h := session.TokenHash(value)
	l := s.live
	l.mu.RLock()
	var found *store.Session
	if a := l.addrs[string(h)]; a != nil && a.Host == host {
		found = l.byID[a.SessionID]
	} else if x := l.byHash[string(h)]; x != nil && x.Kind == session.KindSmoke {
		found = x
	}
	var cp store.Session
	if found != nil {
		cp = *found
	}
	l.mu.RUnlock()
	if found == nil || !s.sessionLive(&cp, now) {
		return nil, ""
	}
	if now.Sub(cp.LastSeen) >= seenEvery && l.markSeen(cp.ID, now) {
		if err := s.store.TouchSession(r.Context(), cp.ID, now); err != nil {
			slog.Error("session last seen", "err", logErr(err))
		}
	}
	return &cp, value
}

// addAddressLocked records an address token; the caller holds l.mu.
func (l *liveSessions) addAddressLocked(a *store.SessionAddress) {
	h := string(a.Hash)
	l.addrs[h] = a
	l.addrsOf[a.SessionID] = append(l.addrsOf[a.SessionID], h)
}

// dropAddresses forgets the address tokens with these hashes.
func (l *liveSessions) dropAddresses(hashes [][]byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, hb := range hashes {
		h := string(hb)
		a := l.addrs[h]
		if a == nil {
			continue
		}
		delete(l.addrs, h)
		delete(l.cookieAt, h)
		kept := l.addrsOf[a.SessionID][:0]
		for _, other := range l.addrsOf[a.SessionID] {
			if other != h {
				kept = append(kept, other)
			}
		}
		if len(kept) == 0 {
			delete(l.addrsOf, a.SessionID)
		} else {
			l.addrsOf[a.SessionID] = kept
		}
	}
}

// issueAddress gives the request's browser a cookie for the app address
// host that names session sid, in place of any cookie it held there. The
// session is checked again under the lock every ending takes, so an address
// cannot be given a session that has just ended.
func (s *Server) issueAddress(w http.ResponseWriter, r *http.Request, host string, sid int64, now time.Time) error {
	token, err := session.NewToken()
	if err != nil {
		return err
	}
	a := store.SessionAddress{Hash: session.TokenHash(token), SessionID: sid, Host: host, Created: now}
	l := s.live
	var replaced [][]byte
	if old, ok := s.sessions.SessionToken(r); ok {
		h := session.TokenHash(old)
		l.mu.RLock()
		if cur := l.addrs[string(h)]; cur != nil && cur.Host == host {
			replaced = append(replaced, h)
		}
		l.mu.RUnlock()
	}
	l.write.Lock()
	defer l.write.Unlock()
	l.mu.RLock()
	x := l.byID[sid]
	var cp store.Session
	if x != nil {
		cp = *x
	}
	l.mu.RUnlock()
	if x == nil || !s.sessionLive(&cp, now) || cp.Kind == session.KindSmoke {
		return errGrantGone
	}
	if err := s.store.CreateSessionAddress(r.Context(), a, replaced); err != nil {
		return err
	}
	l.dropAddresses(replaced)
	l.mu.Lock()
	l.addAddressLocked(&a)
	l.mu.Unlock()
	s.setSessionCookie(w, token, &cp, now)
	return nil
}

// handoffCode is what a hand-off's code is bound to.
type handoffCode struct {
	state string // the hash of the state the address set
	host  string // the app address
	sid   int64  // the server-side session
	exp   time.Time
}

// handoffCodes holds the codes the sign-in host has issued, by the hash of
// each code, in memory: a code lasts a minute, and a gateway that restarts
// meanwhile only sends the person through the hand-off again. Only one
// gateway process serves a database (lockDatabase).
type handoffCodes struct {
	mu     sync.Mutex
	byHash map[string]handoffCode
}

func newHandoffCodes() *handoffCodes {
	return &handoffCodes{byHash: map[string]handoffCode{}}
}

func codeKey(code string) string {
	h := sha256.Sum256([]byte(code))
	return string(h[:])
}

// errTooManyCodes refuses a code while too many are outstanding.
var errTooManyCodes = errors.New("too many hand-off codes are outstanding")

// mint issues a code for session sid at host, bound to state.
func (c *handoffCodes) mint(state, host string, sid int64, now time.Time) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	code := base64.RawURLEncoding.EncodeToString(b)
	c.mu.Lock()
	defer c.mu.Unlock()
	mine := 0
	for k, v := range c.byHash {
		switch {
		case !now.Before(v.exp):
			delete(c.byHash, k)
		case v.sid == sid:
			mine++
		}
	}
	if mine >= maxHandoffCodesPerSession || len(c.byHash) >= maxHandoffCodes {
		return "", errTooManyCodes
	}
	c.byHash[codeKey(code)] = handoffCode{state: state, host: host, sid: sid, exp: now.Add(handoffCodeTTL)}
	return code, nil
}

// take spends a code: it is removed whether or not it is then accepted, so
// it works once.
func (c *handoffCodes) take(code string, now time.Time) (handoffCode, bool) {
	if code == "" || len(code) > 64 {
		return handoffCode{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	k := codeKey(code)
	v, ok := c.byHash[k]
	delete(c.byHash, k)
	if !ok || !now.Before(v.exp) {
		return handoffCode{}, false
	}
	return v, true
}

// underBackbar reports whether a path is /_backbar or lies under it, in any
// ASCII case. The path is the decoded one, so /%5Fbackbar/x is under it too.
func underBackbar(p string) bool {
	return len(p) >= len(backbarPrefix) && strings.EqualFold(p[:len(backbarPrefix)], backbarPrefix) &&
		(len(p) == len(backbarPrefix) || p[len(backbarPrefix)] == '/')
}

// backbarPaths answers every path under /_backbar itself, so that no such
// path ever reaches another of the gateway's routes.
func (s *Server) backbarPaths(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !underBackbar(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		s.handleBackbar(w, r)
	})
}

// handleBackbar serves hand-off on the sign-in host, start and issue
// on app hosts, and sign-out on both. Other paths and hosts get a 404.
func (s *Server) handleBackbar(w http.ResponseWriter, r *http.Request) {
	host, hostPort, ok := requestHost(r)
	switch {
	case !ok:
		http.NotFound(w, r)
	case host == s.authHost():
		switch r.URL.Path {
		case signOutPath:
			if s.requireSignOutPost(w, r, s.publicOrigin()) {
				s.handleLogout(w, r)
			}
		case handoffPath:
			if onlyGet(w, r) {
				s.handleHandoff(w, r)
			}
		default:
			http.NotFound(w, r)
		}
	case s.isAppHost(host):
		origin := browserOrigin(&url.URL{Scheme: s.addressScheme(r), Host: hostPort})
		switch r.URL.Path {
		case startPath:
			if onlyGet(w, r) {
				s.handleStart(w, withAddress(r, host), host, origin)
			}
		case sessionPath:
			if onlyGet(w, r) {
				s.handleIssue(w, withAddress(r, host), host, origin)
			}
		case signOutPath:
			if s.requireSignOutPost(w, r, origin) {
				s.handleAddressSignOut(w, withAddress(r, host))
			}
		default:
			http.NotFound(w, r)
		}
	default:
		http.NotFound(w, r)
	}
}

// onlyGet answers 405 to any method but GET and HEAD.
func onlyGet(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}
	w.Header().Set("Allow", "GET, HEAD")
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	return false
}

// hostPortForm is a lower-case host name with an optional port.
var hostPortForm = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$`)

// requestHost is the host a /_backbar request was asked on, from its Host
// header: the lower-case name without a port, and the name with the port
// the browser used. A Host the proxy did not write in that form, or an
// X-Forwarded-Host that names another host, is refused.
func requestHost(r *http.Request) (host, hostPort string, ok bool) {
	hostPort = strings.ToLower(strings.TrimSpace(r.Host))
	if !hostPortForm.MatchString(hostPort) {
		return "", "", false
	}
	host = hostPort
	if h, _, err := net.SplitHostPort(hostPort); err == nil {
		host = h
	}
	if xf := forwardedHost(r); xf != "" && xf != host {
		return "", "", false
	}
	return host, hostPort, true
}

// isAppHost reports whether host is one of an app's addresses in the app
// roles manifest, and not the sign-in host.
func (s *Server) isAppHost(host string) bool {
	if host == "" || host == s.authHost() {
		return false
	}
	for _, a := range s.appRoles.Apps {
		if a.ServesHost(host) {
			return true
		}
	}
	return false
}

// addressScheme is the scheme an app address is served over: https, or
// http only in development (COOKIE_INSECURE) when the proxy says so.
func (s *Server) addressScheme(r *http.Request) string {
	if s.cfg.CookieInsecure && r.Header.Get("X-Forwarded-Proto") == "http" {
		return "http"
	}
	return "https"
}

// returnPath is rd as a path on the address a hand-off returns to, or "/"
// when rd is not one. A valid rd begins with a single "/" that is not
// followed by "/" or "\", after one round of decoding as well as before, so
// //evil.example, /\evil.example and /%2F%2Fevil.example are each refused.
// White space and control characters are refused too, since a browser drops
// a tab or a line break from a URL and could then read "/<tab>/evil" as
// "//evil". The redirect is always written in full, with the address's own
// scheme and host before the path, so the path can only ever name a page on
// that address.
func returnPath(rd string) string {
	if rd == "" || len(rd) > 4096 {
		return "/"
	}
	dec, err := url.PathUnescape(rd)
	if err != nil {
		return "/"
	}
	for _, v := range []string{rd, dec} {
		if v == "" || v[0] != '/' || (len(v) > 1 && (v[1] == '/' || v[1] == '\\')) {
			return "/"
		}
		for i := 0; i < len(v); i++ {
			if b := v[i]; b <= ' ' || b == 0x7f {
				return "/"
			}
		}
	}
	return rd
}

// hintParams copies a role guard's sign-in hints (roleLoginHint) from one
// hop of the hand-off to the next. The page reads each through clampHint.
// A domain hint can also decline an address early at /request. The guard
// still decides whether to admit a signed-in visitor.
func hintParams(q url.Values) string {
	out := ""
	for _, k := range []string{"rqd", "rqr", "rhd"} {
		if v := q.Get(k); v != "" && len(v) <= 1024 {
			out += "&" + k + "=" + url.QueryEscape(v)
		}
	}
	return out
}

// handleStart begins a hand-off at an app address: it sets the state
// cookie and sends the browser to the sign-in host. It does so whether or
// not the browser already holds this address's session, which the hand-off
// then replaces, so that the address always ends up with the session the
// sign-in host holds now.
func (s *Server) handleStart(w http.ResponseWriter, r *http.Request, host, origin string) {
	now := s.now()
	raw := r.URL.Query().Get("rd")
	rd := returnPath(raw)
	state, err := s.sessions.StartHandoff(w, r, host, rd, now)
	if err != nil {
		slog.Error("hand-off state", "err", logErr(err))
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		return
	}
	hint := roleGuardHint
	if rd == raw {
		hint = s.startHint(r.Context(), host, rd)
	}
	http.Redirect(w, r, s.handoffURL(origin, state)+hint, http.StatusFound)
}

// handoffURL is the sign-in host's side of a hand-off for the app address
// origin and the state's hash: rd is the address's origin alone, with no
// path, and the path stays in the address's state cookie (A10.3 step 1).
func (s *Server) handoffURL(origin, state string) string {
	return s.cfg.PublicURL + handoffPath + "?rd=" + url.QueryEscape(origin) + "&state=" + url.QueryEscape(state)
}

// handoffOrigin validates a hand-off's rd: exactly the origin of one of this
// server's app addresses, over https (or http in development), on the
// sign-in host's own port, with no user name, path, query or fragment. It
// returns the origin and the host name.
func (s *Server) handoffOrigin(raw string) (origin, host string, ok bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", "", false
	}
	origin, host, _, ok = s.handoffTarget(raw)
	return origin, host, ok
}

// unwrapHandoff returns the app address a sign-in is on its way to when rd is
// the sign-in host's own hand-off, and rd itself otherwise, so that the
// sign-in pages judge the destination by the app address.
func (s *Server) unwrapHandoff(rd string) string {
	u, err := url.Parse(rd)
	if err != nil || hostOf(rd) != s.authHost() || u.Path != handoffPath {
		return rd
	}
	if origin, _, ok := s.handoffOrigin(u.Query().Get("rd")); ok {
		return origin + "/"
	}
	return rd
}

// handoffTarget validates a hand-off's return address: an absolute URL on
// one of this server's app addresses, over https (or http in development),
// on the sign-in host's own port, with no user name, whose path returnPath
// accepts. It returns the address's origin, its host name, and the path.
func (s *Server) handoffTarget(raw string) (origin, host, path string, ok bool) {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return "", "", "", false
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && s.cfg.CookieInsecure) {
		return "", "", "", false
	}
	host = strings.ToLower(u.Hostname())
	if !s.isAppHost(host) || browserPort(u) != s.authPort() {
		return "", "", "", false
	}
	path = u.RequestURI()
	if returnPath(path) != path {
		return "", "", "", false
	}
	return browserOrigin(u), host, path, true
}

// viaHandoff is where to send a browser just signed in at the sign-in host
// on its way to target. A target on an app address goes first to that
// address's /_backbar/start, so that the address is given its session
// before any guard there judges the request: otherwise a person inside a
// network that holds a role would be admitted as the network, without their
// own session, and never handed one. Any other target is returned as it is.
func (s *Server) viaHandoff(target string) string {
	origin, _, path, ok := s.handoffTarget(target)
	if !ok {
		return target
	}
	return origin + startPath + "?rd=" + url.QueryEscape(path)
}

// authPort is the port in AUTH_PUBLIC_URL, "" for the scheme's default.
func (s *Server) authPort() string {
	u, err := url.Parse(s.cfg.PublicURL)
	if err != nil {
		return ""
	}
	return browserPort(u)
}

func browserPort(u *url.URL) string {
	p := u.Port()
	if (u.Scheme == "https" && p == "443") || (u.Scheme == "http" && p == "80") {
		return ""
	}
	return p
}

// handleHandoff is the sign-in host's side of the hand-off. A browser
// signed in here is sent to the app address with a code bound to the
// address's state, the address and this session. A browser not signed in is
// sent to sign in, and from there to the return address, where a fresh
// hand-off begins. A return address outside this server's app addresses is
// refused: the browser goes to the sign-in host's own pages instead.
func (s *Server) handleHandoff(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	q := r.URL.Query()
	origin, host, ok := s.handoffOrigin(q.Get("rd"))
	state := q.Get("state")
	id, signedIn := s.readSession(r, now)
	if !ok || !session.ValidStateHash(state) {
		s.logRefusal(refusedRedirect, r, "a hand-off to an address this server does not serve", "host", hostOf(q.Get("rd")))
		if signedIn {
			http.Redirect(w, r, s.cfg.PublicURL+"/welcome", http.StatusFound)
		} else {
			http.Redirect(w, r, s.loginURL(""), http.StatusFound)
		}
		return
	}
	if !signedIn {
		// A session ended elsewhere asks the sites to delete what they saved
		// for it (signed_out_mark.go), as /verify does.
		s.markIfEnded(w, r, now)
		// After signing in, the browser comes back here with the same
		// state, so the address's own state cookie still names the path.
		http.Redirect(w, r, s.loginURL(s.handoffURL(origin, state))+hintParams(q), http.StatusFound)
		return
	}
	code, err := s.handoffs.mint(state, host, id.SID, now)
	if err != nil {
		slog.Error("hand-off code", "err", logErr(err))
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, origin+sessionPath+"?code="+code, http.StatusFound)
}

// The page an app address shows when it cannot accept a hand-off's code
// and the browser holds no session there.
const msgHandoffRefused = "We have not been able to sign you in to this page. Please open the page again."

// handleIssue is an app address's side of the hand-off: it accepts the code
// only when it was issued for this address, the browser's state cookie
// matches the hash bound to it, and its session is still live. It then sets
// this address's own session cookie, naming that same session, and sends
// the browser to the page the hand-off began from. A code that is refused is
// spent all the same. A browser that already holds this address's session
// (another tab finished first) is sent to the address's first page.
func (s *Server) handleIssue(w http.ResponseWriter, r *http.Request, host, origin string) {
	now := s.now()
	c, ok := s.handoffs.take(r.URL.Query().Get("code"), now)
	rd := ""
	if ok && c.host == host {
		rd, ok = s.sessions.TakeHandoff(w, r, host, c.state, now)
	} else {
		ok = false
	}
	if ok {
		err := s.issueAddress(w, r, host, c.sid, now)
		if err == nil {
			http.Redirect(w, r, origin+returnPath(rd), http.StatusFound)
			return
		}
		if !errors.Is(err, errGrantGone) {
			slog.Error("hand-off cookie", "err", logErr(err))
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}
	}
	s.logRefusal(refusedHandoff, r, "a hand-off code that does not match this browser or address", "host", host)
	if x, _ := s.resolveSession(r, now); x != nil && x.Kind != session.KindSmoke {
		http.Redirect(w, r, origin+"/", http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusBadRequest)
	_, _ = w.Write([]byte(msgHandoffRefused + "\n"))
}

// startURL is where /verify sends a request with no session on an app
// address. Only the return path travels to /_backbar/start. On other
// hosts it returns "", and the guard redirects straight to sign-in.
func (s *Server) startURL(r *http.Request) string {
	if _, ok := atAddress(r); !ok {
		return ""
	}
	hostPort := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Host")))
	if !hostPortForm.MatchString(hostPort) {
		return ""
	}
	host := hostPort
	if h, _, err := net.SplitHostPort(hostPort); err == nil {
		host = h
	}
	if !s.isAppHost(host) {
		return ""
	}
	uri := r.Header.Get("X-Forwarded-Uri")
	if uri == "" {
		uri = "/"
	}
	return s.addressScheme(r) + "://" + hostPort + startPath + "?rd=" + url.QueryEscape(returnPath(uri))
}
