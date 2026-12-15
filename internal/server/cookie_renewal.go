package server

import (
	"net/http"
	"time"

	"github.com/backbar-dev/interlock/internal/session"
	"github.com/backbar-dev/interlock/internal/store"
)

// setSessionCookie sends the browser the session cookie for token, and
// records when it was set. An app address's cookie has a Max-Age of
// SESSION_TTL, the idle limit (A10.3): the session behind it lasts as long
// as it is used, up to SESSION_MAX_AGE, and the cookie is renewed at half
// the idle limit. The sign-in host's own cookie lasts until the session's
// absolute expiry, because only a visit to the sign-in host renews it while
// the session lives on through the addresses; a cookie that lapsed sooner
// would leave the sign-in host unable to sign the person out. The gateway
// still ends the session at the idle limit, whatever the cookie says. A
// card or a smoke session, which is never renewed, keeps its own expiry.
func (s *Server) setSessionCookie(w http.ResponseWriter, token string, x *store.Session, now time.Time) {
	exp := x.Expires
	switch {
	case x.Kind == session.KindBreakGlass || x.Kind == session.KindSmoke:
	case s.hostToken(token, x):
		exp = s.absoluteExpiry(x)
	default:
		exp = now.Add(s.cfg.SessionTTL)
	}
	s.sessions.SetSession(w, token, exp, now)
	s.live.cookieSet(string(session.TokenHash(token)), now)
}

// cookieDue reports whether the request's session cookie is due to be
// renewed: on the first admitted request after half of SESSION_TTL has
// passed since the gateway set it or last renewed it, and at no other time
// (A10.3). A card or a smoke session is never renewed.
func (s *Server) cookieDue(r *http.Request, id *session.Identity, now time.Time) bool {
	if id.Kind == session.KindBreakGlass || id.Kind == session.KindSmoke || s.cfg.SessionTTL <= 0 {
		return false
	}
	value, ok := s.sessions.SessionToken(r)
	if !ok {
		return false
	}
	at, known := s.live.cookieSetAt(string(session.TokenHash(value)))
	return known && !now.Before(at.Add(s.cfg.SessionTTL/2))
}

// cookieSet records that the cookie for the token with hash h was set at now.
func (l *liveSessions) cookieSet(h string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.cookieAt == nil {
		l.cookieAt = map[string]time.Time{}
	}
	if _, live := l.addrs[h]; live || l.byHash[h] != nil {
		l.cookieAt[h] = now
	}
}

// cookieSetAt is when the cookie for the token with hash h was last set:
// as recorded, or else when its token was made, which is never later.
func (l *liveSessions) cookieSetAt(h string) (time.Time, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if t, ok := l.cookieAt[h]; ok {
		return t, true
	}
	if a := l.addrs[h]; a != nil {
		return a.Created, true
	}
	if x := l.byHash[h]; x != nil {
		return x.SignedIn, true
	}
	return time.Time{}, false
}
