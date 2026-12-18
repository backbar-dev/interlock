package server

import (
	"net/http"
	"time"

	"github.com/backbar-dev/interlock/internal/config"
	"github.com/backbar-dev/interlock/internal/session"
	"github.com/backbar-dev/interlock/internal/store"
)

// setSessionCookie sends the browser the session cookie for token, and
// records when it was set. An app address's cookie has a Max-Age of
// SESSION_TTL, the idle limit (A10.3): the session behind it lasts as long
// as it is used, up to SESSION_MAX_AGE, and the cookie is renewed at half
// the idle limit. A kept session's cookie lasts until the session's
// absolute expiry and is never renewed (A10.4). The sign-in host's own
// cookie lasts until the session's absolute expiry, because only a visit to
// the sign-in host renews it while the session lives on through the
// addresses; a cookie that lapsed sooner would leave the sign-in host unable
// to sign the person out. The gateway still ends an unkept session at the
// idle limit, whatever the cookie says. A card or a smoke session, which is
// never renewed, keeps its own expiry.
func (s *Server) setSessionCookie(w http.ResponseWriter, token string, x *store.Session, now time.Time) {
	exp := x.Expires
	switch {
	case x.Kind == session.KindBreakGlass || x.Kind == session.KindSmoke:
	case s.hostToken(token, x), s.kept(x.Kind, x.TTL):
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
// (A10.3). A card, a smoke session and a kept session are never renewed.
func (s *Server) cookieDue(r *http.Request, id *session.Identity, now time.Time) bool {
	if id.Kind == session.KindBreakGlass || id.Kind == session.KindSmoke || s.cfg.SessionTTL <= 0 {
		return false
	}
	if s.kept(id.Kind, s.sessions.SessionTTL(id)) {
		return false
	}
	value, ok := s.sessions.SessionToken(r)
	if !ok {
		return false
	}
	at, known := s.live.cookieSetAt(string(session.TokenHash(value)))
	return known && !now.Before(at.Add(s.cfg.SessionTTL/2))
}

// mayKeep reports whether a session of this kind may be kept, which
// "Keep me signed in" asks for (A10.4). A guest's session is never kept,
// which bounds how long an unwanted guest holds a session that nobody has
// ended, and no session is kept on a health-class server, which offers no
// box and ignores a submitted one.
func (s *Server) mayKeep(kind string) bool {
	return kind != session.KindGuest && kind != session.KindBreakGlass && kind != session.KindSmoke &&
		s.cfg.DataClass != config.DataClassHealth
}

// kept reports whether a session of this kind and lifetime is a kept one:
// it may be kept, and its lifetime is longer than the idle limit.
func (s *Server) kept(kind string, ttl time.Duration) bool {
	return s.mayKeep(kind) && ttl > s.cfg.SessionTTL
}

// keptTTL is a kept session's lifetime: SESSION_MAX_AGE, so that the
// session ends at its absolute expiry and never at the idle limit. The
// start refuses a SESSION_MAX_AGE shorter than SESSION_TTL; where the two
// are equal, a kept session is an ordinary one.
func (s *Server) keptTTL() time.Duration {
	return max(s.cfg.SessionMaxAge, s.cfg.SessionTTL)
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
