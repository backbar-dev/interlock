package server

import (
	"bytes"
	"net/http"
	"time"

	"github.com/backbar-dev/interlock/internal/session"
	"github.com/backbar-dev/interlock/internal/store"
)

// setSessionCookie sends the browser the session cookie for token, whose
// session is x.
//
// The sign-in host's own cookie lasts until the session's absolute expiry,
// SESSION_MAX_AGE from sign-in, because only a visit to the sign-in host
// renews it, while the session lives on as long as any address uses it. A
// cookie that lapsed sooner would leave the sign-in host unable to sign the
// person out, and would start a second session in the same browser. The
// gateway still ends the session itself at the idle limit, whatever the
// cookie says. A card's and a smoke session, which are never renewed, keep
// their own expiry, as does each app address's cookie (A10.3).
func (s *Server) setSessionCookie(w http.ResponseWriter, token string, x *store.Session, now time.Time) {
	exp := x.Expires
	if s.hostToken(token, x) {
		exp = s.absoluteExpiry(x)
	}
	s.sessions.SetSession(w, token, exp, now)
}

// hostToken reports whether token is the sign-in host's own token for x,
// rather than an app address's, of a session that is renewed.
func (s *Server) hostToken(token string, x *store.Session) bool {
	return x.Kind != session.KindBreakGlass && x.Kind != session.KindSmoke && bytes.Equal(session.TokenHash(token), x.Hash)
}

// absoluteExpiry is when x ends whatever its use: SESSION_MAX_AGE from its
// sign-in, or its own expiry when there is no such limit or that comes first.
func (s *Server) absoluteExpiry(x *store.Session) time.Time {
	if max := s.cfg.SessionMaxAge; max > 0 && x.SignedIn.Add(max).After(x.Expires) {
		return x.SignedIn.Add(max)
	}
	return x.Expires
}
