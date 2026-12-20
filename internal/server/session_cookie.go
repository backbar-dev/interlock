package server

import (
	"bytes"
	"time"

	"github.com/backbar-dev/interlock/internal/session"
	"github.com/backbar-dev/interlock/internal/store"
)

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
