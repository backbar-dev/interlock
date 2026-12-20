// The sign-out mark for a session that was ended elsewhere.

package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/backbar-dev/interlock/internal/session"
	"github.com/backbar-dev/interlock/internal/store"
)

// The sites on the cookie domain delete the staff pages they saved, and the
// list of pages recently viewed, when they see the sign-out mark
// (session.SignedOutCookie). A person's own sign-out sets it at once. A
// session ended anywhere else (by an administrator, by "Sign out
// everywhere" or ending other sessions, or by removing the passkey or
// withdrawing the card behind it) cannot reach the browser that holds it, so
// the gateway records the ending and sets the mark the next time that browser
// is sent to sign in or posts a sign-out from an old app tab. Expiry leaves
// saved pages available for offline reading.

// deleteSessions runs under the write lock. Only the rows actually
// ending receive marks. A rotation also deletes the caller's old token.
func (s *Server) deleteSessions(ctx context.Context, ids []int64, rows []store.Session, now time.Time) error {
	xs := make([]store.EndedSession, 0, len(rows))
	l := s.live
	l.mu.RLock()
	for _, x := range rows {
		xs = append(xs, store.EndedSession{Hash: x.Hash, At: now, Until: x.Expires})
		// Each app address's own cookie for the session is marked too, so
		// that a browser sent to sign in from an address learns of it.
		for _, h := range l.addrsOf[x.ID] {
			xs = append(xs, store.EndedSession{Hash: []byte(h), At: now, Until: x.Expires})
		}
	}
	l.mu.RUnlock()
	err := s.store.DeleteSessions(ctx, ids, xs...)
	if errors.Is(err, store.ErrEndRecord) {
		// A failure to save the advisory marks must not prevent sign-out.
		// The transaction rolled back before attempting the deletion.
		slog.Error("record ended sessions", "err", logErr(err))
		err = s.store.DeleteSessions(ctx, ids)
	}
	if err != nil {
		return err
	}
	l.drop(ids, xs...)
	return nil
}

// endedAt reports when the session the request's cookie names was ended, if
// it was ended rather than left to expire and would not yet have expired.
func (s *Server) endedAt(r *http.Request, now time.Time) (time.Time, bool) {
	value, ok := s.sessions.SessionToken(r)
	if !ok {
		return time.Time{}, false
	}
	h := string(session.TokenHash(value))
	l := s.live
	l.mu.RLock()
	x, found := l.ended[h]
	l.mu.RUnlock()
	if !found || !now.Before(x.Until) {
		return time.Time{}, false
	}
	return x.At, true
}

// markIfEnded sets the sign-out mark, at the time the session ended, when
// the request carries the cookie of an ended session and no mark as recent.
// The browser may present its last copy on the way to sign in or when
// posting a sign-out from an old app tab.
func (s *Server) markIfEnded(w http.ResponseWriter, r *http.Request, now time.Time) {
	at, ok := s.endedAt(r, now)
	if !ok {
		return
	}
	// A site takes the latest mark it sees, so one as recent as the ending
	// already asks it to delete everything saved before then.
	if s.sessions.LatestSignedOut(r) >= at.Unix() {
		return
	}
	s.sessions.MarkSignedOut(w, at)
}
