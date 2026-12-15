// Signing out from an app address (A10.3 step 5).

package server

import (
	"log/slog"
	"net/http"
	"strings"

	"github.com/backbar-dev/interlock/internal/session"
)

// fromOrigin reports whether a POST came from a page of origin itself. The
// browser's Origin must name it exactly; a request with no Origin, or with
// "null", passes only when Sec-Fetch-Site says same-origin. Any other site,
// a sibling address on the same domain included, is refused.
func fromOrigin(r *http.Request, origin string) bool {
	switch o := r.Header.Get("Origin"); o {
	case "", "null":
		return r.Header.Get("Sec-Fetch-Site") == "same-origin"
	default:
		if !strings.EqualFold(strings.TrimRight(o, "/"), origin) {
			return false
		}
	}
	switch r.Header.Get("Sec-Fetch-Site") {
	case "", "same-origin":
		return true
	}
	return false
}

// handleAddressSignOut ends the server-side session behind the address's
// cookie, so that every address's cookie and the sign-in host's stop
// working, then clears this address's cookie, sets the sign-out mark, and
// sends the browser to the sign-in page. A POST from another origin is
// refused with 403 and ends nothing. A browser with no session at the
// address is sent on all the same.
func (s *Server) handleAddressSignOut(w http.ResponseWriter, r *http.Request, origin string) {
	if !fromOrigin(r, origin) {
		s.logRefusal(refusedOrigin, r, "a post from another origin", "origin", r.Header.Get("Origin"), "route", "POST "+signOutPath, "sec_fetch_site", r.Header.Get("Sec-Fetch-Site"))
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	now := s.now()
	x, _ := s.resolveSession(r, now)
	if x != nil && x.Kind != session.KindSmoke {
		if err := s.endOwnSession(r, identityOf(x)); err != nil {
			slog.Error("sign out", "email", logValue(x.Email), "err", logErr(err))
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}
		s.sessions.MarkSignedOut(w, now)
	}
	s.sessions.ClearSession(w)
	http.Redirect(w, r, s.cfg.PublicURL+"/login", http.StatusSeeOther)
}
