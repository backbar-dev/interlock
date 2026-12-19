// Signing out from the current host (A10.3 step 5).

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

// requireSignOutPost checks both forms before either host reads a session.
// A browser that omits Origin must establish the source via Fetch Metadata.
func (s *Server) requireSignOutPost(w http.ResponseWriter, r *http.Request, origin string) bool {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	if !fromOrigin(r, origin) {
		r.Pattern = "POST " + signOutPath
		if origin == s.publicOrigin() {
			s.refuseCrossOrigin(w, r)
		} else {
			s.logCrossOrigin(refusedOrigin, r)
			http.Error(w, "forbidden", http.StatusForbidden)
		}
		return false
	}
	return true
}

// handleAddressSignOut ends only the session behind this app cookie,
// invalidating it on every host. An app cannot choose other devices
// or supply a return address.
func (s *Server) handleAddressSignOut(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	x, _ := s.resolveSession(r, now)
	if x == nil || x.Kind == session.KindSmoke {
		// An old tab may have lost its app cookie while the browser
		// still has a session elsewhere. Only the sign-in host can tell.
		s.markIfEnded(w, r, now)
		s.sessions.ClearSession(w)
		s.addressResult(w, http.StatusOK, pageData{
			Title: msgSignOutFailedTitle, LinkText: "Sign out", LinkHref: s.logoutURL(""),
		})
		return
	}
	if err := s.endOwnSession(r, identityOf(x)); err != nil {
		slog.Error("sign out", "email", logValue(x.Email), "err", logErr(err))
		// Keep the retry's Origin for the same-host form. The proxy
		// refuses Origin: null. Nothing is sent to another site.
		w.Header().Set("Referrer-Policy", "same-origin")
		s.addressResult(w, http.StatusServiceUnavailable, pageData{
			Title: msgSignOutFailedTitle, Message: msgSignOutFailed, SignOutAgain: true,
		})
		return
	}
	s.sessions.MarkSignedOut(w, now)
	s.sessions.ClearSession(w)
	s.addressResult(w, http.StatusOK, pageData{
		Title: adminNotices["session-ended"], LinkHref: s.loginURL(""),
	})
}

// On app pages form-action 'self' can block a redirect to the sign-in host
// and leave the old page in view. Show the result here with an explicit
// link. Omit the sign-in host's scripts, logo and icon on this origin.
func (s *Server) addressResult(w http.ResponseWriter, status int, data pageData) {
	w.Header().Set("Content-Security-Policy", "default-src 'none'; form-action 'self'; base-uri 'none'; "+noFraming)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := s.pages["message"].ExecuteTemplate(w, "address-result", data); err != nil {
		slog.Error("sign-out result", "err", logErr(err))
	}
}
