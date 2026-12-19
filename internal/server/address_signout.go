// Signing out from the current host (A10.3 step 5).

package server

import (
	"log/slog"
	"net/http"

	"github.com/backbar-dev/interlock/internal/session"
)

// signOutToken reuses the sign-in host's session-bound form token. Browsers
// with no Fetch Metadata can send Origin: null under no-referrer. The app
// host has no such form token and still requires positive origin evidence.
func (s *Server) signOutToken(w http.ResponseWriter, r *http.Request) string {
	token, err := s.sessions.EnsureCSRF(w, r, csrfTTL, s.now())
	if err != nil {
		slog.Error("sign-out form token", "err", logErr(err))
		return ""
	}
	return token
}

func (s *Server) requireSignOutPost(w http.ResponseWriter, r *http.Request, origin string) bool {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	evidence := postOrigin(r, origin)
	if evidence == sameOriginPost {
		return true
	}
	r.Pattern = "POST " + signOutPath
	if origin == s.publicOrigin() {
		// A pre-login token has an empty subject. Only a live session
		// can vouch for a form when the browser omits both signals.
		now := s.now()
		if evidence == unconfirmedPost && s.sessions.VerifyCSRF(r, r.PostFormValue("csrf"), now) &&
			s.sessions.Subject(r, now) != "" {
			return true
		}
		s.refuseCrossOrigin(w, r)
	} else {
		s.logCrossOrigin(refusedOrigin, r)
		http.Error(w, "forbidden", http.StatusForbidden)
	}
	return false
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
			Title: msgSignOutFailedTitle, LinkText: "Sign out", LinkHref: s.sessionOptionsURL(""),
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
