// The page that sends a signed-in visitor on from the sign-in host.

package server

import (
	"net/http"
	"net/url"
	"strings"
)

const (
	msgOnwardTitle = "Opening your page"
	msgOnward      = "If your page does not open, you can continue to it from here."
	msgOnwardLink  = "Continue"
)

// onwardPages sends a visitor on from the sign-in host by a page of its own.
// No answer of the sign-in host is a redirect to another origin: such a
// redirect is answered with a short page that goes on at once (Refresh) and has
// a link to the same address. The page takes the same number of requests as the
// redirect, and needs neither a press nor JavaScript. A redirect to another page
// of the sign-in host stays one.
//
// The rule applies to every route. Two kinds of request are not a visit to the
// sign-in host:
//   - /verify, which only the proxy asks and whose answer it copies to the
//     app's address (the catalogue answers 404 for it on the sign-in host);
//   - a path under /_backbar at an app's address, which that app's host
//     answers.
//
// TestOnwardPagesCoverEveryRoute checks the registered routes, and the tests'
// client refuses such a redirect wherever a test meets one.
func (s *Server) onwardPages(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/verify" || s.atAppAddress(r) {
			next.ServeHTTP(w, r)
			return
		}
		o := &onwardWriter{ResponseWriter: w, s: s}
		next.ServeHTTP(o, r)
		if o.to != "" {
			w.Header().Del("Location")
			w.Header().Set("Refresh", "0;url="+o.to)
			s.render(w, http.StatusOK, "message", pageData{
				Title: msgOnwardTitle, Message: msgOnward, LinkText: msgOnwardLink, LinkHref: o.to,
			})
		}
	})
}

// atAppAddress reports whether the request is for a path under /_backbar at
// the address of an app in the roles manifest. A request whose host is not
// certain is not.
func (s *Server) atAppAddress(r *http.Request) bool {
	host, _, ok := requestHost(r)
	return ok && underBackbar(r.URL.Path) && s.isAppHost(host)
}

// onwardWriter holds back a redirect that leaves the sign-in host, and its
// body, and keeps its address in to.
type onwardWriter struct {
	http.ResponseWriter
	s  *Server
	to string
}

func (o *onwardWriter) Unwrap() http.ResponseWriter { return o.ResponseWriter }

func (o *onwardWriter) WriteHeader(status int) {
	to := o.Header().Get("Location")
	if status >= 300 && status < 400 && to != "" && o.s.leaves(to) {
		o.to = to
		return
	}
	o.ResponseWriter.WriteHeader(status)
}

func (o *onwardWriter) Write(b []byte) (int, error) {
	if o.to != "" {
		return len(b), nil
	}
	return o.ResponseWriter.Write(b)
}

// leaves reports whether the address to is at another origin than the
// sign-in host's, or cannot be read. A browser reads a backslash as a slash,
// drops white space before the address, and reads a host after two slashes or
// more, so every address that begins with // counts as leaving.
func (s *Server) leaves(to string) bool {
	u, err := url.Parse(to)
	if err != nil || strings.Contains(to, `\`) || strings.HasPrefix(strings.TrimSpace(to), "//") {
		return true
	}
	return (u.Host != "" || u.Scheme != "") && browserOrigin(u) != s.publicOrigin()
}
