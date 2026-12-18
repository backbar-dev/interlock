//go:build e2e

package e2e

import (
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// hostCookieKey is the session cookie's name under TLS (A10.3).
const hostCookieKey = "__Host-" + cookieKey

// sessionLines returns the reply's Set-Cookie lines for the session cookie,
// under either name. A guard that joined two Set-Cookie headers into one line
// would hide the second inside the first, so a line that names the cookie
// twice is returned twice.
func sessionLines(r reply) []string {
	var out []string
	for _, l := range append(r.setCookies(hostCookieKey), r.setCookies(cookieKey)...) {
		for range strings.Count(l, cookieKey+"=") {
			out = append(out, l)
		}
	}
	return out
}

// The session cookie under TLS, through the guards under test. It runs only
// in the TLS-cookie step of scripts/e2e.sh, on the main pass's stack with the
// gateway started again with Secure cookies, so the roles and sessions the
// main pass gave still hold. cara@example.org holds the staff app's User role
// through her domain and the e2e app's Manager role in person. The main pass
// signed cara and dev in by emailed code and left their sign-in host tokens
// in the file E2E_TLS_SESSIONS names (tlsSessions).
//
// Each address is given its own host-only __Host-backbar-session by the
// hand-off, with no Domain; the guards copy its renewal; and the earlier
// shared names admit nobody.
func TestSessionCookieNamesUnderTLS(t *testing.T) {
	if os.Getenv("E2E_TLS_COOKIES") == "" {
		t.Skip("runs in the TLS-cookie step of scripts/e2e.sh only")
	}
	authURL, _ := url.Parse(authHost + "/")
	app := "https://app." + domain + "/"
	tokens := tlsSessions(t)
	cara, dev := tokens["cara@example.org"], tokens["dev@example.net"]
	// signedIn is a browser holding tok at the sign-in host under the name
	// given.
	signedIn := func(name, tok string) *browser {
		b := newBrowser(t)
		b.jar.SetCookies(authURL, []*http.Cookie{{Name: name, Value: tok, Path: "/"}})
		return b
	}

	b := signedIn(hostCookieKey, cara)
	t.Run("the hand-off gives the address its own host-only cookie", func(t *testing.T) {
		b.stepHandoff = true
		r := b.get(app, nil)
		if r.status != http.StatusFound || !strings.HasPrefix(r.location(), app+"_backbar/start?") {
			t.Fatalf("the guard: %d to %q, want the address's hand-off", r.status, r.location())
		}
		r = b.get(r.location(), nil)
		if got := r.setCookies("__Host-backbar-state"); len(got) != 1 || strings.Contains(got[0], "Domain=") {
			t.Errorf("the state cookie: %q", got)
		}
		r = b.get(r.location(), nil) // the sign-in host's hand-off
		r = b.get(r.location(), nil) // the address's /_backbar/session
		lines := sessionLines(r)
		if r.status != http.StatusFound || r.location() != app || len(lines) != 1 || !strings.HasPrefix(lines[0], hostCookieKey+"=") {
			t.Fatalf("the hand-off's last hop: %d to %q, cookies %q", r.status, r.location(), lines)
		}
		for _, attr := range []string{"; Path=/", "; HttpOnly", "; Secure", "; SameSite=Lax"} {
			if !strings.Contains(lines[0], attr) {
				t.Errorf("the address cookie lacks %s: %s", attr, lines[0])
			}
		}
		if strings.Contains(lines[0], "Domain=") {
			t.Errorf("the address cookie carries a Domain: %s", lines[0])
		}
		b.stepHandoff = false
		if tok := b.cookie("app."+domain, hostCookieKey); tok == "" || tok == cara {
			t.Errorf("the address holds %q, want a token of its own", tok)
		}
		if h := appSees(t, b.get(app, nil)); h.Get("Remote-User") != "cara@example.org" {
			t.Errorf("reached the app as %q", h.Get("Remote-User"))
		}
	})

	t.Run("the guards copy a renewal of the address cookie", func(t *testing.T) {
		time.Sleep(21 * time.Second) // past half of the stack's 40s SESSION_TTL
		r := b.get(app, nil)
		appSees(t, r)
		if lines := sessionLines(r); len(lines) != 1 || !strings.HasPrefix(lines[0], hostCookieKey+"=") || strings.Contains(lines[0], "Max-Age=0") {
			t.Errorf("the renewal reached the browser as %q", lines)
		}
		if len(r.setCookies("app_own")) != 1 {
			t.Errorf("the app's own Set-Cookie was lost on the renewal: %v", r.header.Values("Set-Cookie"))
		}
		for _, host := range []string{"static", "person"} {
			s := signedIn(hostCookieKey, cara)
			if r := s.get("https://"+host+"."+domain+"/", nil); r.status != http.StatusOK || r.header.Get("X-Reader") != "person" {
				t.Errorf("%s: %d, X-Reader %q", host, r.status, r.header.Get("X-Reader"))
			}
		}
	})

	t.Run("the earlier shared names and the sign-in host's own cookie admit nobody at an address", func(t *testing.T) {
		for _, cookie := range []string{
			"__Secure-vps_auth_session=" + dev,
			"vps_auth_session=" + dev,
			hostCookieKey + "=" + dev,
			"__host-backbar-session=" + dev,
		} {
			r := newBrowser(t).get(app, map[string]string{"Cookie": cookie})
			if r.status == http.StatusOK {
				t.Errorf("%s admitted at the address", cookie)
			}
		}
	})

	t.Run("signing out ends the session at every address", func(t *testing.T) {
		confirm := b.get(authHost+"/logout", nil)
		r := b.submit("/logout", hidden(confirm.body))
		if r.status != http.StatusFound {
			t.Fatalf("sign out: %d", r.status)
		}
		if got := r.setCookies(hostCookieKey); len(got) != 1 || !strings.Contains(got[0], "Max-Age=0") || strings.Contains(got[0], "Domain=") {
			t.Errorf("the sign-in host's cookie cleared as %q", got)
		}
		// The address still holds its cookie, which names an ended session.
		b.stepHandoff = true
		if r := b.get(app, nil); r.status != http.StatusFound {
			t.Errorf("after sign-out the address: %d", r.status)
		}
	})
}

// tlsSessions reads the session tokens the main pass left in the file
// E2E_TLS_SESSIONS names, one address=token a line.
func tlsSessions(t *testing.T) map[string]string {
	t.Helper()
	path := os.Getenv("E2E_TLS_SESSIONS")
	if path == "" {
		t.Fatal("E2E_TLS_SESSIONS is not set; scripts/e2e.sh sets it")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the main pass left no sessions: %v", err)
	}
	out := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if who, tok, ok := strings.Cut(line, "="); ok {
			out[who] = tok
		}
	}
	for _, who := range []string{"cara@example.org", "dev@example.net"} {
		if out[who] == "" {
			t.Fatalf("no session for %s in %s", who, path)
		}
	}
	return out
}
