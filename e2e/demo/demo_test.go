//go:build e2e

// Package demo tests the demonstration build end to end, through the
// production Caddy: a visitor signs in as each shared account, reaches the
// club app as that account with its roles, and switches account; no page
// may be framed, and Your sessions is closed. Run it with
// scripts/e2e-demo.sh, not directly.
package demo

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	auth = "https://auth.demo.test"
	club = "https://club.demo.test/"
)

// browser is an HTTPS client that reaches every *.demo.test host through
// the stack's Caddy, trusting its local CA, and keeps cookies.
func browser(t *testing.T) *http.Client {
	t.Helper()
	pem, err := os.ReadFile(os.Getenv("E2E_CA"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	addr := "127.0.0.1:" + os.Getenv("E2E_PORT")
	jar, _ := cookiejar.New(nil)
	return &http.Client{
		Jar:     jar,
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func post(t *testing.T, c *http.Client, u, origin string, form url.Values) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, u, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	// What a browser sends: same-origin from the sign-in host's own page,
	// same-site from an app's.
	if origin == "https://auth.demo.test" {
		req.Header.Set("Sec-Fetch-Site", "same-origin")
	} else {
		req.Header.Set("Sec-Fetch-Site", "same-site")
	}
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func body(res *http.Response) string {
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	return string(b)
}

var (
	codeRE = regexp.MustCompile(`data-code="([0-9]+)"`)
	csrfRE = regexp.MustCompile(`name="csrf" value="([^"]+)"`)
)

func get(t *testing.T, b *http.Client, u string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, u, nil)
	res, err := b.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// signIn chooses the account as on the sign-in page, sends its code, reads
// the code from the inbox panel and enters it: the visitor's three clicks.
func signIn(t *testing.T, b *http.Client, as string) {
	t.Helper()
	res := get(t, b, auth+"/login?rd="+url.QueryEscape(club))
	page := body(res)
	if res.StatusCode != http.StatusOK || strings.Contains(page, `name="email"`) {
		t.Fatalf("the sign-in page: %d %.300s", res.StatusCode, page)
	}
	if xfo, csp := res.Header.Get("X-Frame-Options"), res.Header.Get("Content-Security-Policy"); xfo != "DENY" || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Errorf("the sign-in page may be framed: %q %q", xfo, csp)
	}
	csrf := csrfRE.FindStringSubmatch(page)
	if csrf == nil {
		t.Fatal("the sign-in page carries no form token")
	}
	res = post(t, b, auth+"/demo/send", auth, url.Values{"csrf": {csrf[1]}, "as": {as}, "rd": {club}})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/demo/code" {
		t.Fatalf("/demo/send: %d to %q", res.StatusCode, res.Header.Get("Location"))
	}
	res.Body.Close()
	enterCode(t, b)
}

// enterCode reads the code page's inbox panel and enters its code.
func enterCode(t *testing.T, b *http.Client) {
	t.Helper()
	res := get(t, b, auth+"/demo/code")
	page := body(res)
	m := codeRE.FindStringSubmatch(page)
	if res.StatusCode != http.StatusOK || res.Header.Get("Cache-Control") != "no-store" || m == nil {
		t.Fatalf("the code page: %d %.600s", res.StatusCode, page)
	}
	res = post(t, b, auth+"/verify-code", auth, url.Values{"code": {m[1]}, "rd": {club}})
	if loc := res.Header.Get("Location"); res.StatusCode/100 != 3 || !strings.HasPrefix(loc, club) {
		t.Fatalf("/verify-code: %d to %q", res.StatusCode, loc)
	}
	res.Body.Close()
}

// appSees is what the club app receives, or "" when the visitor does not
// reach it. Each app address holds its own host-only session cookie (A10.3),
// so the visitor, like a browser, follows the guard's hand-off: the
// address's /_backbar/start, the sign-in host's /_backbar/hand-off, the
// address's /_backbar/session and back to the page. Any other redirect, such
// as one to the sign-in page, means the visitor does not reach the app.
func appSees(t *testing.T, b *http.Client) string {
	t.Helper()
	res := get(t, b, club)
	for range 5 {
		if res.StatusCode != http.StatusFound {
			break
		}
		u, err := url.Parse(res.Header.Get("Location"))
		if err != nil {
			break
		}
		from := res.Request.URL
		if !strings.HasPrefix(u.Path, "/_backbar/") && (from.Path != "/_backbar/session" || u.String() != club) {
			break
		}
		res.Body.Close()
		res = get(t, b, u.String())
	}
	echo := body(res)
	if res.StatusCode != http.StatusOK {
		return ""
	}
	return echo
}

// A visitor signs in as each shared account and reaches the club app as
// that account with its roles; the note carries no team or tenant claim. // retired-term-ok
// The switch link changes nothing until its confirmation is sent, and the
// confirmation signs the visitor in as the other account.
func TestVisitorSignsInAsEachAccount(t *testing.T) {
	for _, tc := range []struct{ as, address, roles string }{
		{"admin", "admin@example.com", "admin,user"},
		{"member", "member@example.com", "user"},
	} {
		t.Run(tc.as, func(t *testing.T) {
			b := browser(t)
			signIn(t, b, tc.as)
			echo := appSees(t, b)
			if !strings.Contains(echo, "Remote-Email: "+tc.address) || !strings.Contains(echo, "Remote-Roles: "+tc.roles) {
				t.Fatalf("the club app: %.600s", echo)
			}
			if keys := claimKeys(t, echo); slices.ContainsFunc(keys, func(k string) bool {
				k = strings.ToLower(k)
				return strings.Contains(k, "team") || strings.Contains(k, "tenant") // retired-term-ok
			}) {
				t.Errorf("the assertion carries a team or tenant claim: %v", keys) // retired-term-ok
			}
		})
	}

	b := browser(t)
	signIn(t, b, "admin")
	// The switch link only shows the confirmation.
	res := get(t, b, auth+"/demo/switch?as=member&rd="+url.QueryEscape(club))
	page := body(res)
	csrf := csrfRE.FindStringSubmatch(page)
	if res.StatusCode != http.StatusOK || csrf == nil || !strings.Contains(appSees(t, b), "Remote-Email: admin@example.com") {
		t.Fatalf("the switch link: %d %.300s", res.StatusCode, page)
	}
	// A cross-site post of the confirmation ends nothing.
	if res := post(t, b, auth+"/demo/switch", "https://evil.example", url.Values{"csrf": {csrf[1]}, "as": {"member"}}); res.StatusCode != http.StatusForbidden {
		t.Errorf("a cross-site switch: %d", res.StatusCode)
	} else {
		res.Body.Close()
	}
	if !strings.Contains(appSees(t, b), "Remote-Email: admin@example.com") {
		t.Fatal("a refused switch signed the administrator out")
	}
	res = post(t, b, auth+"/demo/switch", auth, url.Values{"csrf": {csrf[1]}, "as": {"member"}, "rd": {club}})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/demo/code" {
		t.Fatalf("the switch: %d to %q", res.StatusCode, res.Header.Get("Location"))
	}
	res.Body.Close()
	if appSees(t, b) != "" {
		t.Error("the administrator is still signed in after the switch")
	}
	enterCode(t, b)
	if echo := appSees(t, b); !strings.Contains(echo, "Remote-Email: member@example.com") {
		t.Fatalf("after the switch the app sees %.400s", echo)
	}
}

// Your sessions, the retired Front desk routes and every route that takes a
// typed address answer as unknown paths.
func TestClosedRoutes(t *testing.T) {
	b := browser(t)
	signIn(t, b, "member")
	for _, p := range []string{"/sessions", "/demo/start", "/demo/frame.js", "/request", "/admin/", "/passkeys"} {
		res := get(t, b, auth+p)
		res.Body.Close()
		if res.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %d", p, res.StatusCode)
		}
	}
}

func claimKeys(t *testing.T, echo string) []string {
	t.Helper()
	for _, line := range strings.Split(echo, "\n") {
		v, ok := strings.CutPrefix(strings.TrimSpace(line), "Remote-Assertion: ")
		if !ok {
			continue
		}
		parts := strings.Split(v, ".")
		if len(parts) != 3 {
			continue
		}
		raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
		var c map[string]any
		json.Unmarshal(raw, &c)
		keys := make([]string, 0, len(c))
		for k := range c {
			keys = append(keys, k)
		}
		return keys
	}
	t.Fatal("the app received no Remote-Assertion")
	return nil
}
