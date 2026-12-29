//go:build e2e

// Package demo tests the demonstration build end to end, through the
// production Caddy: a visitor goes straight in as the member, reaches the
// club app with the member's roles, switches to the administrator with a code
// from the email sidebar and back, and signs out; and Your sessions is closed. Run it with
// scripts/e2e-demo.sh, not directly.
package demo

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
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
	csrfRE = regexp.MustCompile(`name="csrf" value="([^"]+)"`)
	codeRE = regexp.MustCompile(`class="cm-code">(\d+)<`)
)

// Fetch metadata as a browser sends it for a typed address and for a press
// on a link of an app's page.
var (
	typed = map[string]string{"Sec-Fetch-Site": "none", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}
	press = map[string]string{"Sec-Fetch-Site": "same-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}
)

// onward is where an answer sends the browser on to: a redirect's Location, or
// the address of the sign-in host's page that goes on by itself.
func onward(res *http.Response) string {
	if to, ok := strings.CutPrefix(res.Header.Get("Refresh"), "0;url="); ok {
		return to
	}
	if to, err := res.Location(); err == nil {
		return to.String()
	}
	return ""
}

// open follows an address to the page it ends at, and returns the page and
// how many hops led there.
func open(t *testing.T, b *http.Client, u string, hdr map[string]string) (*http.Response, string, int) {
	t.Helper()
	for hops := range 21 {
		req, err := http.NewRequest(http.MethodGet, u, nil)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		res, err := b.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		page := body(res)
		if u = onward(res); u == "" {
			return res, page, hops
		}
	}
	t.Fatal("too many hops")
	return nil, "", 0
}

// reaches asserts that opening u ends at the club app as address.
func reaches(t *testing.T, b *http.Client, u string, hdr map[string]string, address, roles string) string {
	t.Helper()
	res, page, _ := open(t, b, u, hdr)
	page = strings.ReplaceAll(page, "\r", "")
	if res.StatusCode != http.StatusOK || !strings.Contains(page, "Remote-Email: "+address) || !strings.Contains(page, "Remote-Roles: "+roles+"\n") {
		t.Fatalf("%s: %d %.600s", u, res.StatusCode, page)
	}
	return page
}

// A visitor who opens the app reaches it as the member without a press, on
// the page they asked for; the assertion carries no team or tenant // retired-term-ok
// claim. A press on the app's link and a code from the email sidebar switch
// to the administrator, a press switches back, and nothing else does. A sign-out ends on a page that says so.
func TestVisitorGoesStraightIn(t *testing.T) {
	b := browser(t)
	echo := reaches(t, b, club+"list?page=2", typed, "member@example.com", "user")
	if !strings.Contains(echo, "GET /list?page=2 ") {
		t.Errorf("the visitor asked for /list?page=2 and reached %.200s", echo)
	}
	if keys := claimKeys(t, echo); slices.ContainsFunc(keys, func(k string) bool {
		k = strings.ToLower(k)
		return strings.Contains(k, "team") || strings.Contains(k, "tenant") // retired-term-ok
	}) {
		t.Errorf("the assertion carries a team or tenant claim: %v", keys) // retired-term-ok
	}
	if _, _, hops := open(t, b, club, typed); hops != 0 {
		t.Errorf("a second page took %d redirects", hops)
	}

	link := auth + "/demo/switch?rd=" + url.QueryEscape(club) + "&as="
	// From another site the link only shows a page, whose button another
	// site cannot press.
	foreign := map[string]string{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}
	res, page, _ := open(t, b, link+"admin", foreign)
	csrf := csrfRE.FindStringSubmatch(page)
	if res.StatusCode != http.StatusOK || csrf == nil {
		t.Fatalf("the switch from another site: %d %.300s", res.StatusCode, page)
	}
	if res := post(t, b, auth+"/demo/switch", "https://evil.example", url.Values{"csrf": {csrf[1]}, "as": {"admin"}}); res.StatusCode != http.StatusForbidden {
		t.Errorf("a cross-site switch: %d", res.StatusCode)
	} else {
		res.Body.Close()
	}
	reaches(t, b, club, typed, "member@example.com", "user")
	res, page, _ = open(t, b, link+"admin", press)
	code := codeRE.FindStringSubmatch(page)
	if res.StatusCode != http.StatusOK || code == nil {
		t.Fatalf("the sign-in page: %d %.300s", res.StatusCode, page)
	}
	reaches(t, b, club, typed, "member@example.com", "user")
	res = post(t, b, auth+"/verify-code", auth, url.Values{"code": {code[1]}, "rd": {club}})
	res.Body.Close()
	in := onward(res)
	if in == "" {
		t.Fatalf("the code: %d", res.StatusCode)
	}
	reaches(t, b, in, press, "admin@example.com", "admin,user")
	reaches(t, b, link+"member", press, "member@example.com", "user")

	for _, host := range []string{auth, strings.TrimSuffix(club, "/")} {
		res := post(t, b, host+"/_backbar/sign-out", "https://evil.example", url.Values{})
		res.Body.Close()
		if res.StatusCode != http.StatusForbidden {
			t.Errorf("another site's sign-out at %s: %d", host, res.StatusCode)
		}
	}
	reaches(t, b, club, typed, "member@example.com", "user")
	res = post(t, b, auth+"/_backbar/sign-out", auth, url.Values{"rd": {club}})
	res.Body.Close()
	out, err := res.Location()
	if err != nil || out.Path != "/demo/signed-out" {
		t.Fatalf("a sign-out goes to %v %v", out, err)
	}
	if res, page, hops := open(t, b, out.String(), typed); res.StatusCode != http.StatusOK || hops != 0 || !strings.Contains(page, "You are signed out") {
		t.Errorf("after a sign-out: %d, %d redirects, %.300s", res.StatusCode, hops, page)
	}
	reaches(t, b, auth+"/login?rd="+url.QueryEscape(club), press, "member@example.com", "user")
}

// Eight tabs opened at once in a browser with no session each arrive at the
// page they asked for.
func TestEightTabsArrive(t *testing.T) {
	b := browser(t)
	errs := make(chan error, 8)
	for i := range 8 {
		go func() {
			u := fmt.Sprintf("%stab/%d", club, i)
			for range 21 {
				req, _ := http.NewRequest(http.MethodGet, u, nil)
				for k, v := range typed {
					req.Header.Set(k, v)
				}
				res, err := b.Do(req)
				if err != nil {
					errs <- err
					return
				}
				page := body(res)
				if next := onward(res); next != "" {
					u = next
					continue
				}
				if res.StatusCode != http.StatusOK || !strings.Contains(page, fmt.Sprintf("GET /tab/%d ", i)) || !strings.Contains(page, "Remote-Email: member@example.com") {
					errs <- fmt.Errorf("tab %d: %d %.300s", i, res.StatusCode, page)
					return
				}
				errs <- nil
				return
			}
			errs <- fmt.Errorf("tab %d: too many redirects", i)
		}()
	}
	for range 8 {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
}

// A browser that keeps no cookies is told so, on a page no site may frame,
// and the deploy check's bare request of the sign-in page is answered 200.
func TestWithoutCookies(t *testing.T) {
	b := browser(t)
	b.Jar = nil
	res, page, _ := open(t, b, club, typed)
	if res.StatusCode != http.StatusForbidden || !strings.Contains(page, "The demonstration needs cookies") {
		t.Errorf("without cookies: %d %.300s", res.StatusCode, page)
	}
	if xfo, csp := res.Header.Get("X-Frame-Options"), res.Header.Get("Content-Security-Policy"); xfo != "DENY" || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Errorf("the page may be framed: %q %q", xfo, csp)
	}
	if res, _, hops := open(t, b, auth+"/login", nil); res.StatusCode != http.StatusOK || hops != 0 {
		t.Errorf("the deploy check: %d after %d redirects", res.StatusCode, hops)
	}
}

// Your sessions, the retired routes and every route that takes a typed
// address answer as unknown paths.
func TestClosedRoutes(t *testing.T) {
	b := browser(t)
	reaches(t, b, club, typed, "member@example.com", "user")
	for _, p := range []string{"/sessions", "/demo/start", "/demo/send", "/verify-code", "/resend-code", "/request", "/admin/", "/passkeys"} {
		if res, _, _ := open(t, b, auth+p, typed); res.StatusCode != http.StatusNotFound {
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
