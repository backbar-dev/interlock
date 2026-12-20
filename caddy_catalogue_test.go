package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// block returns the lines of the block opened on lines[i], up to its closing
// brace, counting braces.
func block(lines []string, i int) []string {
	depth := 0
	for j := i; j < len(lines); j++ {
		depth += strings.Count(lines[j], "{") - strings.Count(lines[j], "}")
		if depth == 0 {
			return lines[i : j+1]
		}
	}
	return lines[i:]
}

func has(lines []string, want string) bool {
	for _, l := range lines {
		if strings.TrimSpace(l) == want {
			return true
		}
	}
	return false
}

// Every guard in the shipped catalogues passes the gateway's assertion to the
// app wherever it passes Remote-User, and deletes a client's copy wherever it
// deletes a client's identity: in strip_client_identity, in each guard's own
// strips, and in strip_public. A client's copy of the ML-DSA-87 assertion
// (contract version 2) is deleted in the same places, whether or not the
// gateway signs one. The e2e test proves the chain; this catches a guard
// added later that misses a line.
func TestCaddyCataloguesCarryTheAssertion(t *testing.T) {
	const copyLine = "request_header Remote-Assertion {http.reverse_proxy.header.Remote-Assertion}"
	// Caddy's response-header placeholder matches Go's canonical form of the
	// name alone, so the ML-DSA-87 copy must spell it that way.
	const copyLineMLDSA = "request_header Remote-Assertion-ML-DSA-87 {http.reverse_proxy.header.Remote-Assertion-Ml-Dsa-87}"
	stripped := []string{"Remote-Assertion", "Remote-Assertion-ML-DSA-87"}
	for _, path := range []string{"deploy/auth.caddy", "deploy/standalone/Caddyfile"} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(string(raw), "\n")
		copies, strips := 0, 0
		var sawClient, sawPublic bool
		// strip_client_identity also deletes X-Auth-App, as a second layer;
		// its own check is below, so its lines are not taken for a guard's.
		inClient := map[int]bool{}
		for i, l := range lines {
			if strings.TrimSpace(l) == "(strip_client_identity) {" {
				for j := range block(lines, i) {
					inClient[i+j] = true
				}
			}
		}
		for i, l := range lines {
			s := strings.TrimSpace(l)
			switch {
			case strings.HasPrefix(s, "handle_response "):
				b := block(lines, i)
				if has(b, "request_header Remote-User {http.reverse_proxy.header.Remote-User}") {
					copies++
					if !has(b, copyLine) {
						t.Errorf("%s:%d: a handle_response copies Remote-User but not Remote-Assertion", path, i+1)
					}
					if !has(b, copyLineMLDSA) {
						t.Errorf("%s:%d: a handle_response copies Remote-User but not Remote-Assertion-ML-DSA-87 under its canonical name", path, i+1)
					}
				}
			case s == "request_header -X-Auth-App" && !inClient[i]:
				// A guard's own strips, which only the guard snippets write.
				strips++
				for _, h := range stripped {
					if !has(lines[max(0, i-5):min(len(lines), i+5)], "request_header -"+h) {
						t.Errorf("%s:%d: a guard's own strips keep a client's %s", path, i+1, h)
					}
				}
			case s == "(strip_client_identity) {":
				sawClient = true
				for _, h := range stripped {
					if !has(block(lines, i), "request_header -"+h) {
						t.Errorf("%s: strip_client_identity keeps a client's %s", path, h)
					}
				}
			case s == "(strip_public) {":
				sawPublic = true
				for _, h := range stripped {
					if !has(block(lines, i), "header_up -"+h) {
						t.Errorf("%s: strip_public keeps a client's %s", path, h)
					}
				}
			}
		}
		if copies == 0 || strips == 0 || !sawClient || !sawPublic {
			t.Errorf("%s: found %d copies, %d guard strips, strip_client_identity %v, strip_public %v; the test no longer reads the file", path, copies, strips, sawClient, sawPublic)
		}
	}
}

// Every guard in the shipped catalogues copies a renewed session cookie to
// the browser under both of its names, __Host-backbar-session under TLS and
// backbar-session without it, and names no other cookie in a matcher. A
// catalogue that knew only the plain name would drop every renewal under
// TLS, so sessions would end at their first expiry. Every strip still
// removes the earlier shared cookie, under either of its names. The e2e test
// proves the chain; this catches a matcher or strip added later that names
// one.
func TestCaddyCataloguesKnowBothSessionNames(t *testing.T) {
	const (
		plainMatch  = "header Set-Cookie backbar-session=*"
		secureMatch = "header Set-Cookie __Host-backbar-session=*"
		strip       = `header_up Cookie "(^|;)\s*((__Secure-)?vps_auth_session|(__Host-)?backbar-(session|state))\s*=[^;]*" ""`
	)
	for _, path := range []string{"deploy/auth.caddy", "deploy/standalone/Caddyfile"} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(string(raw), "\n")
		matchers, strips := 0, 0
		for i, l := range lines {
			s := strings.TrimSpace(l)
			switch {
			case strings.HasPrefix(s, "header Set-Cookie "):
				matchers++
				if s != plainMatch && s != secureMatch {
					t.Errorf("%s:%d: a Set-Cookie matcher for neither session name: %s", path, i+1, s)
				}
				other := secureMatch
				if s == secureMatch {
					other = plainMatch
				}
				if !has(lines[max(0, i-1):min(len(lines), i+2)], other) {
					t.Errorf("%s:%d: %q without %q beside it", path, i+1, s, other)
				}
			case strings.HasPrefix(s, "header_up Cookie "):
				strips++
				if s != strip {
					t.Errorf("%s:%d: a session cookie strip that is not %s: %s", path, i+1, strip, s)
				}
			case strings.Contains(s, "vps_auth_session") && !strings.HasPrefix(s, "#"):
				t.Errorf("%s:%d: the session cookie named outside a matcher or strip: %s", path, i+1, s)
			}
		}
		if matchers == 0 || strips < 2 {
			t.Errorf("%s: found %d matchers and %d strips; the test no longer reads the file", path, matchers, strips)
		}
	}
}

// F2 of the break test of 15 December 2026: the catalogues' cookie strip,
// run as Caddy runs it (Go's regexp, every match replaced), leaves no cookie
// that Go's parser, and so the gateway, would read under either session
// name, whatever white space stands around the name, and keeps the app's own
// cookies.
func TestCookieStripLeavesNoSessionForGo(t *testing.T) {
	raw, err := os.ReadFile("deploy/auth.caddy")
	if err != nil {
		t.Fatal(err)
	}
	var expr string
	for _, l := range strings.Split(string(raw), "\n") {
		if s := strings.TrimSpace(l); strings.HasPrefix(s, "header_up Cookie ") {
			fields := strings.SplitN(s, `"`, 3)
			expr = fields[1]
			break
		}
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		t.Fatalf("the strip %q: %v", expr, err)
	}
	for _, h := range []string{
		"vps_auth_session=T",
		"__Secure-vps_auth_session=T",
		"vps_auth_session =T",
		"vps_auth_session\t=T",
		"__Secure-vps_auth_session  =T",
		" vps_auth_session=T",
		"app=1; vps_auth_session =T; other=2",
		"app=1;vps_auth_session=T",
		"app=1;\t__Secure-vps_auth_session \t= T ;other=2",
		"vps_auth_session=T; __Secure-vps_auth_session =U",
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Cookie", re.ReplaceAllString(h, ""))
		names := []string{}
		for _, c := range r.Cookies() {
			names = append(names, c.Name)
			if strings.HasSuffix(c.Name, "vps_auth_session") || strings.Contains(c.Value, "T") {
				t.Errorf("%q: after the strip, %q still reads as %s=%s", h, r.Header.Get("Cookie"), c.Name, c.Value)
			}
		}
		if strings.Contains(h, "app=1") && !slices.Contains(names, "app") {
			t.Errorf("%q: the strip removed the app's own cookie", h)
		}
	}
}

// Finding 4 of the source review of 15 December 2026, and E1 and E5 of the
// seventh proxy breaking round. In both shipped catalogues:
//   - strip_client_identity and strip_public delete other products' trusted
//     identity headers and the rewriting, client-address and
//     client-certificate names frameworks read;
//   - strip_client_identity refuses any upgrade but websocket, judged on the
//     joined value of every Upgrade line, cuts Connection to Upgrade on a
//     websocket upgrade and deletes it otherwise;
//   - every guard imports strip_client_identity before its gate, so a
//     client's Connection header is dealt with before the gateway's Remote-*
//     headers are set.
func TestGuardsStripOtherProductsHeadersAndConnection(t *testing.T) {
	names := []string{
		"X-WEBAUTH-*", "X-Forwarded-User", "X-Forwarded-Email", "X-Forwarded-Groups", "X-Forwarded-Preferred-Username",
		"X-Auth-*", "X-Remote-*", "X-Authenticated-*", "X-Authentik-*", "Cf-Access-*", "X-Amzn-Oidc-*",
		"X-Ms-Client-Principal*", "X-Goog-Authenticated-*", "X-Pomerium-*", "X-Vouch-*", "X-Token-*",
		"X-Script-Name", "X-Forwarded-Prefix", "X-Original-*", "X-HTTP-Method-Override", "Forwarded", "X-Real-IP",
		"Client-IP", "CF-Connecting-IP", "True-Client-IP", "X-Forwarded-Client-Cert", "X-Ssl-*", "Ssl-Client-*", "X-Client-Cert*",
	}
	const (
		joined     = `"{http.request.header.Upgrade}.matches('^[Ww][Ee][Bb][Ss][Oo][Cc][Kk][Ee][Tt]$')"`
		upgradeOK  = "@backbar_upgrade_ok expression " + joined
		notUpgrade = "@backbar_no_upgrade not expression " + joined
	)
	for _, path := range []string{"deploy/auth.caddy", "deploy/standalone/Caddyfile"} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(string(raw), "\n")
		snippet := func(name string) []string {
			for i, l := range lines {
				if l == "("+name+") {" {
					return block(lines, i)
				}
			}
			return nil
		}
		client, public, route := snippet("strip_client_identity"), snippet("strip_public"), snippet("public_route")
		if client == nil || public == nil || route == nil {
			t.Fatalf("%s: the helpers are missing", path)
		}
		for _, b := range [][]string{client, route} {
			if !has(b, "request_header -X-Forwarded-*") {
				t.Errorf("%s: a snippet before the upstream keeps a client's X-Forwarded-* headers", path)
			}
		}
		for _, n := range names {
			if strings.HasPrefix(n, "X-Forwarded-") {
				// Covered by request_header -X-Forwarded-*, checked above.
			} else if !has(client, "request_header -"+n) {
				t.Errorf("%s: strip_client_identity keeps a client's %s", path, n)
			}
			if !has(public, "header_up -"+n) {
				t.Errorf("%s: strip_public keeps a client's %s", path, n)
			}
		}
		for _, want := range []string{upgradeOK, notUpgrade, "not expression " + joined, "header Upgrade *",
			"respond @backbar_upgrade_other 403", "request_header @backbar_upgrade_ok Connection Upgrade", "request_header @backbar_no_upgrade -Connection"} {
			if !has(client, want) {
				t.Errorf("%s: strip_client_identity lacks %q", path, want)
			}
			if !has(route, want) {
				t.Errorf("%s: public_route lacks %q", path, want)
			}
		}
		for _, guard := range []string{"role", "role_gate", "role_gate_person", "role_redir"} {
			b := snippet(guard)
			if b == nil {
				if path == "deploy/auth.caddy" {
					t.Errorf("%s: no (%s)", path, guard)
				}
				continue
			}
			strip, gate := -1, -1
			for i, l := range b {
				s := strings.TrimSpace(l)
				if s == "import strip_client_identity" && strip < 0 {
					strip = i
				}
				if strings.HasPrefix(s, "import auth_gate_") && gate < 0 {
					gate = i
				}
			}
			if strip < 0 || gate < 0 || strip > gate {
				t.Errorf("%s: (%s) does not import strip_client_identity before its gate", path, guard)
			}
		}
	}
}

// Condition 29-1 of the review of 16 December 2026: every public
// reverse_proxy in the shipped files and the documented recipes, the one
// that imports strip_public, sits in a block that imports public_route
// before it, so that a public route refuses other upgrades and drops a
// client's Connection and X-Forwarded-* headers as a guard does. Commented
// recipes are read with their comment marks removed. The catalogue itself
// holds no commented recipe, since its comments hold no braces; the README
// carries that example.
func TestEveryPublicReverseProxyImportsPublicRoute(t *testing.T) {
	for _, path := range []string{"deploy/standalone/Caddyfile", "e2e/Caddyfile", "README.md"} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var lines []string
		for _, l := range strings.Split(string(raw), "\n") {
			l = strings.TrimSpace(l)
			if strings.HasPrefix(l, "#") && !strings.HasPrefix(l, "# ") || strings.HasPrefix(l, "#  ") {
				l = strings.TrimSpace(strings.TrimPrefix(l, "#"))
			}
			if i := strings.Index(l, " #"); i >= 0 {
				l = strings.TrimSpace(l[:i])
			}
			lines = append(lines, l)
		}
		found := 0
		for i, l := range lines {
			if l != "import strip_public" {
				continue
			}
			// The reverse_proxy that holds this import.
			rp := -1
			for j := i - 1; j >= 0; j-- {
				if strings.HasPrefix(lines[j], "reverse_proxy ") && strings.HasSuffix(lines[j], "{") {
					rp = j
					break
				}
			}
			if rp < 0 {
				t.Errorf("%s:%d: import strip_public outside a reverse_proxy", path, i+1)
				continue
			}
			found++
			// Walk back through the reverse_proxy's own block to its opener.
			depth, ok := 0, false
			for j := rp - 1; j >= 0; j-- {
				l := lines[j]
				if l == "}" {
					depth++
					continue
				}
				if strings.HasSuffix(l, "{") {
					if depth == 0 {
						break
					}
					depth--
					continue
				}
				if depth == 0 && l == "import public_route" {
					ok = true
					break
				}
			}
			if !ok {
				t.Errorf("%s:%d: a public reverse_proxy without import public_route before it in the same block", path, rp+1)
			}
		}
		if found == 0 {
			t.Errorf("%s: no public reverse_proxy found; the test reads nothing", path)
		}
	}
}

// No comment in the shipped catalogue holds a brace. A server's route
// renderer counts braces and reads a commented handle as a site, so a brace in
// a comment stops the route bundle from rendering. Worked examples belong in
// the README.
func TestCatalogueCommentsHoldNoBraces(t *testing.T) {
	b, err := os.ReadFile("deploy/auth.caddy")
	if err != nil {
		t.Fatal(err)
	}
	for n, l := range strings.Split(string(b), "\n") {
		if i := strings.Index(l, "#"); i >= 0 && strings.ContainsAny(l[i:], "{}") {
			t.Errorf("deploy/auth.caddy:%d: brace inside a comment: %s", n+1, l)
		}
	}
}
