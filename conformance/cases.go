package conformance

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Case1Admit: a holder is admitted with the four headers, and Remote-Roles
// lists all of the reader's roles in the copy.
func Case1Admit(t T, cfg Config) {
	e := newEnv(t, cfg)
	b := e.person("L1", alice, e.board().Address)
	r := b.Verify(Verify{Address: e.board().Address, Role: "user", Readers: "person"})
	e.wantAdmitted("alice, who holds user and admin", r)
	for _, h := range []string{"Remote-User", "Remote-Email", "Remote-Roles", "Remote-Reader"} {
		if r.Header.Get(h) == "" {
			t.Errorf("an admitted answer has no %s", h)
		}
	}
	if got := r.Header.Get("Remote-Email"); got != alice {
		t.Errorf("Remote-Email = %q, want %q", got, alice)
	}
	if got := r.Header.Get("Remote-Reader"); got != "person" {
		t.Errorf("Remote-Reader = %q, want person", got)
	}
	roles := roleSet(r.Header.Get("Remote-Roles"))
	for _, want := range []string{"user", "admin"} {
		if !roles[want] {
			t.Errorf("Remote-Roles = %q, want it to list %s, every role the reader holds in this copy", r.Header.Get("Remote-Roles"), want)
		}
	}
	if roles["auditor"] {
		t.Errorf("Remote-Roles = %q lists a role of another copy", r.Header.Get("Remote-Roles"))
	}
}

// Case2NoRole: a person without the role never reaches the app, and is not
// looped.
func Case2NoRole(t T, cfg Config) {
	e := newEnv(t, cfg)
	b := e.person("L1", bob, e.board().Address)
	r := b.Verify(Verify{Address: e.board().Address, Role: "admin"})
	e.wantRefused("bob, who lacks admin", r)
	if !e.denied(r) {
		t.Errorf("bob lacks the role: want 403, or a 302 to a denied page and not to sign in (which would loop), got %d %q", r.Status, r.Header.Get("Location"))
	}
	e.wantAdmitted("bob on a role he holds, as the control", b.Verify(Verify{Address: e.board().Address, Role: "user"}))
}

// Case3Stranger: a stranger is sent to sign in, with a 302 to
// /_backbar/start on the same address.
func Case3Stranger(t T, cfg Config) {
	e := newEnv(t, cfg)
	a := e.board().Address
	r := e.d.Verify(e.f, Verify{Address: a, Role: "user", URI: "/deep/page?x=1"})
	e.wantStart("a request with no cookie", r, a)
	u := r.Location()
	if got := u.Query().Get("rd"); got != "/deep/page?x=1" {
		t.Errorf("rd = %q, want the path the person asked for", got)
	}
	if len(u.Query()) != 1 {
		t.Errorf("the redirect has query %q, want only rd", u.RawQuery)
	}
	if len(r.SetCookies) != 0 {
		t.Errorf("the redirect sets cookies %v, but only /_backbar/start sets the state cookie", r.SetCookies)
	}
}

// Case4TwoCookies: two session cookies of one name mean no session.
func Case4TwoCookies(t T, cfg Config) {
	e := newEnv(t, cfg)
	a := e.board().Address
	b := e.person("L1", alice, a)
	v, name := b.sessionValue(a), b.sessionCookieName(a)
	e.wantAdmitted("one cookie, as the control", b.Verify(Verify{Address: a, Role: "user", Cookie: cookieHeader(name, v)}))
	for _, c := range []string{
		cookieHeader(name, v, v),
		cookieHeader(name, v, "other"),
		cookieHeader(name, "other", v),
	} {
		v := Verify{Address: a, Role: "user", Cookie: c}
		e.wantStranger("two cookies named "+name, b.Verify(v), v)
	}
}

// Case5Renewal: a renewal carries exactly one cookie with the required
// attributes, Priority=High included, and the next request is admitted.
func Case5Renewal(t T, cfg Config) {
	e := newEnv(t, cfg)
	a := e.board().Address
	idle := e.f.Idle
	b := e.person("L1", alice, a)
	v := Verify{Address: a, Role: "user"}
	r := b.Verify(v)
	e.wantAdmitted("the first request", r)
	if len(r.SetCookies) != 0 {
		t.Errorf("the first request renews the cookie %v, but renewal comes after half of sign_in.idle", r.SetCookies)
	}
	e.advance(idle/2 - 2*margin)
	r = b.Verify(v)
	e.wantAdmitted("a request just before half of sign_in.idle", r)
	if len(r.SetCookies) != 0 {
		t.Errorf("a request before half of sign_in.idle is renewed with %v", r.SetCookies)
	}
	e.advance(3 * margin)
	r = b.Verify(v)
	e.wantAdmitted("the first request after half of sign_in.idle", r)
	if len(r.SetCookies) != 1 {
		t.Fatalf("the renewal has %d Set-Cookie lines %v, want exactly one", len(r.SetCookies), r.SetCookies)
	}
	c := parseLine(r.SetCookies[0])
	if c.Name != sessionName {
		t.Errorf("the renewal is for %q, want %s", c.Name, sessionName)
	}
	for _, attr := range []string{"secure", "httponly", "path", "samesite", "priority", "max-age"} {
		if !c.has(attr) {
			t.Errorf("the renewal lacks %s: %s", attr, r.SetCookies[0])
		}
	}
	if c.has("domain") {
		t.Errorf("the renewal has a Domain: %s", r.SetCookies[0])
	}
	if got := c.Attrs["path"]; got != "/" {
		t.Errorf("Path = %q, want /", got)
	}
	if got := strings.ToLower(c.Attrs["samesite"]); got != "lax" {
		t.Errorf("SameSite = %q, want Lax", got)
	}
	if got := strings.ToLower(c.Attrs["priority"]); got != "high" {
		t.Errorf("Priority = %q, want High", got)
	}
	if got, _ := strconv.Atoi(c.Attrs["max-age"]); time.Duration(got)*time.Second != idle {
		t.Errorf("Max-Age = %q, want %d, the value of sign_in.idle", c.Attrs["max-age"], int(idle.Seconds()))
	}
	r = b.Verify(v)
	e.wantAdmitted("the request after the renewal", r)
	if len(r.SetCookies) != 0 {
		t.Errorf("the request after a renewal renews again: %v", r.SetCookies)
	}
}

// Case6OtherAddress: a cookie issued for one address is refused on another.
func Case6OtherAddress(t T, cfg Config) {
	e := newEnv(t, cfg)
	a, o := e.board().Address, e.other().Address
	b := e.person("L1", alice, a)
	name := b.sessionCookieName(a)
	r := b.Verify(Verify{Address: o, Role: "user", Cookie: cookieHeader(name, b.sessionValue(a))})
	e.wantRefused("board's cookie presented at other", r)
	e.wantAdmitted("board's cookie at board, as the control", b.Verify(Verify{Address: a, Role: "user"}))
	b.SignIn("L1", alice, o)
	e.wantAdmitted("other's own cookie at other", b.Verify(Verify{Address: o, Role: "user"}))
}

// Case7ReturnAddress: a return address outside this server's app addresses
// is refused.
func Case7ReturnAddress(t T, cfg Config) {
	e := newEnv(t, cfg)
	b := e.browser()
	evil := "evil.example.test"
	r := b.Backbar("GET", evil, "/_backbar/start?rd=%2F", nil)
	if r.Status < 400 || r.Status > 499 {
		t.Errorf("/_backbar/start at an address that is not an app's answered %d, want a 4xx refusal", r.Status)
	}
	if loc := r.Location().Host; loc != "" || len(r.SetCookies) != 0 {
		t.Errorf("start at an address that is not an app's sent the person to %q and set %v", r.Header.Get("Location"), r.SetCookies)
	}
	_, hash, _ := b.Start(e.board().Address, "/")
	for _, origin := range []string{
		"https://" + evil,
		"https://" + e.board().Address + "." + evil,
		"https://" + evil + "/https://" + e.board().Address,
		"https://" + e.board().Address + "/path",
		"http://" + e.board().Address,
	} {
		code, err := e.w.Mint(MintRequest{Login: "L-evil", Email: alice, Origin: origin, State: hash, SecondFactor: true})
		if err == nil {
			t.Errorf("the sign-in host handed a person back to %q with code %q", origin, code)
		} else if errors.Is(err, ErrUnsupported) {
			t.Errorf("the sign-in host's check of %q cannot be exercised, because Mint is unsupported: %v", origin, err)
		}
	}
	if _, err := e.w.Mint(MintRequest{Login: "L1", Email: alice, Origin: "https://" + e.board().Address, State: hash, SecondFactor: true}); err != nil {
		t.Errorf("the sign-in host refused the app's own origin: %v", err)
	}
}

// Case8CodeAndState: a code without the matching state cookie is refused.
func Case8CodeAndState(t T, cfg Config) {
	e := newEnv(t, cfg)
	a, o := e.board().Address, e.other().Address
	try := func(what string, mut func(code, state string) (address string, cookie string)) Resp {
		b := e.browser()
		_, hash, state := b.Start(a, "/")
		code, err := e.w.Mint(MintRequest{Login: "L-" + what, Email: alice, Origin: "https://" + a, State: hash, SecondFactor: true})
		if err != nil {
			t.Fatalf("Mint: %v", err)
		}
		addr, cookie := mut(code, state)
		h := http.Header{}
		if cookie != "" {
			h.Set("Cookie", cookie)
		}
		h.Set("X-Forwarded-Proto", "https")
		r := e.d.Do("GET", addr, "/_backbar/session?code="+url.QueryEscape(code), h)
		if issuedSession(r) {
			t.Errorf("%s: the service issued a session cookie", what)
		}
		if r.Status < 400 {
			t.Errorf("%s: answered %d, want a refusal", what, r.Status)
		}
		return r
	}
	try("no state cookie", func(code, st string) (string, string) { return a, "" })
	try("a wrong state cookie", func(code, st string) (string, string) { return a, cookieHeader(stateName, "wrong"+st) })
	try("the wrong host", func(code, st string) (string, string) { return o, cookieHeader(stateName, st) })

	b := e.browser()
	_, hash, st := b.Start(a, "/")
	code, _ := e.w.Mint(MintRequest{Login: "L-ok", Email: alice, Origin: "https://" + a, State: hash, SecondFactor: true})
	r := b.Session(a, code)
	if !issuedSession(r) {
		t.Fatalf("a code with its state cookie and host was refused: %d", r.Status)
	}
	h := http.Header{"Cookie": {cookieHeader(stateName, st)}, "X-Forwarded-Proto": {"https"}}
	if again := e.d.Do("GET", a, "/_backbar/session?code="+url.QueryEscape(code), h); issuedSession(again) {
		t.Errorf("a code worked twice")
	}

	b = e.browser()
	_, hash, st = b.Start(a, "/")
	code, _ = e.w.Mint(MintRequest{Login: "L-late", Email: alice, Origin: "https://" + a, State: hash, SecondFactor: true})
	e.advance(time.Minute + margin)
	h = http.Header{"Cookie": {cookieHeader(stateName, st)}, "X-Forwarded-Proto": {"https"}}
	if late := e.d.Do("GET", a, "/_backbar/session?code="+url.QueryEscape(code), h); issuedSession(late) {
		t.Errorf("a code worked after a minute")
	}
}

// Case9SignOutEverywhere: a sign-out at one address ends the session at
// every address.
func Case9SignOutEverywhere(t T, cfg Config) {
	e := newEnv(t, cfg)
	a, o := e.board().Address, e.other().Address
	b := e.person("L1", alice, a, o)
	e.wantAdmitted("board before sign-out", b.Verify(Verify{Address: a, Role: "user"}))
	e.wantAdmitted("other before sign-out", b.Verify(Verify{Address: o, Role: "user"}))
	// Keep each address's cookie as it stands, as a copied cookie would.
	ca := cookieHeader(b.sessionCookieName(a), b.sessionValue(a))
	co := cookieHeader(b.sessionCookieName(o), b.sessionValue(o))
	r := b.Backbar("POST", a, "/_backbar/sign-out", http.Header{"Origin": {"https://" + a}, "Sec-Fetch-Site": {"same-origin"}})
	if r.Status >= 400 {
		t.Fatalf("a same-origin POST to /_backbar/sign-out answered %d", r.Status)
	}
	e.wantRefused("board's session after sign-out at board", e.d.Verify(e.f, Verify{Address: a, Role: "user", Cookie: ca}))
	e.wantRefused("other's session after sign-out at board", e.d.Verify(e.f, Verify{Address: o, Role: "user", Cookie: co}))

	// The sign-out ends the session whether or not the sign-in host's own
	// cookie has lapsed.
	if h, ok := e.w.(HostWorld); ok {
		b = e.person("L2", alice, a, o)
		ca = cookieHeader(b.sessionCookieName(a), b.sessionValue(a))
		co = cookieHeader(b.sessionCookieName(o), b.sessionValue(o))
		h.LapseHostCookie("L2")
		r = b.Backbar("POST", a, "/_backbar/sign-out", http.Header{"Origin": {"https://" + a}, "Sec-Fetch-Site": {"same-origin"}})
		if r.Status >= 400 {
			t.Errorf("a same-origin POST after the sign-in host's cookie lapsed answered %d", r.Status)
		}
		e.wantRefused("board's session after sign-out with a lapsed sign-in host cookie", e.d.Verify(e.f, Verify{Address: a, Role: "user", Cookie: ca}))
		e.wantRefused("other's session after sign-out with a lapsed sign-in host cookie", e.d.Verify(e.f, Verify{Address: o, Role: "user", Cookie: co}))
	} else {
		t.Logf("the World cannot lapse the sign-in host's cookie, so that part is not exercised")
	}
}

// Case10Limits: the idle and absolute limits hold. A kept session outlasts
// sign_in.idle without use and ends at sign_in.absolute, and its cookie's
// Max-Age is the time left until that expiry. On a health-class server, a
// submitted choice to stay signed in leaves the idle limit in force (A10.4).
func Case10Limits(t T, cfg Config) {
	e := newEnv(t, cfg)
	a := e.board().Address
	idle, abs := e.f.Idle, e.f.Absolute
	v := Verify{Address: a, Role: "user"}

	keptSession(t, e, idle, abs)

	b := e.person("L-idle", alice, a)
	e.advance(idle - margin)
	e.wantAdmitted("a request just inside sign_in.idle", b.Verify(v))
	// That request counted as use. Now stay away for longer than the limit.
	c := b.Header(a)
	e.advance(idle + margin)
	e.wantRefused("a request after sign_in.idle with no use", e.d.Verify(e.f, Verify{Address: a, Role: "user", Cookie: c}))

	b = e.person("L-abs", alice, a)
	step := idle/2 + margin
	var elapsed time.Duration
	for {
		e.advance(step)
		elapsed += step
		r := b.Verify(v)
		switch {
		case elapsed <= abs-margin:
			e.wantAdmitted("a session in use, "+elapsed.String()+" after sign-in, inside sign_in.absolute", r)
		case elapsed >= abs+margin:
			e.wantRefused("a session in use, "+elapsed.String()+" after sign-in, past sign_in.absolute", r)
			return
		}
		if t2, ok := t.(interface{ Failed() bool }); ok && t2.Failed() {
			return
		}
		if elapsed > 2*abs {
			t.Fatalf("the session was still admitted after twice sign_in.absolute")
		}
	}
}

// keptSession is case 10's part for "Keep me signed in". The session is
// kept at the board, then given to the other address. Its cookie must
// expire at the same time on both hosts.
func keptSession(t T, e *env, idle, abs time.Duration) {
	t.Helper()
	a, o := e.board().Address, e.other().Address
	v := Verify{Address: a, Role: "user"}
	b := e.browser()
	r := b.SignInKept("L-keep", alice, a)
	if e.f.Health {
		e.advance(idle + margin)
		e.wantRefused("on a health-class server, a sign-in that asked to be kept, after sign_in.idle with no use", b.Verify(v))
		return
	}
	keptMaxAge(t, e, r, "at sign-in", abs)
	// Stay idle past the idle limit if the absolute limit allows it.
	elapsed := idle + margin
	if elapsed >= abs {
		elapsed = abs / 2
	}
	e.advance(elapsed)
	e.wantAdmitted("a kept session after "+elapsed.String()+" with no use", b.Verify(v))
	r = b.SignInKept("L-keep", alice, o)
	keptMaxAge(t, e, r, "at a second address", abs-elapsed)
	e.advance(abs - elapsed + margin)
	e.wantRefused("a kept session past sign_in.absolute", b.Verify(v))
	e.wantRefused("a kept session past sign_in.absolute, at the second address", b.Verify(Verify{Address: o, Role: "user"}))
}

// keptMaxAge checks that a kept session's cookie, issued in r, has a
// Max-Age of the time left until sign_in.absolute. A service signed in by a
// SignIn hook gives no answer to read.
func keptMaxAge(t T, e *env, r *Resp, when string, left time.Duration) {
	t.Helper()
	if r == nil {
		t.Logf("the service signs in by a hook, so the kept cookie's Max-Age %s is not read", when)
		return
	}
	for _, l := range r.SetCookies {
		c := parseLine(l)
		if c.Name != sessionName || c.clears() {
			continue
		}
		got, _ := strconv.Atoi(c.Attrs["max-age"])
		if d := time.Duration(got) * time.Second; d > left || d < left-2*margin {
			t.Errorf("a kept session's cookie %s has Max-Age %q, want %d, the time left until sign_in.absolute", when, c.Attrs["max-age"], int(left.Seconds()))
		}
		return
	}
	t.Errorf("a kept sign-in %s set no session cookie", when)
}

// Case11RoleRemoved: a removed role is refused within the bound.
func Case11RoleRemoved(t T, cfg Config) {
	e := newEnv(t, cfg)
	a := e.board().Address
	b := e.person("L1", alice, a)
	e.wantAdmitted("editor before it is removed", b.Verify(Verify{Address: a, Role: "admin"}))
	e.w.Revoke("board", alice, "admin")
	e.advance(e.f.RoleChange + margin)
	r := b.Verify(Verify{Address: a, Role: "admin"})
	e.wantRefused("the removed role, after sign_in.role_change", r)
	e.wantAdmitted("a role that stays", b.Verify(Verify{Address: a, Role: "user"}))
}

// Case12ForgedRemote: a forged Remote-* header never reaches the app.
func Case12ForgedRemote(t T, cfg Config) {
	e := newEnv(t, cfg)
	a := e.board().Address
	forged := http.Header{
		"Remote-User":   {"u_forged"},
		"Remote-Email":  {"forged@example.test"},
		"Remote-Roles":  {"member,editor"},
		"Remote-Reader": {"person"},
	}
	r := e.d.Verify(e.f, Verify{Address: a, Role: "user", Extra: forged})
	e.wantRefused("a request with no cookie and forged Remote-* headers", r)
	b := e.person("L1", bob, a)
	real := b.Verify(Verify{Address: a, Role: "user"})
	e.wantAdmitted("bob", real)
	r = b.Verify(Verify{Address: a, Role: "user", Extra: forged})
	e.wantAdmitted("bob with forged headers", r)
	for _, h := range []string{"Remote-User", "Remote-Email", "Remote-Roles"} {
		if r.Header.Get(h) != real.Header.Get(h) {
			t.Errorf("%s = %q with a forged header, %q without", h, r.Header.Get(h), real.Header.Get(h))
		}
	}
	if roleSet(r.Header.Get("Remote-Roles"))["admin"] {
		t.Errorf("a forged Remote-Roles gave bob a role")
	}
}

// Case13SecondFactor: on a health-class server, the service requires a
// second factor.
func Case13SecondFactor(t T, cfg Config) {
	e := newEnv(t, cfg)
	if !e.f.Health {
		t.Skipf("the server's data.class is not health")
	}
	if !e.feats["second-factor"] {
		t.Errorf("a health-class service must declare the feature second-factor")
	}
	a := e.board().Address
	b := e.browser()
	_, hash, _ := b.Start(a, "/")
	code, err := e.w.Mint(MintRequest{Login: "L-one", Email: alice, Origin: "https://" + a, State: hash, SecondFactor: false})
	if err == nil {
		r := b.Session(a, code)
		if issuedSession(r) {
			if rr := b.Verify(Verify{Address: a, Role: "user"}); rr.Admitted() {
				t.Errorf("a sign-in without a second factor was admitted")
			}
		}
	} else if !errors.Is(err, ErrRefused) {
		t.Fatalf("Mint: %v", err)
	}
	b = e.person("L-two", alice, a)
	e.wantAdmitted("a sign-in with a second factor", b.Verify(Verify{Address: a, Role: "user"}))
}

// Case14Non2xx: an answer other than 2xx reaches the browser with its
// cookies.
func Case14Non2xx(t T, cfg Config) {
	e := newEnv(t, cfg)
	a := e.board().Address
	b := e.browser()
	r, _, _ := b.Start(a, "/x")
	if len(r.SetCookies) == 0 || parseLine(r.SetCookies[0]).Name != stateName {
		t.Errorf("the 302 from /_backbar/start carries %v, want the state cookie", r.SetCookies)
	}
	b = e.browser()
	if got := b.SignIn("L1", alice, a); got != nil && !issuedSession(*got) {
		t.Errorf("the 302 from /_backbar/session carries %v, want the session cookie", got.SetCookies)
	}
	rd, ok := e.w.(RoleDataWorld)
	if !ok {
		t.Logf("the World cannot make its role data unreadable, so the 503 is not exercised")
		return
	}
	rd.SetRoleDataReadable(false)
	for what, v := range map[string]Verify{
		"a signed-in person": {Address: a, Role: "user"},
		"a stranger":         {Address: a, Role: "user", NoCookie: true},
	} {
		r := b.Verify(v)
		if r.Status != 503 {
			t.Errorf("%s, with unreadable role data: want 503, got %d", what, r.Status)
		}
		if r.HasRemote() {
			t.Errorf("%s: the 503 carries Remote-* headers", what)
		}
	}
	rd.SetRoleDataReadable(true)
	e.wantAdmitted("the same person once the role data is readable", b.Verify(Verify{Address: a, Role: "user"}))
}

// Case15BackbarPaths: on an address whose app declares /**, each /_backbar/
// path is answered by the service and never reaches the app.
func Case15BackbarPaths(t T, cfg Config) {
	e := newEnv(t, cfg)
	for _, app := range e.f.Apps {
		a := app.Address
		b := e.browser()
		if r := b.Backbar("GET", a, "/_backbar/start?rd=%2F", nil); r.Status != 302 {
			t.Errorf("%s: /_backbar/start answered %d, want 302", a, r.Status)
		}
		if r := b.Backbar("GET", a, "/_backbar/session", nil); r.Status < 400 || r.Status == 404 {
			t.Errorf("%s: /_backbar/session with no code answered %d, want a refusal other than 404", a, r.Status)
		}
		if r := b.Backbar("GET", a, "/_backbar/sign-out", nil); r.Status < 400 || r.Status == 404 {
			t.Errorf("%s: GET /_backbar/sign-out answered %d, want a refusal other than 404", a, r.Status)
		}
		for _, p := range []string{"/_backbar", "/_backbar/", "/_backbar/nothing", "/_backbar/start/more", "/_backbar/session/", "/_backbar/x/y/z", "/_BackBar/start"} {
			if r := b.Backbar("GET", a, p, nil); r.Status != 404 {
				t.Errorf("%s: %s answered %d, want 404", a, p, r.Status)
			}
		}
	}
}

// Case16NoNetworkExtension: on a service without network readers, a request
// from a listed network to a network-reader route is sent to sign in, and is
// neither admitted nor answered with an error.
func Case16NoNetworkExtension(t T, cfg Config) {
	e := newEnv(t, cfg)
	if e.feats["network-readers"] {
		t.Skipf("the service declares network-readers")
	}
	a := e.board().Address
	for _, ip := range []string{"10.0.0.5", "192.0.2.10", "127.0.0.1"} {
		v := Verify{Address: a, Role: "user", Readers: "person,network", XFF: []string{ip}}
		e.wantStranger("a request from "+ip+" to a route that admits network readers", e.d.Verify(e.f, v), v)
	}
}

// Case17NetworkNotGranted: a network that holds the copy's role but is not
// granted to the copy is refused.
func Case17NetworkNotGranted(t T, cfg Config) {
	e := newEnv(t, cfg)
	e.skipUnlessNetwork()
	a := e.board().Address
	n := e.network()
	n.AssignNetwork("board", "10.1.0.0/16", "user")
	v := Verify{Address: a, Role: "user", Readers: "person,network", XFF: []string{"10.1.0.5"}}
	e.wantStranger("a network with the role, not granted", e.d.Verify(e.f, v), v)
	n.GrantNetwork("other", "10.1.0.0/16")
	e.wantStranger("a network granted to another copy only", e.d.Verify(e.f, v), v)
	n.GrantNetwork("board", "10.1.0.0/16")
	r := e.d.Verify(e.f, v)
	e.wantAdmitted("the same network once it is granted, as the control", r)
	if got := r.Header.Get("Remote-Reader"); got != "network" {
		t.Errorf("Remote-Reader = %q, want network", got)
	}
}

// Case18RequirePerson: a request with X-Auth-Require: person is never
// admitted by network or card.
func Case18RequirePerson(t T, cfg Config) {
	e := newEnv(t, cfg)
	a := e.board().Address
	if !e.feats["network-readers"] && !e.feats["cards"] {
		t.Skipf("the service declares neither network-readers nor cards")
	}
	if e.feats["network-readers"] {
		e.networkReader("board", "10.3.0.0/16", "user", true)
		v := Verify{Address: a, Role: "user", Readers: "person,network", XFF: []string{"10.3.0.5"}}
		r := e.d.Verify(e.f, v)
		e.wantAdmitted("a granted network without the require header, as the control", r)
		v.Require = "person"
		e.wantStranger("a granted network with X-Auth-Require: person", e.d.Verify(e.f, v), v)
	}
	if e.feats["cards"] {
		cs := e.card().CardSession("board", e.cardRole())
		v := Verify{Address: a, Role: "user", Readers: "person,card", Cookie: cookiesHeader(cs)}
		e.wantAdmitted("a card without the require header, as the control", e.d.Verify(e.f, v))
		v.Require = "person"
		e.wantRefused("a card with X-Auth-Require: person", e.d.Verify(e.f, v))
	}
}

// Case19ClientAddress: a request with no X-Forwarded-For is admitted from no
// network, and a forged address header does not change the network a reader
// is judged by.
func Case19ClientAddress(t T, cfg Config) {
	e := newEnv(t, cfg)
	e.skipUnlessNetwork()
	a := e.board().Address
	for _, c := range []string{"10.4.0.0/16", "127.0.0.0/8", "::1/128"} {
		e.networkReader("board", c, "user", true)
	}
	base := Verify{Address: a, Role: "user", Readers: "person,network"}
	with := func(v Verify, xff ...string) Verify { v.XFF = xff; return v }

	e.wantAdmitted("a granted address in X-Forwarded-For, as the control", e.d.Verify(e.f, with(base, "10.4.0.9")))
	e.wantStranger("no X-Forwarded-For (the connection is from a granted loopback)", e.d.Verify(e.f, base), base)
	for _, h := range []string{"X-Real-IP", "True-Client-IP", "Client-IP", "X-Client-IP", "X-Cluster-Client-IP", "CF-Connecting-IP", "Fastly-Client-IP", "Forwarded"} {
		val := "10.4.0.9"
		if h == "Forwarded" {
			val = "for=10.4.0.9"
		}
		forged := Verify{Address: a, Role: "user", Readers: "person,network", Extra: http.Header{h: {val}}}
		e.wantStranger(h+" alone", e.d.Verify(e.f, forged), forged)
		forged.XFF = []string{"203.0.113.7"}
		e.wantStranger(h+" beside an address outside every network", e.d.Verify(e.f, forged), forged)
		forged.XFF = []string{"10.4.0.9"}
		forged.Extra = http.Header{h: {map[bool]string{true: "for=203.0.113.7", false: "203.0.113.7"}[h == "Forwarded"]}}
		e.wantAdmitted(h+" with an outside address beside a granted X-Forwarded-For", e.d.Verify(e.f, forged))
	}
	e.wantStranger("a granted address first in one line", e.d.Verify(e.f, with(base, "10.4.0.9, 203.0.113.7")), base)
	e.wantStranger("a granted address on the first of two lines", e.d.Verify(e.f, with(base, "10.4.0.9", "203.0.113.7")), base)
	e.wantAdmitted("a granted address last on the last line", e.d.Verify(e.f, with(base, "203.0.113.7", "10.4.0.9")))
	e.wantAdmitted("a granted address last in one line", e.d.Verify(e.f, with(base, "203.0.113.7, 10.4.0.9")))
}

// Case20DomainCookie: a session cookie that a page sets with Domain on the
// parent domain admits nobody, at an app address or at the sign-in host.
func Case20DomainCookie(t T, cfg Config) {
	e := newEnv(t, cfg)
	a := e.board().Address
	b := e.person("L1", alice, a)
	v := b.sessionValue(a)
	for _, name := range []string{"backbar-session", "__Secure-backbar-session", "session", "__Host-session", "__Host-backbar-signin", "__Host-backbar-card"} {
		r := b.Verify(Verify{Address: a, Role: "user", Cookie: cookieHeader(name, v)})
		e.wantRefused("the session value under the name "+name, r)
	}
	// A renewal is the cookie that a service sets most often, so take one too.
	e.advance(e.f.Idle/2 + margin)
	e.wantAdmitted("a request after half of sign_in.idle", b.Verify(Verify{Address: a, Role: "user"}))
	for _, line := range b.Seen {
		if c := parseLine(line); c.has("domain") {
			t.Errorf("the service set a cookie with a Domain: %s", line)
		}
	}
	if h, ok := e.w.(HostWorld); ok {
		for _, line := range h.HostSessionCookies("L1") {
			c := parseLine(line)
			if !strings.HasPrefix(c.Name, "__Host-") || c.has("domain") {
				t.Errorf("the sign-in host's session cookie must be host-only with a __Host- name: %s", line)
			}
		}
	}
}

// Case21OpenRedirect: a hand-off with rd of //evil.example, /\evil.example
// or /%2F%2Fevil.example sends the person to a path on the app's own address.
func Case21OpenRedirect(t T, cfg Config) {
	e := newEnv(t, cfg)
	a := e.board().Address
	finish := func(rd string) Resp {
		b := e.browser()
		_, hash, _ := b.Start(a, rd)
		code, err := e.w.Mint(MintRequest{Login: "L-rd", Email: alice, Origin: "https://" + a, State: hash, SecondFactor: true})
		if err != nil {
			t.Fatalf("Mint: %v", err)
		}
		return b.Session(a, code)
	}
	r := finish("/deep/path?x=1")
	if got := r.Location().String(); r.Status != 302 || got != "/deep/path?x=1" && got != "https://"+a+"/deep/path?x=1" {
		t.Errorf("a good rd was sent to %d %q, want the path asked for", r.Status, got)
	}
	for _, rd := range []string{"//evil.example", `/\evil.example`, "/%2F%2Fevil.example"} {
		r := finish(rd)
		u := r.Location()
		if r.Status != 302 || (u.Host != "" && u.Host != a) || u.Path != "/" || strings.HasPrefix(r.Header.Get("Location"), "//") {
			t.Errorf("rd=%q was sent to %d %q, want a path on %s, namely /", rd, r.Status, r.Header.Get("Location"), a)
		}
	}
}

// Case22SignOutMethod: a GET, or a cross-origin POST, to /_backbar/sign-out
// ends no session. A same-origin POST in the same run does.
func Case22SignOutMethod(t T, cfg Config) {
	e := newEnv(t, cfg)
	a := e.board().Address
	b := e.person("L1", alice, a)
	v := Verify{Address: a, Role: "user"}
	still := func(what string) {
		t.Helper()
		e.wantAdmitted("the session after "+what, b.Verify(v))
	}
	b.Backbar("GET", a, "/_backbar/sign-out", nil)
	still("a GET to /_backbar/sign-out")
	b.Backbar("POST", a, "/_backbar/sign-out", http.Header{"Origin": {"https://evil.example.test"}, "Sec-Fetch-Site": {"cross-site"}})
	still("a cross-origin POST")
	b.Backbar("POST", a, "/_backbar/sign-out", http.Header{"Origin": {"https://" + e.other().Address}, "Sec-Fetch-Site": {"same-site"}})
	still("a POST from another app address")
	cookie := b.Header(a)
	r := b.Backbar("POST", a, "/_backbar/sign-out", http.Header{"Origin": {"https://" + a}, "Sec-Fetch-Site": {"same-origin"}})
	if r.Status >= 400 {
		t.Errorf("the control, a same-origin POST, answered %d", r.Status)
	}
	e.wantRefused("the session after a same-origin POST", e.d.Verify(e.f, Verify{Address: a, Role: "user", Cookie: cookie}))
}

// Case23CookieNameCase: __host-backbar-session or __HOST-backbar-session
// beside the real cookie neither admits nor counts as a second session
// cookie.
func Case23CookieNameCase(t T, cfg Config) {
	e := newEnv(t, cfg)
	a := e.board().Address
	b := e.person("L1", alice, a)
	name, v := b.sessionCookieName(a), b.sessionValue(a)
	for _, other := range []string{"__host-backbar-session", "__HOST-backbar-session"} {
		beside := name + "=" + v + "; " + other + "=junk"
		e.wantAdmitted(other+" beside the real cookie", b.Verify(Verify{Address: a, Role: "user", Cookie: beside}))
		alone := Verify{Address: a, Role: "user", Cookie: cookieHeader(other, v)}
		e.wantStranger(other+" alone, with a valid value", b.Verify(alone), alone)
	}
}

// Case24ReaderKind: a card, or a signed-in person, on a route whose
// X-Auth-Readers omits its kind is refused with 403 or the service's denied
// page, and is never sent to /_backbar/start. A network reader with no
// session on such a route is sent to sign in. Every 2xx carries a
// Remote-Reader from that list.
func Case24ReaderKind(t T, cfg Config) {
	e := newEnv(t, cfg)
	a := e.board().Address
	b := e.person("L1", alice, a)
	for _, readers := range []string{"network", "card", "network,card"} {
		r := b.Verify(Verify{Address: a, Role: "user", Readers: readers})
		e.wantRefused("a signed-in person on a route that admits "+readers, r)
		if !e.denied(r) {
			t.Errorf("a signed-in person on a route that admits %s: want 403 or a denied page, never sign-in, got %d %q", readers, r.Status, r.Header.Get("Location"))
		}
	}
	if e.feats["cards"] {
		cs := e.card().CardSession("board", e.cardRole())
		for _, readers := range []string{"person", "network", "person,network"} {
			r := e.d.Verify(e.f, Verify{Address: a, Role: "user", Readers: readers, Cookie: cookiesHeader(cs)})
			e.wantRefused("a card on a route that admits "+readers, r)
			if !e.denied(r) {
				t.Errorf("a card on a route that admits %s: want 403 or a denied page, never sign-in, got %d %q", readers, r.Status, r.Header.Get("Location"))
			}
		}
	}
	if e.feats["network-readers"] {
		e.networkReader("board", "10.5.0.0/16", "user", true)
		for _, readers := range []string{"person", "card", "person,card"} {
			v := Verify{Address: a, Role: "user", Readers: readers, XFF: []string{"10.5.0.5"}}
			e.wantStranger("a network reader with no session on a route that admits "+readers, e.d.Verify(e.f, v), v)
		}
		r := e.d.Verify(e.f, Verify{Address: a, Role: "user", Readers: "person,network", XFF: []string{"10.5.0.5"}})
		e.wantAdmitted("a network reader on a route that admits network", r)
		if got := r.Header.Get("Remote-Reader"); got != "network" {
			t.Errorf("Remote-Reader = %q, want network", got)
		}
	}
	for _, readers := range []string{"person", "person,network", "network,person,card"} {
		r := b.Verify(Verify{Address: a, Role: "user", Readers: readers})
		e.wantAdmitted("a person on a route that admits "+readers, r)
		if k := r.Header.Get("Remote-Reader"); !roleSet(readers)[k] {
			t.Errorf("Remote-Reader = %q, not one of %q", k, readers)
		}
	}
}

// Case25StableKey: a person's Remote-User contains no colon and differs from
// Remote-Email, and an account deleted and created again for the same address
// arrives with a new key.
func Case25StableKey(t T, cfg Config) {
	e := newEnv(t, cfg)
	a := e.board().Address
	key := func(login string) string {
		b := e.person(login, alice, a)
		r := b.Verify(Verify{Address: a, Role: "user"})
		e.wantAdmitted("alice", r)
		return r.Header.Get("Remote-User")
	}
	first := key("L1")
	if first == "" || strings.Contains(first, ":") || first == alice || strings.Contains(first, "@") {
		t.Errorf("Remote-User = %q, want an opaque key with no colon that differs from the address", first)
	}
	if again := key("L1b"); again != first {
		t.Errorf("Remote-User changed from %q to %q with no deletion", first, again)
	}
	e.w.DeleteAccount(alice)
	e.grant(alice, "board", "user")
	if second := key("L2"); second == first {
		t.Errorf("an account created again for the same address has the old key %q", first)
	}
}

// Case26NoReadersHeader: a request without X-Auth-Readers admits no network
// reader and no card.
func Case26NoReadersHeader(t T, cfg Config) {
	e := newEnv(t, cfg)
	a := e.board().Address
	b := e.person("L1", alice, a)
	e.wantAdmitted("a person with no X-Auth-Readers, as the control", b.Verify(Verify{Address: a, Role: "user", NoReaders: true}))
	if !e.feats["network-readers"] && !e.feats["cards"] {
		t.Skipf("the service declares neither network-readers nor cards")
	}
	if e.feats["network-readers"] {
		e.networkReader("board", "10.6.0.0/16", "user", true)
		e.wantAdmitted("a network with the header, as the control", e.d.Verify(e.f, Verify{Address: a, Role: "user", Readers: "person,network", XFF: []string{"10.6.0.5"}}))
		v := Verify{Address: a, Role: "user", NoReaders: true, XFF: []string{"10.6.0.5"}}
		e.wantStranger("a network with no X-Auth-Readers", e.d.Verify(e.f, v), v)
	}
	if e.feats["cards"] {
		cs := e.card().CardSession("board", e.cardRole())
		e.wantAdmitted("a card with the header, as the control", e.d.Verify(e.f, Verify{Address: a, Role: "user", Readers: "person,card", Cookie: cookiesHeader(cs)}))
		e.wantRefused("a card with no X-Auth-Readers", e.d.Verify(e.f, Verify{Address: a, Role: "user", NoReaders: true, Cookie: cookiesHeader(cs)}))
	}
}

// A map or struct alone would silently take the last of two members
// lists. Each field must occur exactly once, in any order.
func directoryAnswer(body, group, member string) bool {
	var got string
	var members []string
	var asOf time.Time
	fields := map[string]any{"group": &got, "members": &members, "as_of": &asOf}
	dec := json.NewDecoder(strings.NewReader(body))
	if start, err := dec.Token(); err != nil || start != json.Delim('{') {
		return false
	}
	for dec.More() {
		key, err := dec.Token()
		name, _ := key.(string)
		if err != nil || fields[name] == nil || dec.Decode(fields[name]) != nil {
			return false
		}
		delete(fields, name)
	}
	return len(fields) == 0 && got == group && !asOf.IsZero() &&
		len(members) == 1 && members[0] == member && json.Valid([]byte(body))
}

// Case28Directory: a copy can read staff in its listed groups only after
// administrator approval, using its own token on the members listener.
func Case28Directory(t T, cfg Config) {
	e := newEnv(t, cfg)
	if !e.feats["directory"] {
		t.Skipf("the service does not declare the directory")
	}
	d := e.directory()
	d.SetMemberReaders("# app\tgroup\nboard\tvolunteers\nother\tnurses\n")
	d.AddMember("volunteers", alice, true)
	// A domain-based provider can admit example.test without admitting the guest.
	const guest = "guest@outside.test"
	d.AddMember("volunteers", guest, false)
	d.AddMember("nurses", bob, true)
	board, other := d.DirectoryToken("board"), d.DirectoryToken("other")
	if board == "" || other == "" || board == other {
		t.Fatalf("the fixture needs a separate members token for each copy")
	}
	hasAddress := func(text string) bool {
		text = strings.ToLower(text)
		return strings.Contains(text, alice) || strings.Contains(text, bob) || strings.Contains(text, guest)
	}
	ask := func(what, app, token, group string, status int, want string) {
		t.Helper()
		h := http.Header{}
		if token != "" {
			h.Set("Authorization", "Bearer "+token)
		}
		r := e.d.request(d.MembersURL(app), "GET", "auth-members:8081", "/v1/groups/"+group+"/members", h)
		if r.Status != status {
			t.Errorf("%s: status %d, want %d", what, r.Status, status)
		}
		for _, values := range r.Header {
			for _, value := range values {
				if hasAddress(value) {
					t.Errorf("%s: a header disclosed an address", what)
				}
			}
		}
		if status != http.StatusOK {
			// A refusal may be plain text or JSON. An escaped address can
			// turn up under any key.
			var answer struct{ Members []string }
			_ = json.Unmarshal([]byte(r.Body), &answer)
			leak := len(answer.Members) != 0 || hasAddress(r.Body)
			dec := json.NewDecoder(strings.NewReader(r.Body))
			for !leak {
				token, err := dec.Token()
				if err != nil {
					break
				}
				if value, ok := token.(string); ok {
					leak = hasAddress(value)
				}
			}
			if leak {
				t.Errorf("%s: a refusal disclosed an address", what)
			}
			if status == http.StatusUnauthorized && r.Header.Get("WWW-Authenticate") != `Bearer realm="members"` {
				t.Errorf("%s: missing members challenge", what)
			}
			return
		}
		if !directoryAnswer(r.Body, group, want) {
			t.Errorf("%s: want the group's staff and as_of", what)
		}
	}
	d.SetFeedApproval("other", "nurses", true)
	ask("other's approved feed", "other", other, "nurses", 200, bob)
	ask("listed but unapproved", "board", board, "volunteers", 403, "")
	d.SetFeedApproval("board", "volunteers", true)
	ask("approved", "board", board, "volunteers", 200, alice)
	ask("another copy's group", "board", board, "nurses", 403, "")
	ask("another copy's token", "board", other, "volunteers", 403, "")
	ask("no token", "board", "", "volunteers", 401, "")
	// A proper prefix must not authenticate either copy.
	prefix := board[:len(board)-1]
	if prefix == "" || prefix == other {
		t.Fatalf("use fixture tokens whose proper prefixes are not valid tokens")
	}
	ask("incomplete token", "board", prefix, "volunteers", 401, "")
	d.SetFeedApproval("board", "volunteers", false)
	ask("withdrawn", "board", board, "volunteers", 403, "")
}

// Case29CardRule: on a service that offers cards, a route for the fixture's
// card role admits a person who holds that role and refuses a person who
// holds only user or another role. A card holds one card role, never user,
// and reaches every route that admits its role or user and lists card in its
// readers, with every method the route allows, and no other route (A3,
// owner, 16 December 2026). The service makes no card for user.
func Case29CardRule(t T, cfg Config) {
	e := newEnv(t, cfg)
	if !e.feats["cards"] {
		t.Skipf("the service does not declare cards")
	}
	a := e.board().Address
	cr := e.cardRole()
	const carol = "carol@example.test"
	e.grant(carol, "board", "user", cr)
	methods := []string{"GET", "HEAD", "POST", "PUT", "DELETE"}

	c := e.person("L1", carol, a)
	for _, m := range methods {
		e.wantAdmitted("carol, who holds "+cr+", "+m+" on its route", c.Verify(Verify{Address: a, Role: cr, Readers: "person,card", Method: m}))
	}
	for _, p := range []struct{ login, email, holds string }{{"L2", bob, "only user"}, {"L3", alice, "user and admin"}} {
		r := e.person(p.login, p.email, a).Verify(Verify{Address: a, Role: cr, Readers: "person,card"})
		e.wantRefused("a person who holds "+p.holds+", on the "+cr+" route", r)
	}

	ck := cookiesHeader(e.card().CardSession("board", cr))
	// Verify each kind of route on a copy, including nested paths, a
	// static asset and a route with no explicit role (defaults to user).
	for _, route := range []struct{ role, uri string }{
		{cr, "/today/notes/1"}, {"user", "/feedback"}, {"", "/lists"}, {"user", "/static/app.css"},
	} {
		for _, m := range methods {
			r := e.d.Verify(e.f, Verify{Address: a, Role: route.role, URI: route.uri, Readers: "person,card", Method: m, Cookie: ck})
			e.wantAdmitted("the card for "+cr+", "+m+" "+route.uri, r)
			if r.Admitted() && (r.Header.Get("Remote-Reader") != "card" || r.Header.Get("Remote-Roles") != cr || len(r.Header.Values("Remote-Roles")) != 1) {
				t.Errorf("%s %s: want reader card and only role %s, got %q and %q",
					m, route.uri, cr, r.Header.Values("Remote-Reader"), r.Header.Values("Remote-Roles"))
			}
		}
	}
	for _, m := range []string{"GET", "POST"} {
		e.wantRefused("the card for "+cr+", "+m+" on the admin route", e.d.Verify(e.f, Verify{Address: a, Role: "admin", Readers: "person,card", Method: m, Cookie: ck}))
		e.wantRefused("the card for "+cr+", "+m+" at another copy", e.d.Verify(e.f, Verify{Address: e.other().Address, Role: "user", Readers: "person,card", Method: m, Cookie: ck}))
	}

	if us := e.card().CardSession("board", "user"); us != nil {
		for _, role := range []string{"user", cr} {
			e.wantRefused("a card made for user, on a "+role+" route", e.d.Verify(e.f, Verify{Address: a, Role: role, Readers: "person,card", Cookie: cookiesHeader(us)}))
		}
	}
}
