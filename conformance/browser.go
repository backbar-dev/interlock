package conformance

import (
	"net/http"
	"net/url"
	"strings"
)

// Browser holds a person's cookies for each address, as a browser does. Every
// cookie is host-only.
type Browser struct {
	e    *env
	jar  map[string][]*http.Cookie
	Seen []string // every Set-Cookie line the service has sent this browser
}

func (e *env) browser() *Browser {
	return &Browser{e: e, jar: map[string][]*http.Cookie{}}
}

func (b *Browser) absorb(address string, r Resp) {
	for _, line := range r.SetCookies {
		b.Seen = append(b.Seen, line)
		c := parseLine(line)
		kept := b.jar[address][:0:0]
		for _, o := range b.jar[address] {
			if o.Name != c.Name {
				kept = append(kept, o)
			}
		}
		if !c.clears() {
			kept = append(kept, &http.Cookie{Name: c.Name, Value: c.Value})
		}
		b.jar[address] = kept
	}
}

// Cookie returns the value of a cookie the browser holds at the address.
func (b *Browser) Cookie(address, name string) string {
	for _, c := range b.jar[address] {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

// Header is the Cookie header the browser sends to the address.
func (b *Browser) Header(address string) string {
	var parts []string
	for _, c := range b.jar[address] {
		parts = append(parts, c.Name+"="+c.Value)
	}
	return strings.Join(parts, "; ")
}

// Verify sends /verify with the browser's cookies, and keeps what the answer
// sets, because the proxy relays it.
func (b *Browser) Verify(v Verify) Resp {
	b.e.t.Helper()
	if v.Cookie == "" && !v.NoCookie {
		v.Cookie = b.Header(v.Address)
	}
	r := b.e.d.Verify(b.e.f, v)
	b.absorb(v.Address, r)
	return r
}

// Backbar sends a request to a /_backbar/ path on the address, with the
// browser's cookies.
func (b *Browser) Backbar(method, address, target string, hdr http.Header) Resp {
	b.e.t.Helper()
	if hdr == nil {
		hdr = http.Header{}
	}
	if hdr.Get("Cookie") == "" {
		if c := b.Header(address); c != "" {
			hdr.Set("Cookie", c)
		}
	}
	hdr.Set("X-Forwarded-Proto", "https")
	r := b.e.d.Do(method, address, target, hdr)
	b.absorb(address, r)
	return r
}

// Start is A10.3 step 1. It returns the answer, the state hash and the
// state cookie's value.
func (b *Browser) Start(address, rd string) (r Resp, stateHash, stateValue string) {
	b.e.t.Helper()
	r = b.Backbar("GET", address, "/_backbar/start?rd="+url.QueryEscape(rd), nil)
	if r.Status != 302 {
		b.e.t.Fatalf("GET /_backbar/start at %s answered %d, not 302", address, r.Status)
	}
	loc := r.Location()
	stateHash = loc.Query().Get("state")
	if got, want := loc.Query().Get("rd"), "https://"+address; got != want {
		b.e.t.Errorf("start sent rd=%q to the sign-in host, want exactly %q", got, want)
	}
	if stateHash == "" {
		b.e.t.Fatalf("start sent no state to the sign-in host: %s", loc)
	}
	stateValue = b.Cookie(address, stateName)
	return r, stateHash, stateValue
}

// Session is A10.3 steps 3 and 4: the browser arrives with a code.
func (b *Browser) Session(address, code string) Resp {
	b.e.t.Helper()
	return b.Backbar("GET", address, "/_backbar/session?code="+url.QueryEscape(code), nil)
}

// SignIn signs the person in at the address, by the contract or by the
// Config's SignIn hook, and returns the answer from /_backbar/session (nil
// for the hook).
func (b *Browser) SignIn(login, email, address string) *Resp {
	b.e.t.Helper()
	return b.signIn(login, email, address, false)
}

// SignInKept signs the person in as SignIn does, with "Keep me signed in"
// ticked (A10.4).
func (b *Browser) SignInKept(login, email, address string) *Resp {
	b.e.t.Helper()
	return b.signIn(login, email, address, true)
}

func (b *Browser) signIn(login, email, address string, keep bool) *Resp {
	b.e.t.Helper()
	if h := b.e.cfg.SignIn; h != nil {
		cs, err := h(b.e.t, b.e.w, SignInRequest{Login: login, Email: email, Address: address, Keep: keep})
		if err != nil {
			b.e.t.Fatalf("the SignIn hook failed for %s: %v", email, err)
		}
		b.jar[address] = append(b.jar[address], cs...)
		return nil
	}
	_, hash, _ := b.Start(address, "/")
	code, err := b.e.w.Mint(MintRequest{Login: login, Email: email, Origin: "https://" + address, State: hash, SecondFactor: true, Keep: keep})
	if err != nil {
		b.e.t.Fatalf("Mint for %s at %s: %v", email, address, err)
	}
	r := b.Session(address, code)
	if r.Status != 302 || b.Cookie(address, sessionName) == "" {
		b.e.t.Fatalf("/_backbar/session did not sign %s in at %s: status %d, cookie %q", email, address, r.Status, b.Cookie(address, sessionName))
	}
	return &r
}

// sessionValue is the value of the session cookie at the address. A browser
// signed in by a hook has no cookie of the contract's name, so the first
// cookie it holds stands in.
func (b *Browser) sessionValue(address string) string {
	if v := b.Cookie(address, sessionName); v != "" {
		return v
	}
	if c := b.jar[address]; len(c) > 0 {
		return c[0].Value
	}
	return ""
}

func (b *Browser) sessionCookieName(address string) string {
	if b.Cookie(address, sessionName) != "" {
		return sessionName
	}
	if c := b.jar[address]; len(c) > 0 {
		return c[0].Name
	}
	return sessionName
}

// issuedSession reports whether an answer sets a session cookie.
func issuedSession(r Resp) bool {
	for _, l := range r.SetCookies {
		c := parseLine(l)
		if c.Name == sessionName && !c.clears() {
			return true
		}
	}
	return false
}
