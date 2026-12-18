// Package conformance is the sign-in conformance suite of A10.7 of the app
// definition (backbar-dev/machine, spec/backbar-yaml/v1). It tests any
// sign-in service over HTTP. The suite plays the proxy's part: it sends
// /verify with the headers the proxy sends, and it follows the /_backbar/
// paths on each app address.
//
// A service under test supplies a Config. Its NewWorld hook gives the suite
// a service in a known state, and the hooks on the World let the suite make
// people, grant and remove roles, move the service's clock and play the
// sign-in host. See README.md in this folder.
package conformance

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ErrRefused is what a World's Mint returns when the sign-in host refuses to
// hand a person back to the return address it was given.
var ErrRefused = errors.New("the sign-in host refused the return address")

// ErrUnsupported is what a hook returns for a step the service cannot do.
var ErrUnsupported = errors.New("the hook is not supported")

// T is the part of testing.T that the cases use. A *testing.T satisfies it,
// and so does the recorder that the mutation tests use.
type T interface {
	Helper()
	Logf(format string, args ...any)
	Errorf(format string, args ...any)
	Fatalf(format string, args ...any)
	Skipf(format string, args ...any)
	Cleanup(func())
}

// App is one copy that the fixture serves.
type App struct {
	Name    string
	Address string // the host name, without a scheme
	Roles   []string
	// CardRoles are the roles of Roles declared with card: true: ordinary
	// roles that people are given and that an emergency card may also hold
	// (A3). Machine writes one @card-may-hold line for each. Never user.
	CardRoles []string
}

// Fixture is the world the suite asks a service to set up.
type Fixture struct {
	Apps       []App
	SignInHost string
	Domain     string // the parent domain of every address
	Idle       time.Duration
	Absolute   time.Duration
	RoleChange time.Duration
	// Health is true when the server's data.class is health. Case 13 runs
	// only then.
	Health bool
}

// DefaultFixture returns the fixture the suite uses unless a Config sets
// its own. The timings are long, because a service whose clock the suite
// moves does not wait for them.
func DefaultFixture() Fixture {
	return Fixture{
		Apps: []App{
			{Name: "board", Address: "board.example.test", Roles: []string{"user", "admin", "oncall"}, CardRoles: []string{"oncall"}},
			{Name: "other", Address: "other.example.test", Roles: []string{"user", "auditor"}},
		},
		SignInHost: "signin.example.test",
		Domain:     "example.test",
		Idle:       10 * time.Minute,
		Absolute:   60 * time.Minute,
		RoleChange: 5 * time.Minute,
	}
}

// MintRequest is what the sign-in host asks of the service when it sends a
// person back with a code (A10.3 steps 2 and 3).
type MintRequest struct {
	// Login names one sign-in at the sign-in host. Two requests with the same
	// Login are one person's one sign-in, so their codes are bound to the
	// same server-side session.
	Login string
	Email string
	// Origin is the rd the sign-in host received: https://<address>.
	Origin string
	// State is the state hash the service sent in the redirect.
	State string
	// SecondFactor says whether the person has met the second factor in this
	// Login.
	SecondFactor bool
	// Keep says whether the person ticked "Keep me signed in" in this Login
	// (A10.4). A health-class service ignores it.
	Keep bool
}

// World is a service under test, in a state the suite controls. Each case
// asks for a fresh one.
type World interface {
	// URL is the base URL of the service, where it answers /verify,
	// /features and the /_backbar/ paths.
	URL() string
	Close()
	// Grant gives a person a role in a copy, creating the account if there is
	// none. Revoke removes the role. DeleteAccount deletes the account, so
	// that a later Grant for the same address makes a new one.
	Grant(app, email, role string)
	Revoke(app, email, role string)
	DeleteAccount(email string)
	// Mint plays the sign-in host. It must apply the sign-in host's own check
	// of the return address, and return ErrRefused when that check refuses
	// it. Otherwise it returns a code that the service will accept at
	// /_backbar/session on the address.
	Mint(MintRequest) (code string, err error)
	// Advance moves the service's clock forward by d. A service that uses the
	// real clock sleeps for d.
	Advance(d time.Duration)
}

// NetworkWorld is a World whose service declares network readers.
type NetworkWorld interface {
	// GrantNetwork writes the copy's @network-grant for the network.
	GrantNetwork(app, cidr string)
	// AssignNetwork gives the network a role in the copy, whether or not the
	// network is granted to the copy.
	AssignNetwork(app, cidr, role string)
}

// CardWorld is a World whose service declares cards.
type CardWorld interface {
	// CardSession returns the cookies that a browser holds after it scans a
	// card that holds the role in the copy. It returns nil when the service
	// makes no such card, as it must for user (A3).
	CardSession(app, role string) []*http.Cookie
}

// DirectoryWorld is a World whose service declares the directory. A10.5
// fixes what the directory answers but not the form of a request to
// DIRECTORY_URL or of its answer, so Members asks in the service's own form.
type DirectoryWorld interface {
	// GrantDirectory writes the copy's @directory-grant line for the groups,
	// none for an empty list.
	GrantDirectory(app string, groups ...string)
	// AddMember puts the address in the group.
	AddMember(group, email string)
	// DirectoryToken is the DIRECTORY_TOKEN the service issues to the copy.
	DirectoryToken(app string) string
	// Members asks the copy's DIRECTORY_URL for the members of the group,
	// with the token as the bearer, none for an empty token. It returns the
	// addresses the answer names, and an error only when the request could
	// not be made.
	Members(app, token, group string) ([]string, error)
}

// RoleDataWorld is a World whose role data the suite can make unreadable.
type RoleDataWorld interface {
	SetRoleDataReadable(ok bool)
}

// HostWorld is a World that can show the sign-in host's own session cookie.
type HostWorld interface {
	// HostSessionCookies returns the Set-Cookie lines that the sign-in host
	// sets for a login.
	HostSessionCookies(login string) []string
	// LapseHostCookie makes the sign-in host's own cookie for the login
	// lapse, while the server-side session stays.
	LapseHostCookie(login string)
}

// SignInRequest asks the SignIn hook for a signed-in browser.
type SignInRequest struct {
	Login   string
	Email   string
	Address string
	// Keep asks for a kept session, as MintRequest.Keep does.
	Keep bool
}

// Config tells the suite how to reach a service.
type Config struct {
	Fixture Fixture
	// NewWorld starts a service in the fixture's state: the apps, the sign-in
	// host and the timings. It is called once for each case. Use t.Cleanup,
	// or the World's Close, to stop it.
	NewWorld func(t T, f Fixture) World
	// SignIn is optional. By default the suite signs a person in by the
	// contract, with /_backbar/start, the World's Mint and /_backbar/session.
	// A service that cannot do that supplies SignIn, which returns the
	// cookies that the person's browser holds at the address afterwards.
	SignIn func(t T, w World, r SignInRequest) ([]*http.Cookie, error)
}

// margin is the time the cases add so that a limit has passed.
const margin = time.Second

const (
	sessionName = "__Host-backbar-session"
	stateName   = "__Host-backbar-state"
)

// Resp is an answer, as the proxy would relay it.
type Resp struct {
	Status     int
	Header     http.Header
	Body       string
	SetCookies []string // the raw Set-Cookie lines
}

func (r Resp) Admitted() bool { return r.Status >= 200 && r.Status < 300 }

// Location parses the Location header.
func (r Resp) Location() *url.URL {
	u, err := url.Parse(r.Header.Get("Location"))
	if err != nil {
		return &url.URL{}
	}
	return u
}

// HasRemote reports whether the answer carries any Remote-* header.
func (r Resp) HasRemote() bool {
	for k := range r.Header {
		if strings.HasPrefix(strings.ToLower(k), "remote-") {
			return true
		}
	}
	return false
}

// cookieLine is a parsed Set-Cookie line.
type cookieLine struct {
	Name, Value string
	Attrs       map[string]string // lower-case name -> value
}

func parseLine(line string) cookieLine {
	parts := strings.Split(line, ";")
	nv := strings.SplitN(strings.TrimSpace(parts[0]), "=", 2)
	c := cookieLine{Attrs: map[string]string{}}
	c.Name = nv[0]
	if len(nv) == 2 {
		c.Value = nv[1]
	}
	for _, p := range parts[1:] {
		kv := strings.SplitN(strings.TrimSpace(p), "=", 2)
		v := ""
		if len(kv) == 2 {
			v = kv[1]
		}
		c.Attrs[strings.ToLower(kv[0])] = v
	}
	return c
}

func (c cookieLine) has(attr string) bool { _, ok := c.Attrs[attr]; return ok }

func (c cookieLine) clears() bool {
	v, ok := c.Attrs["max-age"]
	return ok && (v == "0" || strings.HasPrefix(v, "-"))
}

// Driver sends requests to the service as the proxy does.
type Driver struct {
	t  T
	w  World
	hc *http.Client
}

func newDriver(t T, w World) *Driver {
	return &Driver{t: t, w: w, hc: &http.Client{
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
	}}
}

// Do sends one request to the service with the Host of the address.
func (d *Driver) Do(method, address, target string, hdr http.Header) Resp {
	d.t.Helper()
	req, err := http.NewRequest(method, strings.TrimSuffix(d.w.URL(), "/")+target, nil)
	if err != nil {
		d.t.Fatalf("building %s %s: %v", method, target, err)
	}
	req.Host = address
	for k, vs := range hdr {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	resp, err := d.hc.Do(req)
	if err != nil {
		d.t.Fatalf("%s %s at %s: %v", method, target, address, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return Resp{Status: resp.StatusCode, Header: resp.Header, Body: string(b), SetCookies: resp.Header.Values("Set-Cookie")}
}

// Verify is one /verify request, with the headers the proxy sends.
type Verify struct {
	Address   string
	App       string // default: the app at Address
	Role      string
	Readers   string // default: person
	NoReaders bool   // omit X-Auth-Readers
	Require   string // X-Auth-Require
	// Cookie is the raw Cookie header. A Browser fills it from its jar when
	// it is empty and NoCookie is false.
	Cookie   string
	NoCookie bool
	XFF      []string // one X-Forwarded-For line for each element
	URI      string   // default /page?x=1
	Method   string   // X-Forwarded-Method; default GET
	Extra    http.Header
}

func (v Verify) header(f Fixture) http.Header {
	h := http.Header{}
	app := v.App
	if app == "" {
		for _, a := range f.Apps {
			if a.Address == v.Address {
				app = a.Name
			}
		}
	}
	uri := v.URI
	if uri == "" {
		uri = "/page?x=1"
	}
	method := v.Method
	if method == "" {
		method = "GET"
	}
	h.Set("X-Forwarded-Method", method)
	h.Set("X-Forwarded-Uri", uri)
	h.Set("X-Forwarded-Proto", "https")
	h.Set("X-Forwarded-Host", v.Address)
	h.Set("X-Auth-App", app)
	if v.Role != "" {
		h.Set("X-Auth-Role", v.Role)
	}
	if !v.NoReaders {
		r := v.Readers
		if r == "" {
			r = "person"
		}
		h.Set("X-Auth-Readers", r)
	}
	if v.Require != "" {
		h.Set("X-Auth-Require", v.Require)
	}
	for _, l := range v.XFF {
		h.Add("X-Forwarded-For", l)
	}
	if v.Cookie != "" {
		h.Set("Cookie", v.Cookie)
	}
	for k, vs := range v.Extra {
		for _, x := range vs {
			h.Add(k, x)
		}
	}
	return h
}

// Verify sends GET /verify without a browser's cookies.
func (d *Driver) Verify(f Fixture, v Verify) Resp {
	d.t.Helper()
	return d.Do("GET", v.Address, "/verify", v.header(f))
}

// features asks the service what it declares (A10.4).
func (d *Driver) features(address string) (map[string]bool, error) {
	r := d.Do("GET", address, "/features", nil)
	if r.Status != 200 {
		return nil, fmt.Errorf("GET /features answered %d", r.Status)
	}
	var doc struct {
		Version  int      `json:"backbar-sign-in"`
		Features []string `json:"features"`
	}
	if err := json.Unmarshal([]byte(r.Body), &doc); err != nil {
		return nil, fmt.Errorf("GET /features is not JSON: %v", err)
	}
	if doc.Version != 1 {
		return nil, fmt.Errorf(`GET /features has "backbar-sign-in": %d, not 1`, doc.Version)
	}
	out := map[string]bool{}
	for _, f := range doc.Features {
		out[f] = true
	}
	return out, nil
}
