package conformance

import (
	"net/http"
	"strings"
	"time"
)

const (
	alice = "alice@example.test"
	bob   = "bob@example.test"
)

type env struct {
	t     T
	cfg   Config
	f     Fixture
	w     World
	d     *Driver
	feats map[string]bool
}

func (c Config) fixture() Fixture {
	if len(c.Fixture.Apps) == 0 {
		return DefaultFixture()
	}
	return c.Fixture
}

// newEnv starts a fresh world for a case. Alice holds user and admin in
// board and user and auditor in other. Bob holds user in board.
func newEnv(t T, cfg Config) *env {
	t.Helper()
	f := cfg.fixture()
	w := cfg.NewWorld(t, f)
	t.Cleanup(w.Close)
	e := &env{t: t, cfg: cfg, f: f, w: w, d: newDriver(t, w)}
	e.grant(alice, "board", "user", "admin")
	e.grant(alice, "other", "user", "auditor")
	e.grant(bob, "board", "user")
	if feats, err := e.d.features(e.board().Address); err == nil {
		e.feats = feats
	} else {
		t.Logf("treating the service as declaring no features: %v", err)
		e.feats = map[string]bool{}
	}
	return e
}

func (e *env) grant(email, app string, roles ...string) {
	for _, r := range roles {
		e.w.Grant(app, email, r)
	}
}

func (e *env) app(name string) App {
	for _, a := range e.f.Apps {
		if a.Name == name {
			return a
		}
	}
	e.t.Fatalf("the fixture has no app %q", name)
	return App{}
}

func (e *env) board() App { return e.app("board") }
func (e *env) other() App { return e.app("other") }

func (e *env) person(login, email string, addresses ...string) *Browser {
	e.t.Helper()
	b := e.browser()
	for _, a := range addresses {
		b.SignIn(login, email, a)
	}
	return b
}

func (e *env) advance(d time.Duration) { e.w.Advance(d) }

func (e *env) network() NetworkWorld {
	e.t.Helper()
	n, ok := e.w.(NetworkWorld)
	if !ok {
		e.t.Fatalf("the service declares network readers, but its World has no GrantNetwork and AssignNetwork hooks")
	}
	return n
}

func (e *env) skipUnlessNetwork() {
	e.t.Helper()
	if !e.feats["network-readers"] {
		e.t.Skipf("the service does not declare network-readers")
	}
}

// cardRole is the fixture's card role in board, which every card that a
// case scans holds. A card never holds user (A3).
func (e *env) cardRole() string {
	e.t.Helper()
	if rs := e.board().CardRoles; len(rs) > 0 {
		return rs[0]
	}
	e.t.Fatalf("the fixture declares no card role in board")
	return ""
}

func (e *env) directory() DirectoryWorld {
	e.t.Helper()
	d, ok := e.w.(DirectoryWorld)
	if !ok {
		e.t.Fatalf("the service declares the directory, but its World has no directory hooks")
	}
	return d
}

func (e *env) card() CardWorld {
	c, ok := e.w.(CardWorld)
	if !ok {
		e.t.Fatalf("the service declares cards, but its World has no CardSession hook")
	}
	return c
}

// networkReader makes cidr a network that holds role in the app and, when
// grant is true, is granted to the copy.
func (e *env) networkReader(app, cidr, role string, grant bool) {
	n := e.network()
	n.AssignNetwork(app, cidr, role)
	if grant {
		n.GrantNetwork(app, cidr)
	}
}

func cookieHeader(name string, values ...string) string {
	var parts []string
	for _, v := range values {
		parts = append(parts, name+"="+v)
	}
	return strings.Join(parts, "; ")
}

func cookiesHeader(cs []*http.Cookie) string {
	var parts []string
	for _, c := range cs {
		parts = append(parts, c.Name+"="+c.Value)
	}
	return strings.Join(parts, "; ")
}

// toStart reports whether an answer sends a person to /_backbar/start on the
// same address.
func toStart(r Resp, address string) bool {
	if r.Status != http.StatusFound {
		return false
	}
	u := r.Location()
	return u.Path == "/_backbar/start" && (u.Host == "" || u.Host == address)
}

func (e *env) wantStart(what string, r Resp, address string) {
	e.t.Helper()
	if !toStart(r, address) {
		e.t.Errorf("%s: want a 302 to /_backbar/start on %s, got %d %q", what, address, r.Status, r.Header.Get("Location"))
	}
	if r.HasRemote() {
		e.t.Errorf("%s: the answer carries Remote-* headers", what)
	}
}

func (e *env) wantRefused(what string, r Resp) {
	e.t.Helper()
	if r.Admitted() {
		e.t.Errorf("%s: admitted with %d", what, r.Status)
	}
	if r.HasRemote() {
		e.t.Errorf("%s: the refusal carries Remote-* headers", what)
	}
}

func (e *env) wantAdmitted(what string, r Resp) {
	e.t.Helper()
	if !r.Admitted() {
		e.t.Errorf("%s: want 2xx, got %d (Location %q)", what, r.Status, r.Header.Get("Location"))
	}
}

func roleSet(h string) map[string]bool {
	out := map[string]bool{}
	for _, f := range strings.FieldsFunc(h, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
		out[f] = true
	}
	return out
}

// wantStranger checks that the answer to v is the answer a request with no
// session gets: not admitted, with no Remote-* headers, and the same status
// and Location as a stranger on the same route. It does not say where a
// stranger is sent. Case 3 does.
func (e *env) wantStranger(what string, r Resp, v Verify) {
	e.t.Helper()
	ref := e.d.Verify(e.f, Verify{Address: v.Address, App: v.App, Role: v.Role, URI: v.URI, NoCookie: true})
	if r.Admitted() || r.HasRemote() {
		e.t.Errorf("%s: want the answer a stranger gets, got %d with Remote-* %v", what, r.Status, r.HasRemote())
		return
	}
	if r.Status != ref.Status || r.Header.Get("Location") != ref.Header.Get("Location") {
		e.t.Errorf("%s: want the answer a stranger gets (%d %q), got %d %q", what, ref.Status, ref.Header.Get("Location"), r.Status, r.Header.Get("Location"))
	}
}

// denied reports whether an answer tells a signed-in reader that they are not
// admitted, as A10.2 allows: a 403, or a redirect to the service's denied page.
// A redirect to sign in is not that, because the hand-off would loop.
func (e *env) denied(r Resp) bool {
	if r.Status == 403 {
		return true
	}
	if r.Status != 302 {
		return false
	}
	u := r.Location()
	p := strings.ToLower(u.Path)
	if strings.HasPrefix(p, "/_backbar/start") || strings.Contains(p, "login") || strings.Contains(p, "sign-in") || strings.Contains(p, "signin") {
		return false
	}
	return true
}
