package server

import (
	"context"
	"flag"
	"fmt"
	"go/format"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/conformance"
	"github.com/backbar-dev/interlock/internal/config"
	"github.com/backbar-dev/interlock/internal/store"
)

// interlockWorld runs this server, in process, as the service under the
// sign-in conformance suite. TestConformanceInterlock checks each outcome
// against the results described in conformance/INTERLOCK.md.
type interlockWorld struct {
	t   *testing.T
	srv *Server
	ts  *httptest.Server
	mu  sync.Mutex
	clk time.Time
	// logins holds the signed-in browser of each Login, so that two sign-ins
	// of one Login share one session, as the suite's contract says.
	logins map[string]*client
	// fixture is the world's fixture, which CardSession reads for the
	// copy's address.
	fixture conformance.Fixture
}

func (w *interlockWorld) URL() string { return w.ts.URL }
func (w *interlockWorld) Close()      { w.ts.Close() }

func (w *interlockWorld) Advance(d time.Duration) {
	w.mu.Lock()
	w.clk = w.clk.Add(d)
	w.mu.Unlock()
}

func (w *interlockWorld) Grant(app, email, role string) {
	w.t.Helper()
	mustAssign(w.t, w.srv, store.RoleAssignment{App: app, Role: role, Kind: store.AssignPerson, Ref: email, How: store.AssignedByAdmin})
}

// The suite supplies CIDRs. Use the same name for a file grant and
// a legacy assignment so case 17 can test them independently.
func (w *interlockWorld) network(cidr string) string {
	prefix := netip.MustParsePrefix(cidr).Masked()
	name := fmt.Sprintf("net%x_%d", prefix.Addr().AsSlice(), prefix.Bits())
	w.srv.cfg.NetworkRanges[name] = []netip.Prefix{prefix}
	return name
}

func (w *interlockWorld) AssignNetwork(app, cidr, role string) {
	mustAssign(w.t, w.srv, store.RoleAssignment{App: app, Role: role, Kind: store.AssignNetwork, Ref: w.network(cidr)})
	w.srv.forgetRoles()
}

func (w *interlockWorld) GrantNetwork(app, cidr string) {
	a := w.srv.appRoles.Apps[app]
	a.Networks = append(a.Networks, w.network(cidr))
}

func (w *interlockWorld) Revoke(app, email, role string) {
	w.t.Helper()
	if err := removeRoleAssignment(context.Background(), w.srv.store, app, role, store.AssignPerson, email); err != nil {
		w.t.Fatal(err)
	}
	w.srv.forgetRoles()
}

// DeleteAccount removes the person's roles. Interlock keeps no account that
// outlives them: a person is their address.
func (w *interlockWorld) DeleteAccount(email string) {
	w.t.Helper()
	for _, a := range []struct{ app, role string }{{"board", "user"}, {"board", "admin"}, {"board", "oncall"}, {"other", "user"}, {"other", "auditor"}} {
		_ = removeRoleAssignment(context.Background(), w.srv.store, a.app, a.role, store.AssignPerson, email)
	}
	w.srv.forgetRoles()
}

// cardPage is the card page the adapter declares for each copy with a card
// role, as Machine writes a card_page route for it (A3).
const cardPage = "/card"

// CardSession makes a card for the role through the administrator's form,
// scans it and follows the scan's hand-off to the copy's address, and
// returns the cookies the browser then holds there. It returns nil when the
// form refuses the card, as it does for user in a Backbar copy.
func (w *interlockWorld) CardSession(app, role string) []*http.Cookie {
	w.t.Helper()
	sender := w.srv.sender.(*captureSender)
	admin := newClient(w.t, w.srv.Handler())
	loginAs(w.t, admin, sender, "admin@"+w.fixture.Domain, nil)
	rec := admin.postForm("/admin/break", url.Values{"csrf": {csrfOf(w.t, admin, "/admin/break/new")}, "label": {"Theatre 3"},
		"app": {app}, "role." + app: {role}, "page." + app: {cardPage}, "design": {strconv.FormatInt(firstDesign(w.t, w.srv).ID, 10)}})
	if rec.Code != http.StatusFound {
		return nil
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(rec.Header().Get("Location"), "/admin/break/"), 10, 64)
	if err != nil {
		w.t.Fatal(err)
	}
	code, _, _ := w.srv.store.GetBreakGlassCode(context.Background(), id)
	token, err := w.srv.secrets.Open(code.TokenEnc)
	if err != nil {
		w.t.Fatal(err)
	}
	c := newClient(w.t, w.srv.Handler())
	rec = c.scan(token)
	if rec.Code != http.StatusFound || !c.walkHandoff(rec.Header().Get("Location")) {
		w.t.Fatalf("the scan of a %s card for %s did not reach the copy: %d %q", role, app, rec.Code, rec.Header().Get("Location"))
	}
	address := ""
	for _, a := range w.fixture.Apps {
		if a.Name == app {
			address = a.Address
		}
	}
	var out []*http.Cookie
	for _, ck := range c.at[address] {
		out = append(out, &http.Cookie{Name: ck.Name, Value: ck.Value})
	}
	return out
}

// The adapter uses a browser sign-in and hand-off instead of minting codes.
func (w *interlockWorld) Mint(conformance.MintRequest) (string, error) {
	return "", conformance.ErrUnsupported
}

func interlockConfig(t *testing.T) conformance.Config {
	f := conformance.DefaultFixture()
	return conformance.Config{
		Fixture: f,
		NewWorld: func(ct conformance.T, f conformance.Fixture) conformance.World {
			var manifest strings.Builder
			for _, a := range f.Apps {
				for _, r := range a.Roles {
					manifest.WriteString(a.Name + "\t" + r + "\t" + strings.ToUpper(r[:1]) + r[1:] + "\t" + a.Address + "\n")
				}
				// What Machine writes for a card: true role (round 24, T1),
				// with a card page for that role.
				for i, r := range a.CardRoles {
					if i == 0 {
						manifest.WriteString("@path\t" + a.Name + "\t" + cardPage + "\t" + r + "\n")
						manifest.WriteString("@card-page\t" + a.Name + "\t" + cardPage + "\tCard page\n")
					}
					manifest.WriteString("@card-may-hold\t" + a.Name + "\t" + r + "\n")
				}
				manifest.WriteString("@network-grant\t" + a.Name + "\t\n")
			}
			path := filepath.Join(t.TempDir(), "app-roles.tsv")
			if err := os.WriteFile(path, []byte(manifest.String()), 0o600); err != nil {
				t.Fatal(err)
			}
			srv, _ := testServerNoStaff(t, func(c *config.Config) {
				c.AppRolesFile = path
				c.NetworkRanges = make(map[string][]netip.Prefix)
				c.Domain = f.Domain
				c.PublicURL = "https://" + f.SignInHost
				c.CookieDomain = "." + f.Domain
				c.AdminEmails = []string{"admin@" + f.Domain}
				c.SessionTTL = f.Idle
				c.SessionRenew = f.Idle / 2
				c.SessionMaxAge = f.Absolute
			})
			w := &interlockWorld{t: t, srv: srv, clk: time.Now().Truncate(time.Second), fixture: f}
			srv.now = func() time.Time { w.mu.Lock(); defer w.mu.Unlock(); return w.clk }
			w.ts = httptest.NewServer(srv.Handler())
			return w
		},
		// Sign in once per Login. Each address gets its own cookie.
		SignIn: func(ct conformance.T, cw conformance.World, r conformance.SignInRequest) ([]*http.Cookie, error) {
			w := cw.(*interlockWorld)
			c := w.logins[r.Login]
			if c == nil {
				sender := w.srv.sender.(*captureSender)
				c = newClient(t, w.srv.Handler())
				var form url.Values
				if r.Keep {
					form = url.Values{"remember": {"1"}}
				}
				loginAs(t, c, sender, r.Email, form)
				if w.logins == nil {
					w.logins = map[string]*client{}
				}
				w.logins[r.Login] = c
			}
			// The session reaches the address by a hand-off, as a browser's
			// first visit would. The hook's contract: the cookie that carries
			// the session comes first.
			c.handOff(t, r.Address)
			var out []*http.Cookie
			for name, ck := range c.at[r.Address] {
				if holdsSession(map[string]*http.Cookie{name: ck}) {
					out = append([]*http.Cookie{{Name: ck.Name, Value: ck.Value}}, out...)
				} else {
					out = append(out, &http.Cookie{Name: ck.Name, Value: ck.Value})
				}
			}
			return out, nil
		},
	}
}

var updateConformance = flag.Bool("update-conformance", false, "rewrite conformance_expected_test.go from this run of the sign-in conformance suite")

var longValue = regexp.MustCompile(`[A-Za-z0-9_-]{32,}`)

// interlockPin is what a case does for Interlock today: "pass", "skip" or
// "fail", and the messages it gives, with cookie values removed and sorted.
type interlockPin struct {
	Result   string
	Messages []string
}

func observe(c conformance.Case, cfg conformance.Config) interlockPin {
	res := conformance.Probe(func(rt conformance.T) { c.Run(rt, cfg) })
	var msgs []string
	for _, m := range res.Messages {
		msgs = append(msgs, longValue.ReplaceAllString(m, "<value>"))
	}
	sort.Strings(msgs)
	p := interlockPin{Result: "pass", Messages: msgs}
	switch {
	case res.Skipped:
		p.Result = "skip"
	case res.Failed:
		p.Result = "fail"
	}
	return p
}

// TestConformanceInterlock runs the sign-in conformance suite against this
// server, and compares each case with interlockExpected (conformance/INTERLOCK.md
// is the same table in words). A case that passes, skips or fails otherwise,
// or that gives other messages, fails this test. A new failure is a regression;
// a case that now passes is progress. Either way, once the change is meant,
// run `go test ./internal/server -run TestConformanceInterlock -update-conformance`,
// then update conformance/INTERLOCK.md to match.
func TestConformanceInterlock(t *testing.T) {
	standardOnly(t)
	cfg := interlockConfig(t)
	got := map[string]interlockPin{}
	for _, c := range conformance.Cases {
		got[caseKey(c)] = observe(c, cfg)
	}
	if *updateConformance {
		var b strings.Builder
		b.WriteString("package server\n\n// Generated by `go test ./internal/server -run TestConformanceInterlock -update-conformance`.\n// It records what each case of the sign-in conformance suite does for Interlock.\n\nvar interlockExpected = map[string]interlockPin{\n")
		for _, c := range conformance.Cases {
			p := got[caseKey(c)]
			fmt.Fprintf(&b, "\t%q: {Result: %q, Messages: []string{\n", caseKey(c), p.Result)
			for _, m := range p.Messages {
				fmt.Fprintf(&b, "\t\t%q,\n", m)
			}
			b.WriteString("\t}},\n")
		}
		b.WriteString("}\n")
		src, err := format.Source([]byte(b.String()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("conformance_expected_test.go", src, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	hint := " (if the change is meant, run `go test ./internal/server -run TestConformanceInterlock -update-conformance` and update conformance/INTERLOCK.md)"
	for _, c := range conformance.Cases {
		want, ok := interlockExpected[caseKey(c)]
		if !ok {
			t.Errorf("case %d (%s) is not in interlockExpected%s", c.N, c.Name, hint)
			continue
		}
		have := got[caseKey(c)]
		if have.Result != want.Result {
			t.Errorf("case %d (%s) now %ss, but interlockExpected says %s: %s%s", c.N, c.Name, have.Result, want.Result, strings.Join(have.Messages, "; "), hint)
			continue
		}
		if !slices.Equal(have.Messages, want.Messages) {
			t.Errorf("case %d (%s) gives other messages than interlockExpected.\nnow:  %q\nwant: %q%s", c.N, c.Name, have.Messages, want.Messages, hint)
		}
	}
	if len(interlockExpected) != len(conformance.Cases) {
		t.Errorf("interlockExpected has %d entries for %d cases%s", len(interlockExpected), len(conformance.Cases), hint)
	}
}

func caseKey(c conformance.Case) string { return "Case" + strconv.Itoa(c.N) }
