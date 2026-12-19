package server

import (
	"context"
	"flag"
	"fmt"
	"go/format"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
// sign-in conformance suite (conformance/). Interlock follows the earlier
// gateway contract, so most cases fail for it today. conformance/INTERLOCK.md
// lists which, and why. TestConformanceInterlock compares the run with that
// list, so that a case which starts to pass, or a new failure, is noticed.
type interlockWorld struct {
	t   *testing.T
	srv *Server
	ts  *httptest.Server
	mu  sync.Mutex
	clk time.Time
	// logins holds the signed-in browser of each Login, so that two sign-ins
	// of one Login share one session, as the suite's contract says.
	logins map[string]*client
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
	for _, a := range []struct{ app, role string }{{"board", "user"}, {"board", "admin"}, {"other", "user"}, {"other", "auditor"}} {
		_ = removeRoleAssignment(context.Background(), w.srv.store, a.app, a.role, store.AssignPerson, email)
	}
	w.srv.forgetRoles()
}

// Mint is not supported: Interlock has no /_backbar/ paths and no code bound
// to a state hash.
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
				c.SessionRememberTTL = f.Absolute
				c.SessionMaxAge = f.Absolute
			})
			w := &interlockWorld{t: t, srv: srv, clk: time.Now().Truncate(time.Second)}
			srv.now = func() time.Time { w.mu.Lock(); defer w.mu.Unlock(); return w.clk }
			w.ts = httptest.NewServer(srv.Handler())
			return w
		},
		// Interlock signs a person in at its own host, with a code sent by
		// email, and the session cookie it sets covers every address.
		SignIn: func(ct conformance.T, cw conformance.World, r conformance.SignInRequest) ([]*http.Cookie, error) {
			w := cw.(*interlockWorld)
			c := w.logins[r.Login]
			if c == nil {
				sender := w.srv.sender.(*captureSender)
				c = newClient(t, w.srv.Handler())
				loginAs(t, c, sender, r.Email, nil)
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
