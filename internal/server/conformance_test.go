package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
			}
			path := filepath.Join(t.TempDir(), "app-roles.tsv")
			if err := os.WriteFile(path, []byte(manifest.String()), 0o600); err != nil {
				t.Fatal(err)
			}
			srv, _ := testServerNoStaff(t, func(c *config.Config) {
				c.AppRolesFile = path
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
			sender := w.srv.sender.(*captureSender)
			c := newClient(t, w.srv.Handler())
			loginAs(t, c, sender, r.Email, nil)
			// The hook's contract: the cookie that carries the session comes first.
			var out []*http.Cookie
			for _, ck := range c.cookies {
				if ck.Name == "vps_auth_session" {
					out = append(out, &http.Cookie{Name: ck.Name, Value: ck.Value})
				}
			}
			for _, ck := range c.cookies {
				if ck.Name != "vps_auth_session" {
					out = append(out, &http.Cookie{Name: ck.Name, Value: ck.Value})
				}
			}
			return out, nil
		},
	}
}

// interlockExpected lists the cases that fail for Interlock today, each with
// the reason. It is the same table as conformance/INTERLOCK.md.
var interlockExpected = map[string]string{
	"Case3":  "sends a stranger to the sign-in host's /login, not to /_backbar/start on the address",
	"Case5":  "renews vps_auth_session with a Domain, no Secure and no Priority=High, not __Host-backbar-session",
	"Case6":  "its one cookie has a Domain on the parent domain, so every address accepts it",
	"Case7":  "has no /_backbar/start, so no return-address check on the address",
	"Case8":  "has no /_backbar/session, no state cookie and no one-time code bound to an address",
	"Case9":  "has no /_backbar/sign-out; its sign-out is the sign-in host's /logout",
	"Case14": "has no /_backbar/start or /_backbar/session whose cookies the suite can follow",
	"Case15": "answers 404 on every /_backbar/ path, instead of the service's own answers",
	"Case20": "sets its session cookie with Domain on the parent domain",
	"Case21": "has no /_backbar/start, so no rd check on the address",
	"Case22": "has no /_backbar/sign-out, so there is no same-origin POST to end a session",
	"Case24": "does not read X-Auth-Readers, so a person is admitted on a route that omits person",
	"Case25": "Remote-User is the email address, and an account made again has the same key",
}

// TestConformanceInterlock runs the sign-in conformance suite against this
// server. A failure of a case that is not in interlockExpected is a
// regression; a pass of one that is, means the table is out of date.
func TestConformanceInterlock(t *testing.T) {
	standardOnly(t)
	cfg := interlockConfig(t)
	for _, c := range conformance.Cases {
		res := conformance.Probe(func(rt conformance.T) { c.Run(rt, cfg) })
		reason, expected := interlockExpected[caseKey(c)]
		switch {
		case res.Skipped:
			t.Logf("case %d (%s): skipped: %s", c.N, c.Name, strings.Join(res.Messages, "; "))
		case res.Failed && !expected:
			t.Errorf("case %d (%s) fails and is not in interlockExpected: %s", c.N, c.Name, strings.Join(res.Messages, "; "))
		case !res.Failed && expected:
			t.Errorf("case %d (%s) passes, but interlockExpected says it fails (%s)", c.N, c.Name, reason)
		default:
			t.Logf("case %d (%s): failed=%v %s", c.N, c.Name, res.Failed, strings.Join(res.Messages, "; "))
		}
	}
}

func caseKey(c conformance.Case) string { return "Case" + strconv.Itoa(c.N) }
