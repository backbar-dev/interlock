package conformance

import (
	"fmt"
	"runtime"
	"sync"
	"testing"
)

// Case is one numbered case of A10.7.
type Case struct {
	N    int
	Name string
	Run  func(t T, cfg Config)
}

// Cases lists the cases of A10.7, in order.
var Cases = []Case{
	{1, "admit", Case1Admit},
	{2, "no_role", Case2NoRole},
	{3, "stranger", Case3Stranger},
	{4, "two_cookies", Case4TwoCookies},
	{5, "renewal", Case5Renewal},
	{6, "other_address", Case6OtherAddress},
	{7, "return_address", Case7ReturnAddress},
	{8, "code_and_state", Case8CodeAndState},
	{9, "sign_out_everywhere", Case9SignOutEverywhere},
	{10, "limits", Case10Limits},
	{11, "role_removed", Case11RoleRemoved},
	{12, "forged_remote", Case12ForgedRemote},
	{13, "second_factor", Case13SecondFactor},
	{14, "non_2xx_relayed", Case14Non2xx},
	{15, "backbar_paths", Case15BackbarPaths},
	{16, "no_network_extension", Case16NoNetworkExtension},
	{17, "network_not_granted", Case17NetworkNotGranted},
	{18, "require_person", Case18RequirePerson},
	{19, "client_address", Case19ClientAddress},
	{20, "domain_cookie", Case20DomainCookie},
	{21, "open_redirect", Case21OpenRedirect},
	{22, "sign_out_method", Case22SignOutMethod},
	{23, "cookie_name_case", Case23CookieNameCase},
	{24, "reader_kind", Case24ReaderKind},
	{25, "stable_key", Case25StableKey},
	{26, "no_readers_header", Case26NoReadersHeader},
	{28, "directory", Case28Directory},
	{29, "card_rule", Case29CardRule},
}

// Run runs every case against the service, each as a subtest named
// Case<N>_<name>, and then the check of /features that comes before them.
func Run(t *testing.T, cfg Config) {
	t.Helper()
	t.Run("Features", func(t *testing.T) { Features(t, cfg) })
	for _, c := range Cases {
		t.Run(fmt.Sprintf("Case%d_%s", c.N, c.Name), func(t *testing.T) { c.Run(t, cfg) })
	}
}

// Result is what a recorded run of a case did.
type Result struct {
	Failed   bool
	Skipped  bool
	Messages []string
}

// Probe runs fn against a recorder, so that a failure does not fail the
// caller's test. The mutation tests use it.
func Probe(fn func(T)) Result {
	r := &recorder{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			if p := recover(); p != nil {
				r.mu.Lock()
				r.res.Failed = true
				r.res.Messages = append(r.res.Messages, fmt.Sprintf("panic: %v", p))
				r.mu.Unlock()
			}
			for i := len(r.cleanups) - 1; i >= 0; i-- {
				r.cleanups[i]()
			}
		}()
		fn(r)
	}()
	<-done
	return r.res
}

type recorder struct {
	mu       sync.Mutex
	res      Result
	cleanups []func()
}

func (r *recorder) Helper()                         {}
func (r *recorder) Logf(format string, args ...any) {}
func (r *recorder) Errorf(format string, args ...any) {
	r.mu.Lock()
	r.res.Failed = true
	r.res.Messages = append(r.res.Messages, fmt.Sprintf(format, args...))
	r.mu.Unlock()
}
func (r *recorder) Fatalf(format string, args ...any) {
	r.Errorf(format, args...)
	runtime.Goexit()
}
func (r *recorder) Skipf(format string, args ...any) {
	r.mu.Lock()
	r.res.Skipped = true
	r.res.Messages = append(r.res.Messages, "skipped: "+fmt.Sprintf(format, args...))
	r.mu.Unlock()
	runtime.Goexit()
}
func (r *recorder) Cleanup(f func()) { r.cleanups = append(r.cleanups, f) }

// Features checks that the service declares itself at /features (A10.4).
func Features(t T, cfg Config) {
	t.Helper()
	f := cfg.fixture()
	w := cfg.NewWorld(t, f)
	t.Cleanup(w.Close)
	d := newDriver(t, w)
	feats, err := d.features(f.Apps[0].Address)
	if err != nil {
		t.Fatalf("%v", err)
	}
	if f.Health && !feats["second-factor"] {
		t.Errorf("a health-class service must declare second-factor")
	}
}
