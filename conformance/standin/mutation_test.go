package standin_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/backbar-dev/interlock/conformance"
	"github.com/backbar-dev/interlock/conformance/standin"
)

// mutations removes one property of A10 from the stand-in each. A mutated
// stand-in must fail the case it names and pass every other case, which shows
// that each case can fail and that it fails only for its own property.
//
// A few cases rely on another case's property as a step, and those fail with
// it. also lists them, so that the test still names every failure exactly.
var mutations = []struct {
	name string
	n    int
	also []int
}{
	{"roles-only-requested", 1, nil},
	{"denied-loops", 2, nil},
	{"stranger-to-login", 3, nil},
	{"first-cookie-wins", 4, nil},
	{"renew-no-priority", 5, nil},
	{"renew-every-request", 5, nil},
	{"cookie-any-address", 6, nil},
	{"start-any-host", 7, nil},
	{"state-not-checked", 8, nil},
	{"code-reusable", 8, nil},
	{"code-not-address-bound", 8, nil},
	{"signout-this-address-only", 9, nil},
	{"signout-needs-host-cookie", 9, nil},
	{"no-idle-limit", 10, nil},
	{"no-absolute-limit", 10, nil},
	{"role-snapshot", 11, nil},
	{"trust-remote-headers", 12, nil},
	{"no-second-factor", 13, nil},
	{"unreadable-as-redirect", 14, nil},
	{"unknown-backbar-path-ok", 15, nil},
	{"network-without-extension", 16, nil},
	{"network-route-errors", 16, nil},
	{"ignore-grants", 17, nil},
	{"require-person-ignored", 18, nil},
	{"no-xff-uses-connection-address", 19, nil},
	{"trust-real-ip-headers", 19, nil},
	{"first-xff", 19, nil},
	{"accept-any-cookie-name", 20, nil},
	{"domain-on-issue", 20, nil},
	{"domain-on-host-cookie", 20, nil},
	{"open-redirect", 21, nil},
	{"signout-get", 22, []int{15}},
	{"signout-cross-origin", 22, nil},
	{"case-insensitive-cookie-name", 23, nil},
	{"denied-kind-redirects", 24, nil},
	{"colon-key", 25, nil},
	{"key-reuse", 25, nil},
	{"missing-readers-admits-all", 26, nil},
}

// configFor is the stand-in's configuration for a case. Every extension is
// declared, except for case 16, which is about a service without network
// readers.
func configFor(n int, mutation string) conformance.Config {
	network := n != 16
	return standin.Config(true, network, true, mutation)
}

func TestEachCaseFailsForAServiceThatLacksItsProperty(t *testing.T) {
	covered := map[int]bool{}
	for _, m := range mutations {
		covered[m.n] = true
		t.Run(m.name, func(t *testing.T) {
			for _, c := range conformance.Cases {
				c := c
				res := conformance.Probe(func(rt conformance.T) { c.Run(rt, configFor(c.N, m.name)) })
				also := false
				for _, a := range m.also {
					also = also || a == c.N
				}
				switch {
				case also:
					if !res.Failed {
						t.Errorf("case %d should fail for %s, because it relies on case %d's property", c.N, m.name, m.n)
					}
				case c.N == m.n && !res.Failed:
					t.Errorf("case %d (%s) passed, but the stand-in lacks %s", c.N, c.Name, m.name)
				case c.N != m.n && res.Failed:
					t.Errorf("case %d (%s) failed for %s, which belongs to case %d: %s", c.N, c.Name, m.name, m.n, strings.Join(res.Messages, "; "))
				case c.N == m.n && res.Skipped:
					t.Errorf("case %d skipped", c.N)
				}
			}
		})
	}
	for _, c := range conformance.Cases {
		if !covered[c.N] {
			t.Errorf("no mutation for case %d", c.N)
		}
	}
}

func TestUnmutatedStandinPassesEveryCase(t *testing.T) {
	for _, c := range conformance.Cases {
		res := conformance.Probe(func(rt conformance.T) { c.Run(rt, configFor(c.N, "")) })
		if res.Failed || res.Skipped {
			t.Errorf("case %d (%s): %s", c.N, c.Name, fmt.Sprint(res.Messages))
		}
	}
}
