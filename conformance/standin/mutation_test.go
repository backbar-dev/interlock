package standin_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/conformance"
	"github.com/backbar-dev/interlock/conformance/standin"
)

// mutations removes one property of A10 from the stand-in each. A mutated
// stand-in must fail the case it names and pass every other case, which shows
// that each case can fail and that it fails only for its own property.
//
// A few cases rely on another case's property as a step, and those fail with
// it. also lists them, so that the test still names every failure exactly.
//
// A mutation marked plain runs on a server whose data class is not health,
// because the property it removes, a kept session, exists only there. Case
// 13 skips on such a server.
var mutations = []struct {
	name  string
	n     int
	also  []int
	plain bool
}{
	{"roles-only-requested", 1, nil, false},
	{"denied-loops", 2, nil, false},
	{"stranger-to-login", 3, nil, false},
	{"first-cookie-wins", 4, nil, false},
	{"renew-no-priority", 5, nil, false},
	{"renew-every-request", 5, nil, false},
	{"cookie-any-address", 6, nil, false},
	{"start-any-host", 7, nil, false},
	{"state-not-checked", 8, nil, false},
	{"code-reusable", 8, nil, false},
	{"code-not-address-bound", 8, nil, false},
	{"signout-this-address-only", 9, nil, false},
	{"signout-needs-host-cookie", 9, nil, false},
	{"no-idle-limit", 10, nil, false},
	{"no-absolute-limit", 10, nil, false},
	{"no-keep", 10, nil, true},
	{"kept-cookie-idle", 10, nil, true},
	{"keep-on-health", 10, nil, false},
	{"role-snapshot", 11, nil, false},
	{"trust-remote-headers", 12, nil, false},
	{"no-second-factor", 13, nil, false},
	{"unreadable-as-redirect", 14, nil, false},
	{"unknown-backbar-path-ok", 15, nil, false},
	{"network-without-extension", 16, nil, false},
	{"network-route-errors", 16, nil, false},
	{"ignore-grants", 17, nil, false},
	{"require-person-ignored", 18, nil, false},
	{"no-xff-uses-connection-address", 19, nil, false},
	{"trust-real-ip-headers", 19, nil, false},
	{"first-xff", 19, nil, false},
	{"accept-any-cookie-name", 20, nil, false},
	{"domain-on-issue", 20, nil, false},
	{"domain-on-host-cookie", 20, nil, false},
	{"open-redirect", 21, nil, false},
	{"signout-get", 22, []int{15}, false},
	{"signout-cross-origin", 22, nil, false},
	{"case-insensitive-cookie-name", 23, nil, false},
	{"denied-kind-redirects", 24, nil, false},
	{"colon-key", 25, nil, false},
	{"key-reuse", 25, nil, false},
	{"missing-readers-admits-all", 26, nil, false},
	{"directory-no-second-token", 28, nil, false},
	{"directory-error-status", 28, nil, false},
	{"directory-no-approval", 28, nil, false},
	{"directory-guests", 28, nil, false},
	{"directory-refusal-leak", 28, nil, false},
	{"directory-wrong-group", 28, nil, false},
	{"directory-any-group", 28, nil, false},
	{"directory-any-copy-token", 28, nil, false},
	{"directory-token-prefix", 28, nil, false},
	{"directory-header", 28, nil, false},
	{"directory-extra-field", 28, nil, false},
	{"directory-bad-asof", 28, nil, false},
	{"directory-duplicate-key", 28, nil, false},
	{"directory-refusal-extra", 28, nil, false},
	{"directory-extra-json", 28, nil, false},
	{"directory-no-token", 28, nil, false},
	{"card-any-role", 29, nil, false},
	{"card-get-only", 29, nil, false},
	{"card-needs-role", 29, nil, false},
	{"card-adds-user", 29, nil, false},
	{"card-for-user", 29, nil, false},
	{"card-role-widened", 29, nil, false},
}

// configFor is the stand-in's configuration for a case. Every extension is
// declared, except for case 16, which is about a service without network
// readers.
func configFor(n int, mutation string, health bool) conformance.Config {
	network := n != 16
	return standin.Config(health, network, true, mutation)
}

func TestEachCaseFailsForAServiceThatLacksItsProperty(t *testing.T) {
	covered := map[int]bool{}
	for _, m := range mutations {
		covered[m.n] = true
		t.Run(m.name, func(t *testing.T) {
			for _, c := range conformance.Cases {
				c := c
				res := conformance.Probe(func(rt conformance.T) { c.Run(rt, configFor(c.N, m.name, !m.plain)) })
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
				case c.N == m.n && res.Skipped && !(m.plain && c.N == 13):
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
	for _, health := range []bool{true, false} {
		for _, c := range conformance.Cases {
			res := conformance.Probe(func(rt conformance.T) { c.Run(rt, configFor(c.N, "", health)) })
			skipped := res.Skipped && !(c.N == 13 && !health) // case 13 needs a health-class server
			if res.Failed || skipped {
				t.Errorf("health %v, case %d (%s): %s", health, c.N, c.Name, fmt.Sprint(res.Messages))
			}
		}
	}
}

// The limits may coincide. Case 10 must not expect a service to admit a
// kept session after its absolute expiry to demonstrate the idle exception.
func TestKeepWithCloseLimits(t *testing.T) {
	for _, gap := range []time.Duration{0, time.Second} {
		cfg := configFor(10, "", false)
		cfg.Fixture.Absolute = cfg.Fixture.Idle + gap
		res := conformance.Probe(func(rt conformance.T) { conformance.Case10Limits(rt, cfg) })
		if res.Failed || res.Skipped {
			t.Errorf("gap %s: %v", gap, res.Messages)
		}
	}
}
