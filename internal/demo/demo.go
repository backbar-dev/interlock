//go:build demo

package demo

import (
	"fmt"
	"regexp"
	"strings"
)

// Domains are the only domains a demonstration gateway may serve. backbar.run
// is the public demonstration's; demo.test, under the .test top-level domain
// that RFC 6761 reserves for testing, is for drill boxes and CI and can never
// be a real organisation's. Adding a domain is a reviewed change to this
// list, which TestDomainsAreExactlyTheList holds.
var Domains = []string{"backbar.run", "demo.test"}

// CheckDomain refuses a DEMO_DOMAIN that is not exactly one of Domains.
func CheckDomain(d string) error {
	for _, ok := range Domains {
		if d == ok {
			return nil
		}
	}
	return fmt.Errorf("DEMO_DOMAIN must be one of %s, the domains a demonstration gateway may serve", strings.Join(Domains, ", "))
}

// hostname is an LDH host name: labels of ASCII letters, digits and
// hyphens, each starting and ending with a letter or digit, joined by
// single dots, with no trailing dot. Nothing that could end a source in a
// Content-Security-Policy (";", ",", "'", '"', a space) can pass.
var hostname = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)

// ValidHost reports whether host is a lower-case LDH host name of at most
// 253 characters.
func ValidHost(host string) bool {
	return len(host) <= 253 && hostname.MatchString(host)
}

// Under reports whether host is a valid host name (ValidHost) that is
// domain or a name under it, compared on a label boundary, so that
// evilbackbar.run is not under backbar.run.
func Under(host, domain string) bool {
	if !ValidHost(host) {
		return false
	}
	return host == domain || strings.HasSuffix(host, "."+domain)
}
