//go:build demo

package demo

import (
	"bufio"
	"fmt"
	"io"
	"strings"
)

// Account is one of the demonstration's two shared accounts. Every visitor
// is given one of them; apps read the address, as Remote-Email, and the
// roles the role map gives it.
type Account struct {
	// Key names the account in the role map and in the switch's address.
	Key string
	// Address is the address a session carries. It is at example.com,
	// which RFC 2606 reserves, so it can never be a real person's.
	Address string
	// Name is how the pages name the account: "the administrator account".
	Name string
}

// Accounts are the two shared accounts, and the only addresses a
// demonstration gateway ever signs in. Changing them is a reviewed change
// to this list, which TestAccountsAreExactlyTheList holds.
var Accounts = []Account{
	{Key: "admin", Address: "admin@example.com", Name: "administrator"},
	{Key: "member", Address: "member@example.com", Name: "member"},
}

// AccountByKey is the account a key names: exactly
// "admin" or "member", and nothing else.
func AccountByKey(key string) (Account, bool) {
	for _, a := range Accounts {
		if a.Key == key {
			return a, true
		}
	}
	return Account{}, false
}

// AccountByAddress is the account that holds exactly address.
func AccountByAddress(address string) (Account, bool) {
	for _, a := range Accounts {
		if a.Address == address {
			return a, true
		}
	}
	return Account{}, false
}

// RoleGrant is one app role the role map gives an account.
type RoleGrant struct{ App, Role string }

// RoleMap is DEMO_PERSONA_ROLES_FILE: for each account's key, the app
// roles it is given.
type RoleMap map[string][]RoleGrant

// ParseRoleMap reads the role map: one line per grant, the account's key
// (admin or member), the app and the role, separated by tabs or spaces.
// Blank lines and lines starting with # are skipped. Any other line, or a
// key that is not an account's, is an error, and so is an account given
// nothing.
func ParseRoleMap(r io.Reader) (RoleMap, error) {
	m := RoleMap{}
	sc := bufio.NewScanner(r)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 3 {
			return nil, fmt.Errorf("line %d: want an account, an app and a role", n)
		}
		if _, ok := AccountByKey(f[0]); !ok {
			return nil, fmt.Errorf("line %d: %q is not an account (admin or member)", n, f[0])
		}
		m[f[0]] = append(m[f[0]], RoleGrant{App: f[1], Role: f[2]})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	for _, a := range Accounts {
		if len(m[a.Key]) == 0 {
			return nil, fmt.Errorf("the role map gives %s no role", a.Key)
		}
	}
	return m, nil
}
