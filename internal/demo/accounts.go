//go:build demo

package demo

import (
	"bufio"
	"crypto/rand"
	"encoding/base32"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// Account is one of the demonstration's two shared accounts. Every visitor
// signs in as one of them; apps read the address, as Remote-Email, and the
// roles the role map gives it.
type Account struct {
	// Key is the choice on the sign-in page and the account's key in the
	// role map.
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

// AccountByKey is the account a sign-in page's choice names: exactly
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

// Other is the account a visitor signed in as a switches to.
func (a Account) Other() Account {
	for _, o := range Accounts {
		if o.Key != a.Key {
			return o
		}
	}
	return a
}

// DeliveryDomain is the only domain a throwaway delivery is in. It is under
// .invalid (RFC 6761), so no message to it can leave the gateway's mailbox.
const DeliveryDomain = "demo.example.invalid"

// b32 is RFC 4648 base-32 in lower case without padding: a to z and 2 to 7.
var b32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// randomB32 is n base-32 characters from crypto/rand.
func randomB32(n int) string {
	b := make([]byte, (n*5+7)/8)
	rand.Read(b)
	return b32.EncodeToString(b)[:n]
}

// deliveryRandLen is the length of a delivery's random part: 16 base-32
// characters, 80 bits, so that no visitor can guess another's.
const deliveryRandLen = 16

// newDelivery is a fresh throwaway delivery address for a sign-in as a:
// the account's key, a dot, 16 base-32 characters from crypto/rand, at
// DeliveryDomain. A sign-in's code is sent there, so the per-address code
// limits count one sign-in and never everyone's.
func newDelivery(a Account) string {
	return a.Key + "." + randomB32(deliveryRandLen) + "@" + DeliveryDomain
}

// NewNonce is 22 base-32 characters (110 bits) from crypto/rand, the
// secret a sign-in state carries beside its delivery.
func NewNonce() string { return randomB32(22) }

var deliveryRule = regexp.MustCompile(`^(admin|member)\.[a-z2-7]{16}@demo\.example\.invalid$`)

// ValidDelivery reports whether s has a delivery address's form.
func ValidDelivery(s string) bool { return deliveryRule.MatchString(s) }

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
