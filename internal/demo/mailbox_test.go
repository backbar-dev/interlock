//go:build demo

package demo

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

type opened struct{ address, nonce string }

func openFrom(t *testing.T, m *Mailbox, visitor, network string) (opened, error) {
	t.Helper()
	a, n, err := m.Open(Accounts[0], Client{Visitor: visitor, Network: network})
	return opened{a, n}, err
}

// F1 of the break test of 15 December 2026: one network (an IPv6 /48 or an
// IPv4 /24) holds at most perNetwork deliveries, however many visitors
// (/56s) it holds, its oldest giving way; and a visitor still holds at most
// perVisitor inside it.
func TestMailboxCapsEachNetwork(t *testing.T) {
	m := NewMailbox(500, 10, 50, time.Hour)
	var first opened
	for v := range 50 {
		for k := range 10 {
			o, err := openFrom(t, m, fmt.Sprintf("2001:db8:ab:%x00::/56", v), "2001:db8:ab::/48")
			if err != nil {
				t.Fatalf("visitor %d, sign-in %d: %v", v, k, err)
			}
			if v == 0 && k == 0 {
				first = o
			}
		}
	}
	if n := m.Len(); n != 50 {
		t.Errorf("one /48 holds %d deliveries, not 50", n)
	}
	if _, ok := m.Account(first.address, first.nonce); ok {
		t.Error("the network's oldest delivery is still open")
	}
	for k := range 12 {
		if _, err := openFrom(t, m, "192.0.2.7", "192.0.2.0/24"); err != nil {
			t.Fatalf("an IPv4 visitor's sign-in %d: %v", k, err)
		}
	}
	if n := m.Len(); n != 60 {
		t.Errorf("after one IPv4 visitor's twelve sign-ins the mailbox holds %d, not 60", n)
	}
}

// When the mailbox is full, the busiest network gives up its oldest place to
// a newcomer from a network that holds at least two fewer, until the two
// hold the same; a newcomer is then refused, and so is one whose network is
// already as busy as any.
func TestMailboxFullEvictsTheBusiestNetwork(t *testing.T) {
	m := NewMailbox(6, 10, 10, time.Hour)
	var held []opened
	for v := range 6 {
		o, err := openFrom(t, m, fmt.Sprintf("a%d", v), "A")
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, o)
	}
	for k := range 3 {
		if _, err := openFrom(t, m, fmt.Sprintf("b%d", k), "B"); err != nil {
			t.Fatalf("newcomer %d from B with A holding %d: %v", k, 6-k, err)
		}
		if _, ok := m.Account(held[k].address, held[k].nonce); ok {
			t.Errorf("A's oldest open delivery (%d) was kept", k)
		}
	}
	if _, err := openFrom(t, m, "b3", "B"); !errors.Is(err, ErrFull) {
		t.Errorf("a fourth from B with A and B holding three each: %v, not ErrFull", err)
	}
	if n := m.Len(); n != 6 {
		t.Errorf("the mailbox holds %d, not 6", n)
	}

	// Networks of one each: a newcomer from a fifth is refused, and nobody's
	// sign-in under way is closed for it.
	m = NewMailbox(3, 10, 10, time.Hour)
	for _, n := range []string{"C", "D", "E"} {
		if _, err := openFrom(t, m, n, n); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := openFrom(t, m, "F", "F"); !errors.Is(err, ErrFull) {
		t.Errorf("a newcomer with every network holding one: %v, not ErrFull", err)
	}
}
