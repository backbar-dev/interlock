//go:build demo

package demo

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/internal/email"
)

// A message reaches only the open address it is to, and is read there until
// the address is closed or expires.
func TestMailboxKeepsOnlyItsOwn(t *testing.T) {
	m, now := NewMailbox(), time.Now()
	a, b := m.Open("c", "n", time.Minute, now), m.Open("c", "n", time.Minute, now)
	for _, to := range []string{a, "admin@example.com", "someone@example.org", "x" + deliveryDomain} {
		if err := m.Send(context.Background(), email.Message{To: to, OTPCode: "123456", HTML: "<p>"}); err != nil {
			t.Fatal(err)
		}
	}
	if msg, open := m.Read(a, now); !open || msg == nil || msg.OTPCode != "123456" || msg.HTML != "" {
		t.Errorf("the message: %v %v", msg, open)
	}
	if msg, open := m.Read(b, now); !open || msg != nil {
		t.Errorf("another sign-in's address: %v %v", msg, open)
	}
	if m.Len() != 2 {
		t.Errorf("%d addresses", m.Len())
	}
	if _, open := m.Read(a, now.Add(time.Minute)); open {
		t.Error("an address stays open after its time")
	}
	if !m.Close(a) || m.Close(a) {
		t.Error("an address closes once")
	}
	if _, open := m.Read(a, now); open {
		t.Error("a closed address is read")
	}
	m.Open("c", "n", time.Minute, now.Add(time.Hour))
	if m.Len() != 1 {
		t.Errorf("%d addresses after the others expired", m.Len())
	}
}

// Each limit makes the oldest of those it counts give way, and nobody
// else's.
func TestMailboxIsBounded(t *testing.T) {
	m, now := NewMailbox(), time.Now()
	at := func(i int) time.Time { return now.Add(time.Duration(i) * time.Millisecond) }
	open := func(a string) bool { _, ok := m.Read(a, now); return ok }
	other := m.Open("other", "elsewhere", time.Hour, now)
	first := m.Open("c", "n", time.Hour, at(1))
	for i := range MaxMessagesPerClient {
		m.Open("c", "n", time.Hour, at(2+i))
	}
	if m.Len() != 1+MaxMessagesPerClient || open(first) || !open(other) {
		t.Errorf("one address: %d kept, its first %v, another's %v", m.Len(), open(first), open(other))
	}
	for i := range 2 * MaxMessagesPerNetwork {
		m.Open(fmt.Sprint(i), "n", time.Hour, at(1000+i))
	}
	if m.Len() != 1+MaxMessagesPerNetwork || !open(other) {
		t.Errorf("one network: %d kept, another's %v", m.Len(), open(other))
	}
	for i := range 2 * MaxMessages {
		m.Open(fmt.Sprint(i), fmt.Sprint(i), time.Hour, at(5000+i))
	}
	if m.Len() != MaxMessages {
		t.Errorf("%d kept in all", m.Len())
	}
}
