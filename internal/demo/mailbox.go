//go:build demo

package demo

import (
	"context"
	"crypto/rand"
	"strings"
	"sync"
	"time"

	"github.com/backbar-dev/interlock/internal/email"
)

// How many messages a Mailbox keeps: in all, for one wider network and for
// one visitor's address. Past any of them the oldest one gives way, and its
// visitor can send a new code.
const (
	MaxMessages           = 3000
	MaxMessagesPerNetwork = 300
	MaxMessagesPerClient  = 100
)

// Mailbox is the demonstration's mail transport. Nothing leaves the gateway.
// Each sign-in as the administrator opens an address of its own here, and
// the page in the browser that began the sign-in shows the message sent to
// it. A message to any other address is dropped.
//
// The messages are held in memory alone, so a restart forgets them.
type Mailbox struct {
	mu   sync.Mutex
	open map[string]*delivery
}

type delivery struct {
	client, network string
	opened, ends    time.Time
	msg             *email.Message
	arrived         chan struct{} // closed when msg is set
}

// NewMailbox makes an empty mailbox.
func NewMailbox() *Mailbox { return &Mailbox{open: map[string]*delivery{}} }

// deliveryDomain is under .invalid, which RFC 2606 reserves, so an address
// here can never be anyone's.
const deliveryDomain = "@mailbox.invalid"

// IsDelivery reports whether v ends in an address of a Mailbox.
func IsDelivery(v string) bool { return strings.HasSuffix(v, deliveryDomain) }

// Open opens an address for one sign-in, until ttl has passed. client and
// network are who asks, at the two widths that are counted.
func (m *Mailbox) Open(client, network string, ttl time.Duration, now time.Time) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	for a, d := range m.open {
		if !now.Before(d.ends) {
			delete(m.open, a)
		}
	}
	m.makeRoom(MaxMessagesPerClient, func(d *delivery) bool { return d.client == client })
	m.makeRoom(MaxMessagesPerNetwork, func(d *delivery) bool { return d.network == network })
	m.makeRoom(MaxMessages, func(*delivery) bool { return true })
	address := strings.ToLower(rand.Text()) + deliveryDomain
	m.open[address] = &delivery{client: client, network: network, opened: now, ends: now.Add(ttl), arrived: make(chan struct{})}
	return address
}

// makeRoom closes the oldest of the addresses that count accepts, once there
// are limit of them.
func (m *Mailbox) makeRoom(limit int, count func(*delivery) bool) {
	n, oldest := 0, ""
	for a, d := range m.open {
		if !count(d) {
			continue
		}
		n++
		if oldest == "" || d.opened.Before(m.open[oldest].opened) {
			oldest = a
		}
	}
	if n >= limit {
		delete(m.open, oldest)
	}
}

// Send keeps a message for the open address it is to, and drops any other.
func (m *Mailbox) Send(_ context.Context, msg email.Message) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if d := m.open[msg.To]; d != nil && d.msg == nil {
		msg.HTML = "" // the page shows the text
		d.msg = &msg
		close(d.arrived)
	}
	return nil
}

// Wait waits for the message to address, for at most the time given.
func (m *Mailbox) Wait(ctx context.Context, address string, most time.Duration) {
	m.mu.Lock()
	d := m.open[address]
	m.mu.Unlock()
	if d == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, most)
	defer cancel()
	select {
	case <-d.arrived:
	case <-ctx.Done():
	}
}

// Read is the message sent to address, nil before it has arrived, and
// whether the address is open.
func (m *Mailbox) Read(address string, now time.Time) (*email.Message, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d := m.open[address]
	if d == nil || !now.Before(d.ends) {
		return nil, false
	}
	return d.msg, true
}

// Close closes address, and reports whether it was open.
func (m *Mailbox) Close(address string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.open[address]
	delete(m.open, address)
	return ok
}

// Len is how many addresses are open.
func (m *Mailbox) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.open)
}
