//go:build demo

package demo

import (
	"context"
	"crypto/subtle"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/backbar-dev/interlock/internal/email"
)

// Mailbox is the demonstration build's only mail transport. It sends
// nothing anywhere: each sign-in opens a throwaway delivery in it, the
// sign-in's code is "sent" to that delivery, and the code page reads the
// message back for the one browser whose sign-in state names the delivery
// and its nonce. A message to any other address is never kept.
//
// The mailbox lives in memory only, so a restart forgets every delivery,
// and the sign-ins under way start again.
type Mailbox struct {
	max        int
	perVisitor int
	perNetwork int
	ttl        time.Duration
	// Now is the mailbox's clock; the server sets it to its own.
	Now func() time.Time

	mu   sync.Mutex
	open map[string]*delivery
}

// delivery is one sign-in's throwaway delivery.
type delivery struct {
	account Account
	nonce   string
	client  Client    // the client that opened it
	opened  time.Time // when it was opened
	expires time.Time
	msgs    []Message
	arrived chan struct{} // signalled, without blocking, on each message
}

// Message is a delivered sign-in message as the code page shows it: never
// its HTML, which the page does not need.
type Message struct {
	Subject string
	Text    string
	Code    string
}

// Client is who opens a delivery, counted at two widths: Visitor, one
// visitor (an IPv4 address or an IPv6 /56), and Network, the wider network it
// sits in (an IPv4 /24 or an IPv6 /48), which one party can hold whole.
type Client struct {
	Visitor string
	Network string
}

// keptMessages is how many messages a delivery keeps: the newest few, so
// that a resend's new code is found even if an older one arrives late.
const keptMessages = 4

var (
	// ErrFull refuses a new delivery while max are open.
	ErrFull = errors.New("demo: the demonstration holds as many sign-ins as it may")
	// ErrNoDelivery refuses a message to an address that is not an open
	// delivery. Nothing is kept.
	ErrNoDelivery = errors.New("demo: the recipient is not an open delivery")
)

// NewMailbox makes a mailbox that holds at most max open deliveries, at most
// perVisitor for any one visitor and at most perNetwork for any one network
// (Client), each for ttl after it was opened or last sent to.
func NewMailbox(max, perVisitor, perNetwork int, ttl time.Duration) *Mailbox {
	return &Mailbox{max: max, perVisitor: perVisitor, perNetwork: perNetwork, ttl: ttl, Now: time.Now, open: map[string]*delivery{}}
}

// pruneLocked forgets every delivery past its expiry.
func (m *Mailbox) pruneLocked(now time.Time) {
	for addr, d := range m.open {
		if !now.Before(d.expires) {
			delete(m.open, addr)
		}
	}
}

// Open opens a fresh delivery for a sign-in as a, from client, and returns
// its address and the nonce the sign-in state carries with it. A visitor
// that already holds perVisitor open deliveries, or a network that holds
// perNetwork, loses its oldest, so that one party cannot fill the mailbox.
// When max deliveries are open, the network that holds the most gives up its
// oldest, provided it would still hold at least as many as client's own
// network then does; otherwise Open refuses with ErrFull. A party with
// several networks can therefore never hold the mailbox against a newcomer
// whose network holds at least two fewer than the busiest, and a sign-in
// under way is never closed for a newcomer whose network would then hold
// more. A party that holds one sign-in in each of 500 networks still fills
// the mailbox, which the demonstration accepts (G98).
func (m *Mailbox) Open(a Account, client Client) (address, nonce string, err error) {
	if _, ok := AccountByKey(a.Key); !ok {
		return "", "", errors.New("demo: not an account")
	}
	now := m.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneLocked(now)
	m.makeRoomLocked(func(c Client) bool { return c.Visitor == client.Visitor }, m.perVisitor)
	m.makeRoomLocked(func(c Client) bool { return c.Network == client.Network }, m.perNetwork)
	if len(m.open) >= m.max && !m.evictBusiestLocked(client.Network) {
		return "", "", ErrFull
	}
	for {
		address = newDelivery(a)
		if _, taken := m.open[address]; !taken {
			break
		}
	}
	nonce = NewNonce()
	m.open[address] = &delivery{account: a, nonce: nonce, client: client, opened: now, expires: now.Add(m.ttl), arrived: make(chan struct{}, 1)}
	return address, nonce, nil
}

// makeRoomLocked closes the oldest open deliveries of the clients mine
// accepts until they hold fewer than limit.
func (m *Mailbox) makeRoomLocked(mine func(Client) bool, limit int) {
	for {
		held, oldest := 0, ""
		for addr, d := range m.open {
			if !mine(d.client) {
				continue
			}
			held++
			if oldest == "" || d.opened.Before(m.open[oldest].opened) {
				oldest = addr
			}
		}
		if held < limit || oldest == "" {
			return
		}
		delete(m.open, oldest)
	}
}

// evictBusiestLocked closes the oldest open delivery of the network that
// holds the most, and reports whether it did. It closes nothing unless that
// network holds at least two more than network, the newcomer's own, so that
// after the newcomer's delivery is opened the giver still holds at least as
// many as the newcomer's network.
func (m *Mailbox) evictBusiestLocked(network string) bool {
	held := map[string]int{}
	for _, d := range m.open {
		held[d.client.Network]++
	}
	busiest := ""
	for n, c := range held {
		if busiest == "" || c > held[busiest] || (c == held[busiest] && n < busiest) {
			busiest = n
		}
	}
	if busiest == "" || held[busiest] < held[network]+2 {
		return false
	}
	m.makeRoomLocked(func(c Client) bool { return c.Network == busiest }, held[busiest])
	return true
}

// lookupLocked is the open delivery at address whose nonce is nonce.
func (m *Mailbox) lookupLocked(address, nonce string, now time.Time) (*delivery, bool) {
	d, ok := m.openLocked(address, now)
	if !ok || nonce == "" || subtle.ConstantTimeCompare([]byte(d.nonce), []byte(nonce)) != 1 {
		return nil, false
	}
	return d, true
}

// openLocked is the open delivery at address.
func (m *Mailbox) openLocked(address string, now time.Time) (*delivery, bool) {
	d, ok := m.open[address]
	if !ok || !now.Before(d.expires) {
		return nil, false
	}
	return d, true
}

// Account is the account the open delivery at address, with nonce, was
// opened for.
func (m *Mailbox) Account(address, nonce string) (Account, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.lookupLocked(address, nonce, m.Now())
	if !ok {
		return Account{}, false
	}
	return d.account, true
}

// AccountOf is the account the open delivery at address was opened for,
// for a caller that has checked the nonce already.
func (m *Mailbox) AccountOf(address string) (Account, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.openLocked(address, m.Now())
	if !ok {
		return Account{}, false
	}
	return d.account, true
}

// Close forgets the delivery at address, once its sign-in is done.
func (m *Mailbox) Close(address string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.open, address)
}

// Send keeps a sign-in message for an open delivery. A notice to one of
// the shared accounts (a new browser, say) is dropped without an error,
// since every visitor shares them; a message to any other address is
// refused with ErrNoDelivery. Nothing is ever sent onwards.
func (m *Mailbox) Send(_ context.Context, msg email.Message) error {
	to := strings.ToLower(strings.TrimSpace(msg.To))
	if _, ok := AccountByAddress(to); ok {
		return nil
	}
	if !ValidDelivery(to) {
		return ErrNoDelivery
	}
	now := m.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.open[to]
	if !ok || !now.Before(d.expires) {
		return ErrNoDelivery
	}
	d.msgs = append(d.msgs, Message{Subject: msg.Subject, Text: msg.Text, Code: msg.OTPCode})
	if len(d.msgs) > keptMessages {
		d.msgs = d.msgs[len(d.msgs)-keptMessages:]
	}
	d.expires = now.Add(m.ttl)
	select {
	case d.arrived <- struct{}{}:
	default:
	}
	return nil
}

// FindByAddress waits up to wait for a message at the open delivery at
// address whose code match accepts, newest first, and returns it. It
// returns false at once for an address that names no open delivery. The
// caller has checked the nonce already.
func (m *Mailbox) FindByAddress(ctx context.Context, address string, wait time.Duration, match func(code string) bool) (Message, bool) {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		m.mu.Lock()
		d, ok := m.openLocked(address, m.Now())
		if !ok {
			m.mu.Unlock()
			return Message{}, false
		}
		msgs := append([]Message(nil), d.msgs...)
		arrived := d.arrived
		m.mu.Unlock()
		// match may read the store, so it runs outside the lock.
		for i := len(msgs) - 1; i >= 0; i-- {
			if match(msgs[i].Code) {
				return msgs[i], true
			}
		}
		select {
		case <-arrived:
		case <-timer.C:
			return Message{}, false
		case <-ctx.Done():
			return Message{}, false
		}
	}
}

// Len is how many deliveries are open.
func (m *Mailbox) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneLocked(m.Now())
	return len(m.open)
}
