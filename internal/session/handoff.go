package session

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
	"time"
)

// The hand-off (A10.3) gives an app address a session cookie of its own.
// The address sets __Host-backbar-state, holding a random nonce, and sends
// the browser to the sign-in host with the nonce's hash (StateHash). The
// sign-in host binds a one-time code to that hash, and the address accepts
// the code only from the browser whose state cookie holds the nonce. A code
// taken from one browser is therefore useless in another.

// HandoffTTL is how long a hand-off's state lasts.
const HandoffTTL = 5 * time.Minute

// maxHandoffs is how many hand-offs one browser may have under way at one
// address, so that several tabs opened at once each finish their own.
const maxHandoffs = 4

const typHandoff = "handoff"

// handoffEntry is one hand-off under way: its nonce, the path to return to
// and its expiry (Unix seconds).
type handoffEntry struct {
	Nonce string `json:"n"`
	RD    string `json:"rd"`
	Exp   int64  `json:"e"`
}

// handoffState is the state cookie's content, for one host.
type handoffState struct {
	Host    string         `json:"h"`
	Entries []handoffEntry `json:"s"`
}

// StateHash is the hash of a hand-off's nonce that travels to the sign-in
// host and back, bound to the code.
func StateHash(nonce string) string {
	h := sha256.Sum256([]byte(nonce))
	return b64.EncodeToString(h[:])
}

// ValidStateHash reports whether v has the form StateHash gives.
func ValidStateHash(v string) bool {
	if len(v) != 43 {
		return false
	}
	_, err := b64.DecodeString(v)
	return err == nil
}

// HandoffName is the name the state cookie is set under.
func (m *Manager) HandoffName() string { return HostCookie(m.secure, HandoffCookie) }

// readHandoff returns the live entries of the request's state cookie for
// host. A cookie that is missing, ambiguous, forged, expired or for another
// host holds none.
func (m *Manager) readHandoff(r *http.Request, host string, now time.Time) []handoffEntry {
	v, ok := exactCookie(r, m.HandoffName())
	if !ok || v == "" {
		return nil
	}
	var st handoffState
	if err := m.decode(typHandoff, v, now, &st); err != nil || st.Host != host {
		return nil
	}
	live := st.Entries[:0:0]
	for _, e := range st.Entries {
		if now.Unix() < e.Exp && e.Nonce != "" {
			live = append(live, e)
		}
	}
	return live
}

// writeHandoff writes the state cookie with entries, or deletes it when
// there are none.
func (m *Manager) writeHandoff(w http.ResponseWriter, host string, entries []handoffEntry, now time.Time) error {
	name := m.HandoffName()
	dropCookies(w, func(v string) bool { return len(v) > len(name) && v[:len(name)+1] == name+"=" })
	if len(entries) == 0 {
		SetHostCookie(w, m.secure, name, "", -1, http.SameSiteLaxMode)
		return nil
	}
	exp := entries[0].Exp
	for _, e := range entries {
		exp = max(exp, e.Exp)
	}
	v, err := m.encode(typHandoff, handoffState{Host: host, Entries: entries}, time.Unix(exp, 0))
	if err != nil {
		return err
	}
	SetHostCookie(w, m.secure, name, v, int(time.Unix(exp, 0).Sub(now).Seconds()), http.SameSiteLaxMode)
	return nil
}

// StartHandoff begins a hand-off at host that returns to rd, a path on host,
// and returns the hash of its state for the sign-in host. Hand-offs already
// under way in this browser at host are kept, up to maxHandoffs, so that
// several tabs can each finish their own.
func (m *Manager) StartHandoff(w http.ResponseWriter, r *http.Request, host, rd string, now time.Time) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	nonce := b64.EncodeToString(b)
	entries := append(m.readHandoff(r, host, now), handoffEntry{Nonce: nonce, RD: rd, Exp: now.Add(HandoffTTL).Unix()})
	if len(entries) > maxHandoffs {
		entries = entries[len(entries)-maxHandoffs:]
	}
	if err := m.writeHandoff(w, host, entries, now); err != nil {
		return "", err
	}
	return StateHash(nonce), nil
}

// TakeHandoff finds the hand-off at host whose nonce hashes to stateHash,
// removes it from the state cookie and returns the path it returns to. ok
// is false when the browser holds no such hand-off; the cookie is then left
// as it is.
func (m *Manager) TakeHandoff(w http.ResponseWriter, r *http.Request, host, stateHash string, now time.Time) (rd string, ok bool) {
	entries := m.readHandoff(r, host, now)
	for i, e := range entries {
		if subtle.ConstantTimeCompare([]byte(StateHash(e.Nonce)), []byte(stateHash)) == 1 {
			rest := append(entries[:i:i], entries[i+1:]...)
			if err := m.writeHandoff(w, host, rest, now); err != nil {
				return "", false
			}
			return e.RD, true
		}
	}
	return "", false
}
